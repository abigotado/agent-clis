package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abigotado/agent-clis/core/secretstore"
	"github.com/abigotado/agent-clis/core/secretstore/secretstoretest"
	"github.com/abigotado/agent-clis/trello-cli/internal/auth"
	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
	"github.com/abigotado/agent-clis/trello-cli/internal/lockfile"
)

const (
	exampleKey   = "example-key-3456"
	exampleToken = "example-token-sentinel"
	storedValue  = "trello-cli:credential:v1\x00" + `{"api_key":"example-key-3456","token":"example-token-sentinel"}`
	// olderRegistry is what a build before core/secretstore left behind.
	olderRegistry = `{"version":1,"default":"work","accounts":["work"]}`
)

// faultyStore is core's in-memory store with faults aimed at one operation on
// one item.
type faultyStore struct {
	*secretstoretest.Memory
	// faults is keyed by "<op> <item>".
	faults map[string]error
	// sticky names items whose Delete reports success and removes nothing.
	sticky map[string]bool
	calls  []string
}

func (f *faultyStore) hit(op string, key secretstore.Key) error {
	f.calls = append(f.calls, op+" "+key.Account)
	return f.faults[op+" "+key.Account]
}

func (f *faultyStore) Exists(ctx context.Context, key secretstore.Key) (bool, error) {
	if err := f.hit("exists", key); err != nil {
		return false, err
	}
	return f.Memory.Exists(ctx, key)
}

func (f *faultyStore) Load(ctx context.Context, key secretstore.Key) ([]byte, error) {
	if err := f.hit("load", key); err != nil {
		return nil, err
	}
	return f.Memory.Load(ctx, key)
}

func (f *faultyStore) Save(ctx context.Context, key secretstore.Key, secret []byte) error {
	if err := f.hit("save", key); err != nil {
		return err
	}
	return f.Memory.Save(ctx, key, secret)
}

func (f *faultyStore) Delete(ctx context.Context, key secretstore.Key) error {
	if err := f.hit("delete", key); err != nil {
		return err
	}
	if f.sticky[key.Account] {
		return nil
	}
	return f.Memory.Delete(ctx, key)
}

// nativeHarness runs the command tree over the production store adapter and an
// in-memory backend.
type nativeHarness struct {
	*harness
	backend *faultyStore
	opens   int
}

func newNativeHarness(t *testing.T, goos string, envs map[string]string) *nativeHarness {
	t.Helper()
	n := &nativeHarness{backend: &faultyStore{
		Memory: secretstoretest.NewMemory(secretstore.Options{MaxSecretBytes: 8 << 10}),
		faults: map[string]error{},
		sticky: map[string]bool{},
	}}
	store := auth.NewNativeStore(func(context.Context, secretstore.Options) (secretstore.Store, error) {
		n.opens++
		return n.backend, nil
	}, goos)
	n.harness = newHarness(t, envs, store)
	n.app.goos = goos
	return n
}

// invoke runs one command as a new process would: nothing cached in memory
// carries over, only the registry file and the credential store.
func (n *nativeHarness) invoke(args ...string) errx.Code {
	n.t.Helper()
	n.app.registry = auth.NewRegistry()
	n.app.client = nil
	return n.run(args...)
}

func (n *nativeHarness) login(account string) {
	n.t.Helper()
	if code := n.invoke("--account", account, "auth", "login", "--api-key", exampleKey, "--token", exampleToken); code != errx.CodeOK {
		n.t.Fatalf("login %s: exit %d (%s)", account, code, n.out())
	}
}

func (n *nativeHarness) seed(item, value string) {
	n.t.Helper()
	key := secretstore.Key{Service: "trello-cli", Account: item}
	if err := n.backend.Memory.Save(context.Background(), key, []byte(value)); err != nil {
		n.t.Fatalf("seed %s: %v", item, err)
	}
}

func (n *nativeHarness) has(item string) bool {
	n.t.Helper()
	ok, err := n.backend.Memory.Exists(context.Background(), secretstore.Key{Service: "trello-cli", Account: item})
	if err != nil {
		n.t.Fatalf("exists %s: %v", item, err)
	}
	return ok
}

func (n *nativeHarness) writeRegistry(content string) {
	n.t.Helper()
	path := auth.NewRegistry().Path()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		n.t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		n.t.Fatalf("write registry: %v", err)
	}
}

func (n *nativeHarness) registered() []string { return auth.NewRegistry().List() }

type envelope struct {
	OK   bool `json:"ok"`
	V    int  `json:"v"`
	Data struct {
		Account         string `json:"account"`
		DryRun          bool   `json:"dryRun"`
		OldEntryRemoval string `json:"oldEntryRemoval"`
	} `json:"data"`
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Hint string `json:"hint"`
}

func (n *nativeHarness) envelope() envelope {
	n.t.Helper()
	var e envelope
	if err := json.Unmarshal([]byte(n.out()), &e); err != nil {
		n.t.Fatalf("stdout is not an envelope: %v\n%s", err, n.out())
	}
	if e.V != errx.EnvelopeVersion {
		n.t.Errorf("v = %d, want %d", e.V, errx.EnvelopeVersion)
	}
	return e
}

// failure asserts a failed run and returns its envelope.
func (n *nativeHarness) failure(got errx.Code, reason string, code errx.Code) envelope {
	n.t.Helper()
	if got != code {
		n.t.Fatalf("exit code = %d, want %d (%s)", got, code, n.out())
	}
	e := n.envelope()
	if e.OK || e.Error.Code != reason {
		n.t.Errorf("ok = %v, error.code = %q, want false and %q", e.OK, e.Error.Code, reason)
	}
	if strings.Contains(n.out()+n.err(), exampleToken) {
		n.t.Error("the output carries the token")
	}
	return e
}

func (n *nativeHarness) success(got errx.Code) envelope {
	n.t.Helper()
	if got != errx.CodeOK {
		n.t.Fatalf("exit code = %d, want 0 (%s)", got, n.out())
	}
	e := n.envelope()
	if !e.OK {
		n.t.Errorf("ok = false with exit 0: %s", n.out())
	}
	if strings.Contains(n.out()+n.err(), exampleToken) {
		n.t.Error("the output carries the token")
	}
	return e
}

func TestLogoutAndOldEntries(t *testing.T) {
	const (
		linuxRemoval   = "unlock the keyring, then run 'secret-tool clear service trello-cli username account:work'"
		windowsRemoval = "remove the Generic Credential named 'trello-cli:account:work' in Windows Credential Manager"
		revoke         = "; then revoke that token in Trello and use a new one"
		message        = `the current entry and the name of account "work" were removed, but an entry stored by an older trello-cli may remain; the name is forgotten, and a later logout does not show that the old entry is gone`
	)
	tests := []struct {
		name string
		goos string
		// registry is the file that exists before this build runs.
		registry string
		// login logs in with this build before logging out.
		login bool
		// wantNote is what that login reports about an old entry.
		wantNote string
		// wantRemoval is set when logout must report the old entry.
		wantRemoval string
	}{
		{name: "linux login of a new name leaves nothing to report", goos: "linux", login: true},
		{name: "windows login of a new name leaves nothing to report", goos: "windows", login: true},
		{name: "darwin older account is removed outright", goos: "darwin", registry: olderRegistry, login: true},
		{name: "darwin older account without a new login", goos: "darwin", registry: olderRegistry},
		{name: "linux older account", goos: "linux", registry: olderRegistry, wantRemoval: linuxRemoval},
		{name: "windows older account", goos: "windows", registry: olderRegistry, wantRemoval: windowsRemoval},
		{name: "linux login again does not vouch for an older account", goos: "linux", registry: olderRegistry, login: true, wantNote: linuxRemoval, wantRemoval: linuxRemoval},
		{name: "windows login again does not vouch for an older account", goos: "windows", registry: olderRegistry, login: true, wantNote: windowsRemoval, wantRemoval: windowsRemoval},
		{name: "linux login over a damaged registry", goos: "linux", registry: "not json", login: true, wantNote: linuxRemoval, wantRemoval: linuxRemoval},
		{name: "windows login over an other-version registry", goos: "windows", registry: `{"version":9}`, login: true, wantNote: windowsRemoval, wantRemoval: windowsRemoval},
		{name: "linux name the tool never knew", goos: "linux"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, tt.goos, nil)
			if tt.registry != "" {
				n.writeRegistry(tt.registry)
			}
			if tt.login {
				n.login("work")
				want := ""
				if tt.wantNote != "" {
					want = "an entry stored by an older trello-cli may remain: " + tt.wantNote
				}
				if got := n.envelope().Data.OldEntryRemoval; got != want {
					t.Errorf("oldEntryRemoval = %q, want %q", got, want)
				}
			} else {
				n.seed("account:work", storedValue)
			}

			got := n.invoke("--account", "work", "auth", "logout")
			if tt.wantRemoval == "" {
				n.success(got)
			} else {
				e := n.failure(got, "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
				if e.Error.Message != message {
					t.Errorf("message = %q, want %q", e.Error.Message, message)
				}
				if want := tt.wantRemoval + revoke; e.Hint != want {
					t.Errorf("hint = %q, want %q", e.Hint, want)
				}
			}
			if n.has("account:work") {
				t.Error("the current item is still stored")
			}
			if names := n.registered(); slices.Contains(names, "work") {
				t.Errorf("the name is still registered: %v", names)
			}
			// The name is forgotten, so there is nothing left to report.
			n.success(n.invoke("--account", "work", "auth", "logout"))
		})
	}
}

// An older version may register another spelling of a name after its logout,
// and on Windows that item answers to both.
func TestLogoutAfterAnOlderVersionRegistersAnotherSpelling(t *testing.T) {
	n := newNativeHarness(t, "windows", nil)
	n.writeRegistry(`{"version":1,"accounts":["work"]}`)
	n.failure(n.invoke("--account", "work", "auth", "logout"), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)

	n.writeRegistry(`{"version":1,"accounts":["Work"]}`)
	e := n.failure(n.invoke("--account", "work", "auth", "logout"), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
	if want := `may be the old entry of account "Work"`; !strings.Contains(e.Hint, want) {
		t.Errorf("hint = %q, want it to contain %q", e.Hint, want)
	}

	n.failure(n.invoke("--account", "Work", "auth", "logout"), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
	n.success(n.invoke("--account", "work", "auth", "logout"))
}

// Two spellings from an older version are separate current accounts, so logging
// one out must never advise removing the other. Only Windows, whose older
// entries ignored case, may mention it, and does so from the first warning.
func TestLogoutNeverAdvisesRemovingAnotherSpelling(t *testing.T) {
	const otherNote = `may be the old entry of account "Work", whose current login is separate and stays`
	tests := []struct {
		goos string
		// windows is set when the warning names the other spelling and repeats.
		windows bool
	}{
		{goos: "linux"},
		{goos: "windows", windows: true},
	}
	for _, tt := range tests {
		t.Run(tt.goos, func(t *testing.T) {
			logout := func(accounts string) (*nativeHarness, envelope) {
				n := newNativeHarness(t, tt.goos, nil)
				n.writeRegistry(`{"version":1,"accounts":` + accounts + `}`)
				return n, n.failure(n.invoke("--account", "work", "auth", "logout"), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
			}
			_, alone := logout(`["work"]`)
			n, first := logout(`["work","Work"]`)

			texts := []string{first.Error.Message, first.Hint}
			got := n.invoke("--account", "work", "auth", "logout")
			if tt.windows {
				e := n.failure(got, "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
				texts = append(texts, e.Error.Message, e.Hint)
				for _, hint := range []string{first.Hint, e.Hint} {
					if !strings.Contains(hint, otherNote) {
						t.Errorf("hint = %q, want it to contain %q", hint, otherNote)
					}
				}
			} else {
				n.success(got)
				if first.Error.Message != alone.Error.Message || first.Hint != alone.Hint {
					t.Errorf("another spelling changed the warning: %q / %q", first.Error.Message, first.Hint)
				}
			}
			for _, text := range texts {
				for _, banned := range []string{"will succeed", "auth logout", "log out"} {
					if strings.Contains(text, banned) {
						t.Errorf("warning contains %q: %q", banned, text)
					}
				}
			}
			if !slices.Contains(n.registered(), "Work") {
				t.Error("the other account lost its registration")
			}
		})
	}
}

// A name whose old item may still exist must not become "new" again by any
// route.
func TestOldEntryMarkIsNeverRestored(t *testing.T) {
	const note = "an entry stored by an older trello-cli may remain: "
	tests := []struct {
		name     string
		registry string
		// arrange leaves account logged in, or renamed into.
		arrange func(*nativeHarness)
		account string
	}{
		{
			name:     "logout then login of an older name",
			registry: olderRegistry,
			arrange: func(n *nativeHarness) {
				n.failure(n.invoke("--account", "work", "auth", "logout"), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
				n.login("work")
				if got := n.envelope().Data.OldEntryRemoval; !strings.HasPrefix(got, note) {
					n.t.Errorf("oldEntryRemoval = %q, want the note", got)
				}
			},
			account: "work",
		},
		{
			name:     "rename into a forgotten name",
			registry: olderRegistry,
			arrange: func(n *nativeHarness) {
				n.failure(n.invoke("--account", "work", "auth", "logout"), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
				n.login("other")
				n.success(n.invoke("auth", "rename", "other", "work"))
			},
			account: "work",
		},
		{
			name:     "a second login after a damaged file was replaced",
			registry: "not json",
			arrange: func(n *nativeHarness) {
				n.login("first")
				n.login("second")
				if got := n.envelope().Data.OldEntryRemoval; !strings.HasPrefix(got, note) {
					n.t.Errorf("oldEntryRemoval = %q, want the note", got)
				}
			},
			account: "second",
		},
	}
	for _, goos := range []string{"linux", "windows"} {
		for _, tt := range tests {
			t.Run(goos+"/"+tt.name, func(t *testing.T) {
				n := newNativeHarness(t, goos, nil)
				n.writeRegistry(tt.registry)
				tt.arrange(n)

				n.failure(n.invoke("--account", tt.account, "auth", "logout"), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
			})
		}
	}
}

// The pre-accounts item is a second name the default account may be stored
// under.
func TestDefaultAccountAlsoNamesThePreAccountsItem(t *testing.T) {
	tests := []struct {
		goos    string
		removal string
	}{
		{"linux", "unlock the keyring, then run 'secret-tool clear service trello-cli username account:default', and 'secret-tool clear service trello-cli username credentials'"},
		{"windows", "remove the Generic Credential named 'trello-cli:account:default' in Windows Credential Manager, and 'trello-cli:credentials' if it is there"},
	}
	for _, tt := range tests {
		t.Run(tt.goos, func(t *testing.T) {
			n := newNativeHarness(t, tt.goos, nil)
			n.writeRegistry(`{"version":1,"default":"default","accounts":["default"]}`)

			n.login("default")
			want := "an entry stored by an older trello-cli may remain: " + tt.removal
			if got := n.envelope().Data.OldEntryRemoval; got != want {
				t.Errorf("oldEntryRemoval = %q, want %q", got, want)
			}
			e := n.failure(n.invoke("auth", "logout"), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
			if want := tt.removal + "; then revoke that token in Trello and use a new one"; e.Hint != want {
				t.Errorf("hint = %q, want %q", e.Hint, want)
			}
		})
	}
}

func TestLogoutDryRunKeepsAnOlderAccount(t *testing.T) {
	n := newNativeHarness(t, "linux", nil)
	n.writeRegistry(olderRegistry)
	n.seed("account:work", storedValue)

	if e := n.success(n.invoke("--account", "work", "--dry-run", "auth", "logout")); !e.Data.DryRun {
		t.Errorf("not marked as a dry run: %s", n.out())
	}
	if !n.has("account:work") || !slices.Contains(n.registered(), "work") {
		t.Error("a dry run removed something")
	}
}

// Naming the note in --fields must not fail after the credential was written.
func TestLoginOldEntryFieldIsAlwaysSelectable(t *testing.T) {
	tests := []struct {
		name string
		goos string
	}{
		{"with nothing to report on darwin", "darwin"},
		{"with nothing to report for a new name on linux", "linux"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, tt.goos, nil)
			n.success(n.invoke("--fields", "account,oldEntryRemoval", "auth", "login",
				"--api-key", exampleKey, "--token", exampleToken))
		})
	}
}

func TestLogoutNeverReportsSuccessOverAStoredSecret(t *testing.T) {
	denied := &secretstore.Error{Op: "delete", Backend: "keychain", Kind: secretstore.KindAccessDenied}
	locked := &secretstore.Error{Op: "delete", Backend: "secretservice", Kind: secretstore.KindInteractionRequired}
	const keychainHint = "remove the item with service 'trello-cli' and account 'account:work' in Keychain Access, then re-run the command"

	tests := []struct {
		name    string
		goos    string
		account string
		fault   string
		failure error
		sticky  string
		reason  string
		hint    string
	}{
		{name: "delete denied", goos: "darwin", account: "work", fault: "delete account:work", failure: denied, reason: "KEYRING_WRITE_DENIED", hint: keychainHint},
		{name: "verification denied does not suggest logging in", goos: "darwin", account: "work", fault: "exists account:work", failure: denied, reason: "KEYRING_WRITE_DENIED", hint: keychainHint},
		{name: "keyring locked on an older account", goos: "linux", account: "work", fault: "delete account:work", failure: locked, reason: "KEYRING_LOCKED", hint: "unlock the keychain or keyring, then retry"},
		{name: "item survives delete", goos: "darwin", account: "work", sticky: "account:work", reason: "KEYRING_DELETE_INCOMPLETE", hint: "run 'trello-cli auth logout --account work' again"},
		{name: "legacy item survives delete", goos: "darwin", account: "default", sticky: "credentials", reason: "KEYRING_DELETE_INCOMPLETE", hint: "run 'trello-cli auth logout --account default' again"},
		{
			name: "legacy delete denied", goos: "darwin", account: "default", fault: "delete credentials", failure: denied,
			reason: "KEYRING_WRITE_DENIED",
			hint:   "remove the item with service 'trello-cli' and account 'credentials' in Keychain Access, then re-run the command",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, tt.goos, nil)
			// An older registry, so that a failure is not masked by the
			// old-entry report on linux.
			n.writeRegistry(`{"version":1,"accounts":["` + tt.account + `"]}`)
			n.seed("account:"+tt.account, storedValue)
			if tt.account == auth.DefaultAccount {
				n.seed("credentials", "old")
			}
			if tt.fault != "" {
				n.backend.faults[tt.fault] = tt.failure
			}
			if tt.sticky != "" {
				n.backend.sticky[tt.sticky] = true
			}

			e := n.failure(n.invoke("--account", tt.account, "auth", "logout"), tt.reason, errx.CodeAuth)
			if e.Hint != tt.hint {
				t.Errorf("hint = %q, want %q", e.Hint, tt.hint)
			}
			if !slices.Contains(n.registered(), tt.account) {
				t.Error("the name was forgotten although removal failed")
			}
		})
	}
}

func TestRenameRefusesAnOlderAccount(t *testing.T) {
	tests := []struct {
		name string
		goos string
		args []string
	}{
		{"linux", "linux", []string{"auth", "rename", "work", "new"}},
		{"linux dry run promises nothing", "linux", []string{"--dry-run", "auth", "rename", "work", "new"}},
		{"windows", "windows", []string{"auth", "rename", "work", "new"}},
		{"windows dry run promises nothing", "windows", []string{"--dry-run", "auth", "rename", "work", "new"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, tt.goos, nil)
			n.writeRegistry(olderRegistry)
			n.seed("account:work", storedValue)

			e := n.failure(n.invoke(tt.args...), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
			if want := "run 'trello-cli auth login --account new', then 'trello-cli auth logout --account work'"; e.Hint != want {
				t.Errorf("hint = %q, want %q", e.Hint, want)
			}
			if len(n.backend.calls) != 0 {
				t.Errorf("a refused rename used the store: %v", n.backend.calls)
			}
			if names := n.registered(); !slices.Equal(names, []string{"work"}) {
				t.Errorf("registered = %v, want [work]", names)
			}
		})
	}
}

func TestRenameSucceeds(t *testing.T) {
	tests := []struct {
		name string
		goos string
		// older starts from a registry without marks.
		older bool
	}{
		{"linux account logged in by this build", "linux", false},
		{"windows account logged in by this build", "windows", false},
		{"darwin older account", "darwin", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, tt.goos, nil)
			if tt.older {
				n.writeRegistry(olderRegistry)
				n.seed("account:work", storedValue)
			} else {
				n.login("work")
			}

			n.success(n.invoke("auth", "rename", "work", "new"))
			if n.has("account:work") || !n.has("account:new") {
				t.Error("the item did not move")
			}
			// The new name was written by this build, so it has no old item.
			n.success(n.invoke("--account", "new", "auth", "logout"))
		})
	}
}

func TestRenameFailureKeepsTheOldItem(t *testing.T) {
	denied := &secretstore.Error{Op: "exists", Backend: "keychain", Kind: secretstore.KindAccessDenied}
	deniedHint := func(item string) string {
		return "remove the item with service 'trello-cli' and account '" + item + "' in Keychain Access, then re-run the command"
	}
	tests := []struct {
		name     string
		from, to string
		fault    string
		sticky   string
		legacy   bool
		reason   string
		code     errx.Code
		hint     string
		// wantNames is the registry afterwards.
		wantNames []string
		// wantOldGone is set where the failure comes after the old item was
		// already deleted.
		wantOldGone bool
	}{
		{
			name: "save denied", from: "work", to: "new", fault: "save account:new",
			reason: "KEYRING_WRITE_DENIED", code: errx.CodeAuth, hint: deniedHint("account:new"), wantNames: []string{"work"},
		},
		{
			name: "removal of the old item denied", from: "work", to: "new", fault: "delete account:work",
			reason: "KEYRING_WRITE_DENIED", code: errx.CodeAuth, hint: deniedHint("account:work"), wantNames: []string{"new", "work"},
		},
		{
			name: "old item survives removal", from: "work", to: "new", sticky: "account:work",
			reason: "KEYRING_DELETE_INCOMPLETE", code: errx.CodeAuth, hint: "run 'trello-cli auth logout --account work' again", wantNames: []string{"new", "work"},
		},
		{
			name: "removal check denied does not suggest logging in", from: "work", to: "new", fault: "exists account:work",
			reason: "KEYRING_WRITE_DENIED", code: errx.CodeAuth, hint: deniedHint("account:work"), wantNames: []string{"new", "work"},
			wantOldGone: true,
		},
		{
			name: "legacy check denied while saving default", from: "work", to: "default", fault: "exists credentials",
			reason: "KEYRING_WRITE_DENIED", code: errx.CodeAuth, hint: deniedHint("credentials"), wantNames: []string{"work"},
		},
		{
			name: "legacy check denied while removing default", from: "default", to: "new", fault: "exists credentials",
			reason: "KEYRING_WRITE_DENIED", code: errx.CodeAuth, hint: deniedHint("credentials"), wantNames: []string{"default", "new"},
		},
		{
			name: "legacy item already holds default", from: "work", to: "default", legacy: true,
			reason: "ACCOUNT_EXISTS", code: errx.CodeUsage,
			hint: "run 'trello-cli auth logout --account default' first if you mean to replace it", wantNames: []string{"work"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, "darwin", nil)
			n.writeRegistry(`{"version":1,"accounts":["` + tt.from + `"]}`)
			n.seed("account:"+tt.from, storedValue)
			if tt.legacy {
				n.seed("credentials", "old")
			}
			if tt.fault != "" {
				n.backend.faults[tt.fault] = denied
			}
			if tt.sticky != "" {
				n.backend.sticky[tt.sticky] = true
			}

			e := n.failure(n.invoke("auth", "rename", tt.from, tt.to), tt.reason, tt.code)
			if e.Hint != tt.hint {
				t.Errorf("hint = %q, want %q", e.Hint, tt.hint)
			}
			if got := n.has("account:" + tt.from); got == tt.wantOldGone {
				t.Errorf("old item present = %v, want %v", got, !tt.wantOldGone)
			}
			if names := n.registered(); !slices.Equal(names, tt.wantNames) {
				t.Errorf("registered = %v, want %v", names, tt.wantNames)
			}
		})
	}
}

func TestRenameOfARegisteredNameWithNothingStored(t *testing.T) {
	n := newNativeHarness(t, "darwin", nil)
	n.writeRegistry(olderRegistry)

	e := n.failure(n.invoke("auth", "rename", "work", "new"), "KEYRING_RELOGIN_REQUIRED", errx.CodeAuth)
	if want := "run 'trello-cli auth login --account work'"; e.Hint != want {
		t.Errorf("hint = %q, want %q", e.Hint, want)
	}
	if n.has("account:new") || !slices.Equal(n.registered(), []string{"work"}) {
		t.Error("an empty rename wrote something")
	}
}

func TestStatusAndCheckOfARegisteredNameWithNothingStored(t *testing.T) {
	const (
		login = "run 'trello-cli auth login --account work'"
		linux = "unlock the keyring and retry; if it still fails, run 'trello-cli auth login --account work'"
	)
	tests := []struct {
		name string
		goos string
		args []string
		hint string
	}{
		{"list check", "darwin", []string{"auth", "list", "--check"}, login},
		{"list check on linux", "linux", []string{"auth", "list", "--check"}, linux},
		{"status does not claim there is no account", "darwin", []string{"auth", "status"}, login},
		{"named status on linux", "linux", []string{"--account", "work", "auth", "status"}, linux},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, tt.goos, nil)
			n.writeRegistry(olderRegistry)

			e := n.failure(n.invoke(tt.args...), "KEYRING_RELOGIN_REQUIRED", errx.CodeAuth)
			if e.Hint != tt.hint {
				t.Errorf("hint = %q, want %q", e.Hint, tt.hint)
			}
			// The name alone is still listed without reading the store.
			if got := n.invoke("auth", "list"); got != errx.CodeOK {
				t.Errorf("auth list exit = %d, want 0", got)
			}
		})
	}
}

func TestLoginOverAnOldEntry(t *testing.T) {
	tests := []struct {
		name    string
		account string
		item    string
		value   string
	}{
		{"old value under the current name", "work", "account:work", `{"api_key":"old-key","token":"old-token"}`},
		{"pre-accounts item for default", "default", "credentials", `{"api_key":"old-key","token":"old-token"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, "darwin", nil)
			n.seed(tt.item, tt.value)

			e := n.failure(n.invoke("--account", tt.account, "auth", "status"), "KEYRING_RELOGIN_REQUIRED", errx.CodeAuth)
			if want := "run 'trello-cli auth login --account " + tt.account + "'"; e.Hint != want {
				t.Errorf("hint = %q, want %q", e.Hint, want)
			}
			n.login(tt.account)
			n.success(n.invoke("--account", tt.account, "auth", "status"))
			if n.has("credentials") {
				t.Error("the pre-accounts item survived login")
			}
		})
	}
}

func TestFailedLoginRegistersNothing(t *testing.T) {
	denied := &secretstore.Error{Op: "save", Backend: "keychain", Kind: secretstore.KindAccessDenied}
	n := newNativeHarness(t, "darwin", nil)
	n.seed("credentials", "old")
	n.backend.faults["save account:default"] = denied

	n.failure(n.invoke("auth", "login", "--api-key", exampleKey, "--token", exampleToken),
		"KEYRING_WRITE_DENIED", errx.CodeAuth)
	if n.has("account:default") {
		t.Error("a failed login wrote the new item")
	}
	if !n.has("credentials") {
		t.Error("a failed write removed the pre-accounts item")
	}
	if names := n.registered(); len(names) != 0 {
		t.Errorf("a failed login registered %v", names)
	}
}

func TestLoginKeepsTheNewCredentialsWhenTheLegacyItemStays(t *testing.T) {
	const hint = "the new credentials are stored; run 'trello-cli auth login --account default' again to remove the old entry ('trello-cli auth logout --account default' removes it together with the new credentials)"
	tests := []struct {
		name    string
		failure error
		reason  string
		code    errx.Code
		hint    string
	}{
		{
			name:    "removal denied",
			failure: &secretstore.Error{Op: "delete", Backend: "keychain", Kind: secretstore.KindAccessDenied},
			reason:  "KEYRING_WRITE_DENIED", code: errx.CodeAuth,
			hint: hint + "; or remove the item with service 'trello-cli' and account 'credentials' in Keychain Access",
		},
		{name: "removal timed out", failure: context.DeadlineExceeded, reason: "TIMEOUT", code: errx.CodeRetryable, hint: hint},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, "darwin", nil)
			n.seed("credentials", "old")
			n.backend.faults["delete credentials"] = tt.failure

			e := n.failure(n.invoke("auth", "login", "--api-key", exampleKey, "--token", exampleToken), tt.reason, tt.code)
			if e.Hint != tt.hint {
				t.Errorf("hint = %q, want %q", e.Hint, tt.hint)
			}
			if !n.has("account:default") || !n.has("credentials") {
				t.Error("want both the new item and the legacy item")
			}
			if names := n.registered(); !slices.Equal(names, []string{"default"}) {
				t.Errorf("registered = %v, want [default]", names)
			}
		})
	}
}

// Every change of stored credentials waits for the write lock, and gives up
// without touching anything. The commands run side by side so that the whole
// test waits out the lock once.
func TestCredentialChangesRefuseWhileAnotherProcessHoldsTheLock(t *testing.T) {
	tests := []struct {
		name string
		args []string
		n    *nativeHarness
		got  errx.Code
	}{
		{name: "login", args: []string{"--account", "new", "auth", "login", "--api-key", exampleKey, "--token", exampleToken}},
		{name: "logout", args: []string{"--account", "work", "auth", "logout"}},
		{name: "rename", args: []string{"auth", "rename", "work", "new"}},
		{name: "default", args: []string{"auth", "default", "home"}},
	}
	const seed = `{"version":1,"default":"work","accounts":["home","work"]}`
	for i := range tests {
		tt := &tests[i]
		tt.n = newNativeHarness(t, "darwin", nil)
		tt.n.writeRegistry(seed)
		tt.n.app.registry = auth.NewRegistry()
		lock := filepath.Join(filepath.Dir(tt.n.app.registry.Path()), "credentials.lock")
		unlock, err := lockfile.Exclusive(context.Background(), lock, 0)
		if err != nil {
			t.Fatalf("take the lock: %v", err)
		}
		t.Cleanup(unlock)

		// Before the environment moves on to the next command's directory.
		tt.n.success(tt.n.run(append([]string{"--dry-run"}, tt.args...)...))
	}

	var wg sync.WaitGroup
	for i := range tests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tests[i].got = tests[i].n.run(tests[i].args...)
		}()
	}
	wg.Wait()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.n.t = t
			tt.n.failure(tt.got, "KEYRING_CONTENDED", errx.CodeRetryable)
			if tt.n.opens != 0 || len(tt.n.backend.calls) != 0 {
				t.Errorf("the store was used: %d opens, %v", tt.n.opens, tt.n.backend.calls)
			}
			raw, err := os.ReadFile(tt.n.app.registry.Path())
			if err != nil || string(raw) != seed {
				t.Errorf("registry = %s (%v), want it untouched", raw, err)
			}
		})
	}
}

func TestCredentialChangesReleaseTheLock(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"logout", []string{"--account", "work", "auth", "logout"}},
		{"rename", []string{"auth", "rename", "work", "new"}},
		{"default", []string{"auth", "default", "work"}},
		{"a refused rename", []string{"auth", "rename", "absent", "new"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, "darwin", nil)
			n.login("work")
			n.invoke(tt.args...)

			lock := filepath.Join(filepath.Dir(auth.NewRegistry().Path()), "credentials.lock")
			unlock, err := lockfile.Exclusive(context.Background(), lock, 0)
			if err != nil {
				t.Fatalf("the lock is still held: %v", err)
			}
			unlock()
		})
	}
}

func TestLogoutOfANameTooLongToAddress(t *testing.T) {
	long := strings.Repeat("a", 121)
	removal := map[string]string{
		"darwin":  "remove the item with service 'trello-cli' and account 'account:" + long + "' in Keychain Access",
		"linux":   "unlock the keyring, then run 'secret-tool clear service trello-cli username account:" + long + "'",
		"windows": "remove the Generic Credential named 'trello-cli:account:" + long + "' in Windows Credential Manager",
	}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos+"/a registered name is forgotten and reported", func(t *testing.T) {
			n := newNativeHarness(t, goos, nil)
			n.writeRegistry(`{"version":1,"default":"` + long + `","accounts":["` + long + `"]}`)

			n.success(n.invoke("--account", long, "--dry-run", "auth", "logout"))
			if !slices.Contains(n.registered(), long) {
				t.Fatal("a dry run forgot the name")
			}
			e := n.failure(n.invoke("--account", long, "auth", "logout"), "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
			if want := removal[goos] + "; then revoke that token in Trello and use a new one"; e.Hint != want {
				t.Errorf("hint = %q, want %q", e.Hint, want)
			}
			if n.opens != 0 || len(n.backend.calls) != 0 {
				t.Errorf("the store was used: %d opens, %v", n.opens, n.backend.calls)
			}
			if names := n.registered(); len(names) != 0 {
				t.Errorf("still registered: %v", names)
			}
			// Now unregistered, it is just an invalid name: still no success.
			n.failure(n.invoke("--account", long, "auth", "logout"), "USAGE", errx.CodeUsage)
		})
	}

	refused := []struct {
		name     string
		registry string
		args     []string
	}{
		{"login", `{"version":1,"accounts":["` + long + `"]}`, []string{"--account", long, "auth", "login", "--api-key", exampleKey, "--token", exampleToken}},
		{"rename from", `{"version":1,"accounts":["` + long + `"]}`, []string{"auth", "rename", long, "new"}},
		{"rename to", olderRegistry, []string{"auth", "rename", "work", long}},
	}
	for _, tt := range refused {
		t.Run(tt.name+" still refuses the length", func(t *testing.T) {
			n := newNativeHarness(t, "darwin", nil)
			n.writeRegistry(tt.registry)

			n.failure(n.invoke(tt.args...), "USAGE", errx.CodeUsage)
			if len(n.backend.calls) != 0 {
				t.Errorf("the store was used: %v", n.backend.calls)
			}
		})
	}
}

func TestLogoutOfAnUnregisteredNameAfterNamesWereLost(t *testing.T) {
	const clean = `{"version":1,"accounts":[]}`
	tests := []struct {
		name     string
		registry string
		record   string
	}{
		{name: "damaged registry", registry: "not json"},
		{name: "registry of another version", registry: `{"version":9}`},
		{name: "names recorded as lost", registry: clean, record: `{"version":1,"namesLost":true}`},
		{name: "damaged record", registry: clean, record: "not json"},
	}
	for _, goos := range []string{"linux", "windows", "darwin"} {
		for _, tt := range tests {
			t.Run(goos+"/"+tt.name, func(t *testing.T) {
				n := newNativeHarness(t, goos, nil)
				n.writeRegistry(tt.registry)
				if tt.record != "" {
					path := filepath.Join(filepath.Dir(auth.NewRegistry().Path()), "old-entries.json")
					if err := os.WriteFile(path, []byte(tt.record), 0o600); err != nil {
						t.Fatalf("write record: %v", err)
					}
				}

				got := n.invoke("--account", "work", "auth", "logout")
				if goos == "darwin" {
					n.success(got)
					return
				}
				n.failure(got, "KEYRING_OLD_ENTRY_REMAINS", errx.CodeAuth)
				n.success(n.invoke("--account", "work", "auth", "logout"))
			})
		}
	}
}

func TestMigrateKeychainIsRetired(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		args []string
	}{
		{name: "bare", args: []string{"auth", "migrate-keychain"}},
		{name: "with an account", args: []string{"--account", "work", "auth", "migrate-keychain"}},
		{name: "dry run", args: []string{"--dry-run", "auth", "migrate-keychain"}},
		{name: "dry run with an account", args: []string{"--dry-run", "--account", "work", "auth", "migrate-keychain"}},
		{name: "read-only mode", env: map[string]string{"TRELLO_CLI_READONLY": "1"}, args: []string{"auth", "migrate-keychain"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, "darwin", tt.env)

			e := n.failure(n.invoke(tt.args...), "KEYCHAIN_MIGRATION_RETIRED", errx.CodeAuth)
			if want := "run 'trello-cli auth login --account NAME' to store that account's credentials again"; e.Hint != want {
				t.Errorf("hint = %q, want %q", e.Hint, want)
			}
			if n.opens != 0 || len(n.backend.calls) != 0 {
				t.Errorf("the store was used: %d opens, %v", n.opens, n.backend.calls)
			}
			if _, err := os.Stat(auth.NewRegistry().Path()); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the registry was touched: %v", err)
			}
		})
	}

	t.Run("an extra argument is still a usage error", func(t *testing.T) {
		n := newNativeHarness(t, "darwin", nil)
		n.failure(n.invoke("auth", "migrate-keychain", "extra"), "USAGE", errx.CodeUsage)
	})
}

func TestEnvironmentCredentialsOpenNoStore(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"5f","username":"nik"}`))
	}))
	defer srv.Close()

	tests := []struct {
		name string
		args []string
	}{
		{"a data command", []string{"me"}},
		{"auth status", []string{"auth", "status"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newNativeHarness(t, "linux", map[string]string{
				auth.EnvAPIKey:        exampleKey,
				auth.EnvToken:         exampleToken,
				auth.EnvAccount:       "work",
				"TRELLO_CLI_BASE_URL": srv.URL,
			})
			n.writeRegistry(olderRegistry)

			n.success(n.invoke(tt.args...))
			if n.opens != 0 {
				t.Errorf("the store was opened %d times", n.opens)
			}
		})
	}
}

func TestNewAppUsesTheNativeStore(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if _, ok := NewApp().store.(*auth.NativeStore); !ok {
		t.Errorf("NewApp store = %T, want *auth.NativeStore", NewApp().store)
	}
}
