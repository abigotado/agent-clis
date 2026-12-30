package auth

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/abigotado/agent-clis/core/secretstore"
	"github.com/abigotado/agent-clis/core/secretstore/secretstoretest"
	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
)

const (
	testAPIKey = "example-key-3456"
	testToken  = "example-token-sentinel"
	// storedPrefix and legacyItem are spelled out rather than taken from the
	// production constants: an already stored item depends on both.
	storedPrefix = "trello-cli:credential:v1\x00"
	legacyItem   = "credentials"
	workItem     = "account:work"
	storedWork   = storedPrefix + `{"api_key":"example-key-3456","token":"example-token-sentinel"}`
)

func testCreds() Credentials { return Credentials{APIKey: testAPIKey, Token: testToken} }

func nativeKey(item string) secretstore.Key {
	return secretstore.Key{Service: "trello-cli", Account: item}
}

// faultStore is core's in-memory store with faults aimed at one operation on
// one item, which Memory.SetErr cannot express.
type faultStore struct {
	*secretstoretest.Memory
	// faults is keyed by "<op> <item>".
	faults map[string]error
	// sticky names items whose Delete reports success and removes nothing.
	sticky map[string]bool
	calls  []string
}

func (f *faultStore) hit(op string, key secretstore.Key) error {
	f.calls = append(f.calls, op+" "+key.Account)
	return f.faults[op+" "+key.Account]
}

func (f *faultStore) Exists(ctx context.Context, key secretstore.Key) (bool, error) {
	if err := f.hit("exists", key); err != nil {
		return false, err
	}
	return f.Memory.Exists(ctx, key)
}

func (f *faultStore) Load(ctx context.Context, key secretstore.Key) ([]byte, error) {
	if err := f.hit("load", key); err != nil {
		return nil, err
	}
	return f.Memory.Load(ctx, key)
}

func (f *faultStore) Save(ctx context.Context, key secretstore.Key, secret []byte) error {
	if err := f.hit("save", key); err != nil {
		return err
	}
	return f.Memory.Save(ctx, key, secret)
}

func (f *faultStore) Delete(ctx context.Context, key secretstore.Key) error {
	if err := f.hit("delete", key); err != nil {
		return err
	}
	if f.sticky[key.Account] {
		return nil
	}
	return f.Memory.Delete(ctx, key)
}

// seed writes an item without going through the fault or call bookkeeping.
func (f *faultStore) seed(t *testing.T, item, value string) {
	t.Helper()
	if err := f.Memory.Save(context.Background(), nativeKey(item), []byte(value)); err != nil {
		t.Fatalf("seed %s: %v", item, err)
	}
}

// stored returns an item's value, and false when there is none.
func (f *faultStore) stored(t *testing.T, item string) (string, bool) {
	t.Helper()
	value, err := f.Memory.Load(context.Background(), nativeKey(item))
	if errors.Is(err, secretstore.ErrNotFound) {
		return "", false
	}
	if err != nil {
		t.Fatalf("read %s: %v", item, err)
	}
	return string(value), true
}

type fixture struct {
	store   *NativeStore
	backend *faultStore
	// openErr, when set, is what the next open returns.
	openErr error
	opened  []secretstore.Options
}

func newFixture(goos string) *fixture {
	f := &fixture{backend: &faultStore{
		Memory: secretstoretest.NewMemory(secretstore.Options{MaxSecretBytes: 8 << 10}),
		faults: map[string]error{},
		sticky: map[string]bool{},
	}}
	f.store = NewNativeStore(func(_ context.Context, opts secretstore.Options) (secretstore.Store, error) {
		f.opened = append(f.opened, opts)
		if f.openErr != nil {
			return nil, f.openErr
		}
		return f.backend, nil
	}, goos)
	return f
}

func contractError(t *testing.T, err error) *errx.Error {
	t.Helper()
	var typed *errx.Error
	if !errors.As(err, &typed) {
		t.Fatalf("error = %v, want an *errx.Error", err)
	}
	return typed
}

func assertContract(t *testing.T, err error, reason string, code errx.Code, hint string) {
	t.Helper()
	typed := contractError(t, err)
	if typed.Reason != reason {
		t.Errorf("error.code = %q, want %q", typed.Reason, reason)
	}
	if typed.Code != code {
		t.Errorf("exit code = %d, want %d", typed.Code, code)
	}
	if typed.Hint != hint {
		t.Errorf("hint = %q, want %q", typed.Hint, hint)
	}
	for _, secret := range []string{testAPIKey, testToken} {
		if strings.Contains(typed.Message+typed.Hint+err.Error(), secret) {
			t.Errorf("the error carries a credential: %q / %q", typed.Message, typed.Hint)
		}
	}
}

func TestNativeStoreRoundTrip(t *testing.T) {
	longName := strings.Repeat("a", 120)
	tests := []struct {
		name    string
		account string
		item    string
		creds   Credentials
		save    func(*NativeStore, context.Context, string, Credentials) error
	}{
		{"rename save is read back", "work", workItem, testCreds(), (*NativeStore).Save},
		{"login save is read back", "work", workItem, testCreds(), (*NativeStore).SaveForLogin},
		{"default account is read back", "default", "account:default", testCreds(), (*NativeStore).SaveForLogin},
		{"120 byte name fits the store's account bound", longName, "account:" + longName, testCreds(), (*NativeStore).Save},
		{
			"JSON escaped and non-ASCII values survive", "work", workItem,
			Credentials{APIKey: "example<&>\"\\", Token: "tökén  \n"}, (*NativeStore).Save,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture("darwin")
			if err := tt.save(f.store, ctx, tt.account, tt.creds); err != nil {
				t.Fatalf("save: %v", err)
			}
			if _, ok := f.backend.stored(t, tt.item); !ok {
				t.Fatalf("no item %q under service trello-cli", tt.item)
			}
			got, err := f.store.Load(ctx, tt.account)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if got != tt.creds {
				t.Errorf("loaded %q/%q, want %q/%q", got.APIKey, got.Token, tt.creds.APIKey, tt.creds.Token)
			}
			if err := f.store.Delete(ctx, tt.account); err != nil {
				t.Fatalf("delete: %v", err)
			}
			if _, ok := f.backend.stored(t, tt.item); ok {
				t.Errorf("item %q survived delete", tt.item)
			}
			got, err = f.store.Load(ctx, tt.account)
			if err != nil || got != (Credentials{}) {
				t.Errorf("load after delete = %v, %v; want a silent miss", got.Valid(), err)
			}
		})
	}
}

// The stored bytes are a compatibility contract with later builds.
func TestNativeStoreWritesTheVersionedFormat(t *testing.T) {
	f := newFixture("darwin")
	if err := f.store.Save(context.Background(), "work", testCreds()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if got, _ := f.backend.stored(t, workItem); got != storedWork {
		t.Errorf("stored value = %q, want %q", got, storedWork)
	}
}

func TestNativeStoreAccountsAreIsolated(t *testing.T) {
	ctx := context.Background()
	f := newFixture("darwin")
	other := Credentials{APIKey: "other-key", Token: "other-token"}
	for account, creds := range map[string]Credentials{"work": testCreds(), "Work": other} {
		if err := f.store.Save(ctx, account, creds); err != nil {
			t.Fatalf("Save(%s): %v", account, err)
		}
	}
	if err := f.store.Delete(ctx, "Work"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got, err := f.store.Load(ctx, "work"); err != nil || got != testCreds() {
		t.Errorf("deleting Work disturbed work: %v, %v", got.Valid(), err)
	}
}

func TestNativeStoreDecodesOnlyItsOwnFormat(t *testing.T) {
	const body = `{"api_key":"example-key-3456","token":"example-token-sentinel"}`
	tests := []struct {
		name  string
		value string
		ok    bool
	}{
		{"exact format is decoded", storedPrefix + body, true},
		{"old bare JSON", body, false},
		{"go-keyring base64 value", "go-keyring-base64:eyJhcGlfa2V5IjoiayIsInRva2VuIjoidCJ9", false},
		{"go-keyring hex value", "go-keyring-encoded:7b7d", false},
		{"unknown version marker", "trello-cli:credential:v2\x00" + body, false},
		{"marker without its NUL", "trello-cli:credential:v1" + body, false},
		{"marker twice", storedPrefix + storedPrefix + body, false},
		{"marker alone", storedPrefix, false},
		{"extra field", storedPrefix + `{"api_key":"k","token":"example-token-sentinel","x":1}`, false},
		{"duplicate field", storedPrefix + `{"api_key":"k","api_key":"k","token":"example-token-sentinel"}`, false},
		{"fields reordered", storedPrefix + `{"token":"example-token-sentinel","api_key":"k"}`, false},
		{"field name in another case", storedPrefix + `{"API_KEY":"k","token":"example-token-sentinel"}`, false},
		{"needless unicode escape", storedPrefix + `{"api_key":"\u006b","token":"example-token-sentinel"}`, false},
		{"space inside the JSON", storedPrefix + `{"api_key": "k","token":"example-token-sentinel"}`, false},
		{"leading whitespace", " " + storedPrefix + body, false},
		{"whitespace after the marker", storedPrefix + " " + body, false},
		{"trailing newline", storedPrefix + body + "\n", false},
		{"trailing data", storedPrefix + body + "{}", false},
		{"missing token", storedPrefix + `{"api_key":"k","token":""}`, false},
		{"missing api key", storedPrefix + `{"api_key":"","token":"example-token-sentinel"}`, false},
		{"not JSON", storedPrefix + "example-token-sentinel", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture("darwin")
			f.backend.seed(t, workItem, tt.value)

			got, err := f.store.Load(context.Background(), "work")
			if tt.ok {
				if err != nil || got != testCreds() {
					t.Fatalf("Load() = %v, %v; want the stored credentials", got.Valid(), err)
				}
				return
			}
			if got != (Credentials{}) {
				t.Errorf("a refused value was decoded into %q", got.APIKey)
			}
			assertContract(t, err, "KEYRING_RELOGIN_REQUIRED", errx.CodeAuth,
				"run 'trello-cli auth login --account work'")
			if after, _ := f.backend.stored(t, workItem); after != tt.value {
				t.Error("a refused value was rewritten by a read")
			}
		})
	}
}

func TestNativeStoreLegacyItem(t *testing.T) {
	const legacyValue = `{"api_key":"old-key","token":"old-token"}`
	tests := []struct {
		name       string
		account    string
		current    string
		legacy     bool
		wantCreds  Credentials
		wantReason string
	}{
		{name: "default with only the legacy item asks to log in", account: "default", legacy: true, wantReason: "KEYRING_RELOGIN_REQUIRED"},
		{name: "default with nothing stored is a silent miss", account: "default"},
		{name: "current item wins over the legacy one", account: "default", current: storedWork, legacy: true, wantCreds: testCreds()},
		{name: "a named account ignores the legacy item", account: "work", legacy: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture("darwin")
			if tt.legacy {
				f.backend.seed(t, legacyItem, legacyValue)
			}
			if tt.current != "" {
				f.backend.seed(t, "account:"+tt.account, tt.current)
			}

			got, err := f.store.Load(context.Background(), tt.account)
			if got != tt.wantCreds {
				t.Errorf("creds = %q, want %q", got.APIKey, tt.wantCreds.APIKey)
			}
			if tt.wantReason == "" {
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
			} else {
				assertContract(t, err, tt.wantReason, errx.CodeAuth,
					"run 'trello-cli auth login --account default'")
			}
			if slices.Contains(f.backend.calls, "load "+legacyItem) {
				t.Errorf("the legacy value was read: %v", f.backend.calls)
			}
		})
	}
}

func TestNativeStoreWritesAroundTheLegacyItem(t *testing.T) {
	tests := []struct {
		name       string
		account    string
		save       func(*NativeStore, context.Context, string, Credentials) error
		wantLegacy bool
		wantSaved  bool
		wantReason string
	}{
		{name: "login as default replaces the legacy item", account: "default", save: (*NativeStore).SaveForLogin, wantSaved: true},
		{name: "login under another name keeps the legacy item", account: "work", save: (*NativeStore).SaveForLogin, wantLegacy: true, wantSaved: true},
		{name: "rename under another name keeps the legacy item", account: "work", save: (*NativeStore).Save, wantLegacy: true, wantSaved: true},
		{name: "rename onto default is refused and writes nothing", account: "default", save: (*NativeStore).Save, wantLegacy: true, wantReason: "ACCOUNT_EXISTS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture("darwin")
			f.backend.seed(t, legacyItem, "old")

			err := tt.save(f.store, context.Background(), tt.account, testCreds())
			if tt.wantReason == "" {
				if err != nil {
					t.Fatalf("save: %v", err)
				}
			} else {
				assertContract(t, err, tt.wantReason, errx.CodeUsage,
					"run 'trello-cli auth logout --account default' first if you mean to replace it")
			}
			if _, ok := f.backend.stored(t, legacyItem); ok != tt.wantLegacy {
				t.Errorf("legacy item present = %v, want %v", ok, tt.wantLegacy)
			}
			if _, ok := f.backend.stored(t, "account:"+tt.account); ok != tt.wantSaved {
				t.Errorf("new item present = %v, want %v", ok, tt.wantSaved)
			}
		})
	}
}

func TestNativeStoreLoginOverAnOldValue(t *testing.T) {
	ctx := context.Background()
	f := newFixture("darwin")
	f.backend.seed(t, workItem, `{"api_key":"old-key","token":"old-token"}`)

	if err := f.store.SaveForLogin(ctx, "work", testCreds()); err != nil {
		t.Fatalf("SaveForLogin: %v", err)
	}
	if got, err := f.store.Load(ctx, "work"); err != nil || got != testCreds() {
		t.Errorf("Load() after login = %v, %v", got.Valid(), err)
	}
}

func TestNativeStoreDeleteNeverOverclaims(t *testing.T) {
	denied := &secretstore.Error{Op: "delete", Backend: "keychain", Kind: secretstore.KindAccessDenied}
	tests := []struct {
		name       string
		account    string
		fault      string
		sticky     string
		wantReason string
		// wantCurrent is whether the account's own item is still there.
		wantCurrent bool
	}{
		{name: "both default items are removed", account: "default"},
		{name: "item surviving delete", account: "work", sticky: "account:work", wantReason: "KEYRING_DELETE_INCOMPLETE", wantCurrent: true},
		{name: "legacy item surviving delete leaves the current one", account: "default", sticky: legacyItem, wantReason: "KEYRING_DELETE_INCOMPLETE", wantCurrent: true},
		{name: "legacy delete failure leaves the current item", account: "default", fault: "delete " + legacyItem, wantReason: "KEYRING_WRITE_DENIED", wantCurrent: true},
		{name: "current delete failure is reported", account: "default", fault: "delete account:default", wantReason: "KEYRING_WRITE_DENIED", wantCurrent: true},
		{name: "failed verification is not success", account: "work", fault: "exists account:work", wantReason: "KEYRING_WRITE_DENIED"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture("darwin")
			f.backend.seed(t, "account:"+tt.account, storedWork)
			if tt.account == "default" {
				f.backend.seed(t, legacyItem, "old")
			}
			if tt.fault != "" {
				f.backend.faults[tt.fault] = denied
			}
			if tt.sticky != "" {
				f.backend.sticky[tt.sticky] = true
			}

			err := f.store.Delete(context.Background(), tt.account)
			switch {
			case tt.wantReason == "":
				if err != nil {
					t.Fatalf("Delete: %v", err)
				}
				if _, ok := f.backend.stored(t, legacyItem); ok {
					t.Error("delete reported success with the legacy item stored")
				}
			default:
				if got := contractError(t, err); got.Reason != tt.wantReason || got.Code != errx.CodeAuth {
					t.Errorf("error = %s/%d, want %s/%d", got.Reason, got.Code, tt.wantReason, errx.CodeAuth)
				}
			}
			if _, ok := f.backend.stored(t, "account:"+tt.account); ok != tt.wantCurrent {
				t.Errorf("current item present = %v, want %v", ok, tt.wantCurrent)
			}
		})
	}
}

// Core fixes the interaction mode for the whole process on the first open, so
// each case uses a fresh store.
func TestNativeStoreInteractionMode(t *testing.T) {
	load := func(s *NativeStore, ctx context.Context) error { _, err := s.Load(ctx, "work"); return err }
	save := func(s *NativeStore, ctx context.Context) error { return s.Save(ctx, "work", testCreds()) }
	login := func(s *NativeStore, ctx context.Context) error { return s.SaveForLogin(ctx, "work", testCreds()) }
	remove := func(s *NativeStore, ctx context.Context) error { return s.Delete(ctx, "work") }

	tests := []struct {
		name string
		goos string
		run  func(*NativeStore, context.Context) error
		want secretstore.Interaction
	}{
		{"linux login may unlock", "linux", login, secretstore.InteractionAllowed},
		{"linux load never prompts", "linux", load, secretstore.InteractionNever},
		{"linux rename save never prompts", "linux", save, secretstore.InteractionNever},
		{"linux delete never prompts", "linux", remove, secretstore.InteractionNever},
		{"darwin login never prompts", "darwin", login, secretstore.InteractionNever},
		{"darwin load never prompts", "darwin", load, secretstore.InteractionNever},
		{"windows login never prompts", "windows", login, secretstore.InteractionNever},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(tt.goos)
			if err := tt.run(f.store, context.Background()); err != nil {
				t.Fatalf("run: %v", err)
			}
			want := []secretstore.Options{{MaxSecretBytes: 8 << 10, Interaction: tt.want}}
			if !reflect.DeepEqual(f.opened, want) {
				t.Errorf("open calls = %+v, want %+v", f.opened, want)
			}
		})
	}
}

func TestNativeStoreEmptyGOOSMeansTheRunningPlatform(t *testing.T) {
	f := newFixture("")
	if err := f.store.SaveForLogin(context.Background(), "work", testCreds()); err != nil {
		t.Fatalf("SaveForLogin: %v", err)
	}
	want := secretstore.InteractionNever
	if runtime.GOOS == "linux" {
		want = secretstore.InteractionAllowed
	}
	if len(f.opened) != 1 || f.opened[0].Interaction != want {
		t.Errorf("open calls = %+v, want one with interaction %d", f.opened, want)
	}
}

func TestNativeStoreOpenLifecycle(t *testing.T) {
	unavailable := &secretstore.Error{Op: "open", Backend: "none", Kind: secretstore.KindUnavailable}
	tests := []struct {
		name      string
		firstErr  error
		wantOpens int
		// wantSecondOK is whether the second call, with a working opener, works.
		wantSecondOK bool
	}{
		{"a successful open is reused", nil, 1, true},
		{"a classified failure is remembered", unavailable, 1, false},
		{"a canceled open is retried", context.Canceled, 2, true},
		{"a timed out open is retried", context.DeadlineExceeded, 2, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture("darwin")
			if len(f.opened) != 0 {
				t.Fatal("building the store opened it")
			}
			f.openErr = tt.firstErr
			_, firstErr := f.store.Load(context.Background(), "work")
			if (firstErr == nil) != (tt.firstErr == nil) {
				t.Fatalf("first Load() error = %v", firstErr)
			}
			f.openErr = nil
			_, secondErr := f.store.Load(context.Background(), "work")
			if (secondErr == nil) != tt.wantSecondOK {
				t.Errorf("second Load() error = %v, want success %v", secondErr, tt.wantSecondOK)
			}
			if len(f.opened) != tt.wantOpens {
				t.Errorf("opens = %d, want %d", len(f.opened), tt.wantOpens)
			}
		})
	}
}

func TestNativeStoreRefusesBeforeOpening(t *testing.T) {
	done, cancel := context.WithCancel(context.Background())
	cancel()
	live := context.Background()

	// The longest token whose encoded value is exactly the 8 KiB bound.
	longest := strings.Repeat("t", 8<<10-len(storedPrefix)-len(`{"api_key":"k","token":""}`))
	saveWith := func(creds Credentials) func(*NativeStore) error {
		return func(s *NativeStore) error { return s.Save(live, "work", creds) }
	}
	loginAs := func(account string) func(*NativeStore) error {
		return func(s *NativeStore) error { return s.SaveForLogin(live, account, testCreds()) }
	}

	tests := []struct {
		name string
		run  func(*NativeStore) error
		// wantCanceled selects a context failure instead of a usage error.
		wantCanceled bool
	}{
		{name: "load of an invalid name", run: func(s *NativeStore) error { _, err := s.Load(live, "a b"); return err }},
		{name: "delete of an invalid name", run: func(s *NativeStore) error { return s.Delete(live, "account:work") }},
		{name: "login of an empty name", run: loginAs("")},
		{name: "login of a 121 byte name", run: loginAs(strings.Repeat("a", 121))},
		{name: "empty token", run: saveWith(Credentials{APIKey: "k"})},
		{name: "empty api key", run: saveWith(Credentials{Token: testToken})},
		{name: "api key that is not UTF-8", run: saveWith(Credentials{APIKey: "\xff", Token: testToken})},
		{name: "token that is not UTF-8", run: saveWith(Credentials{APIKey: "k", Token: testToken + "\xff"})},
		{name: "one byte over the size bound", run: saveWith(Credentials{APIKey: "k", Token: longest + "t"})},
		{name: "canceled load", run: func(s *NativeStore) error { _, err := s.Load(done, "work"); return err }, wantCanceled: true},
		{name: "canceled save", run: func(s *NativeStore) error { return s.Save(done, "work", testCreds()) }, wantCanceled: true},
		{name: "canceled login", run: func(s *NativeStore) error { return s.SaveForLogin(done, "work", testCreds()) }, wantCanceled: true},
		{name: "canceled delete", run: func(s *NativeStore) error { return s.Delete(done, "work") }, wantCanceled: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture("linux")
			err := tt.run(f.store)
			if tt.wantCanceled {
				if !errors.Is(err, context.Canceled) {
					t.Errorf("error = %v, want context.Canceled", err)
				}
			} else {
				got := contractError(t, err)
				if got.Reason != "USAGE" || got.Code != errx.CodeUsage {
					t.Errorf("error = %s/%d, want USAGE/%d", got.Reason, got.Code, errx.CodeUsage)
				}
				if strings.Contains(got.Message+got.Hint, testToken) {
					t.Error("the error carries the token")
				}
			}
			if len(f.opened) != 0 {
				t.Errorf("the store was opened %d times", len(f.opened))
			}
		})
	}

	t.Run("a value exactly at the size bound is stored", func(t *testing.T) {
		f := newFixture("linux")
		creds := Credentials{APIKey: "k", Token: longest}
		if err := f.store.Save(live, "work", creds); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if got, err := f.store.Load(live, "work"); err != nil || got != creds {
			t.Errorf("Load() = %v, %v", got.Valid(), err)
		}
	})
}

func TestNativeStoreWithoutAnOpenerIsAnInternalError(t *testing.T) {
	_, err := NewNativeStore(nil, "darwin").Load(context.Background(), "work")
	if got := contractError(t, err); got.Code != errx.CodeInternal {
		t.Errorf("exit code = %d, want %d", got.Code, errx.CodeInternal)
	}
}

// Production must reach the operating system through core, not another opener.
func TestDefaultStoreOpensThroughCore(t *testing.T) {
	got := reflect.ValueOf(NewDefaultStore().open).Pointer()
	if want := reflect.ValueOf(secretstore.Open).Pointer(); got != want {
		t.Error("NewDefaultStore does not open through secretstore.Open")
	}
}
