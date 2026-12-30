package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/abigotado/agent-clis/core/secretstore"
	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
)

// The outer operations mapStoreError tells apart.
const (
	duringOpen   = "open"
	duringLoad   = "load"
	duringSave   = "save"
	duringDelete = "delete"
)

const (
	loginLegacyDelete   = "login legacy delete"
	legacyRemainsHint   = "the new credentials are stored; run 'trello-cli auth login --account default' again to remove the old entry ('trello-cli auth logout --account default' removes it together with the new credentials)"
	legacyRemainsByHand = "; or remove the item with service 'trello-cli' and account 'credentials' in Keychain Access"
)

// assertLegacyRemains checks the type a caller uses to decide that the new
// credentials are stored.
func assertLegacyRemains(t *testing.T, err error, want bool) {
	t.Helper()
	var remains *LegacyItemRemainsError
	if got := errors.As(err, &remains); got != want {
		t.Errorf("is a LegacyItemRemainsError = %v, want %v", got, want)
	}
}

// trigger is one store call that can fail, reached through a public method.
type trigger struct {
	name    string
	during  string
	account string
	item    string
	// fault is the faultStore key; empty means the open itself fails.
	fault string
	run   func(context.Context, *NativeStore) error
}

func triggers() []trigger {
	load := func(account string) func(context.Context, *NativeStore) error {
		return func(ctx context.Context, s *NativeStore) error { _, err := s.Load(ctx, account); return err }
	}
	save := func(account string) func(context.Context, *NativeStore) error {
		return func(ctx context.Context, s *NativeStore) error { return s.Save(ctx, account, testCreds()) }
	}
	login := func(account string) func(context.Context, *NativeStore) error {
		return func(ctx context.Context, s *NativeStore) error { return s.SaveForLogin(ctx, account, testCreds()) }
	}
	remove := func(account string) func(context.Context, *NativeStore) error {
		return func(ctx context.Context, s *NativeStore) error { return s.Delete(ctx, account) }
	}
	const def = "account:default"
	return []trigger{
		{"open for load", duringOpen, "work", workItem, "", load("work")},
		{"open for save", duringOpen, "work", workItem, "", save("work")},
		{"open for login", duringOpen, "work", workItem, "", login("work")},
		{"open for delete", duringOpen, "work", workItem, "", remove("work")},
		{"load", duringLoad, "work", workItem, "load " + workItem, load("work")},
		{"load legacy check", duringLoad, "default", legacyItem, "exists " + legacyItem, load("default")},
		{"rename save", duringSave, "work", workItem, "save " + workItem, save("work")},
		{"rename legacy check", duringSave, "default", legacyItem, "exists " + legacyItem, save("default")},
		{"login save", duringSave, "work", workItem, "save " + workItem, login("work")},
		{"login save of default", duringSave, "default", def, "save " + def, login("default")},
		{"login legacy delete", duringSave, "default", legacyItem, "delete " + legacyItem, login("default")},
		{"delete", duringDelete, "work", workItem, "delete " + workItem, remove("work")},
		{"delete verification", duringDelete, "work", workItem, "exists " + workItem, remove("work")},
		{"legacy delete", duringDelete, "default", legacyItem, "delete " + legacyItem, remove("default")},
		{"legacy delete verification", duringDelete, "default", legacyItem, "exists " + legacyItem, remove("default")},
	}
}

// failWith runs one trigger against a store that fails there with failure.
func failWith(t *testing.T, ctx context.Context, goos string, tr trigger, failure error) (error, *fixture) {
	t.Helper()
	f := newFixture(goos)
	if tr.fault == "" {
		f.openErr = failure
	} else {
		f.backend.faults[tr.fault] = failure
	}
	return tr.run(ctx, f.store), f
}

func TestStoreErrorMapping(t *testing.T) {
	const (
		unavailableHint = "set TRELLO_API_KEY and TRELLO_TOKEN, or run trello-cli outside the sandbox"
		linuxHint       = "set TRELLO_API_KEY and TRELLO_TOKEN, or run outside the sandbox with a Secret Service provider that has a 'default' collection alias"
		noCgoHint       = "set TRELLO_API_KEY and TRELLO_TOKEN, or use a macOS build with cgo enabled"
		policyHint      = "check the credential store provider's access policy, or set TRELLO_API_KEY and TRELLO_TOKEN"
		lockedHint      = "unlock the keychain or keyring, then retry"
		failedHint      = "report this error; do not re-authenticate"
		bugHint         = "this is a bug in trello-cli; do not retry"
		loginHint       = "run 'trello-cli auth login --account {account}'"
		deniedHint      = "remove the item with service 'trello-cli' and account '{item}' in Keychain Access, then re-run the command"
	)
	all := []string{duringOpen, duringLoad, duringSave, duringDelete}
	reads := []string{duringOpen, duringLoad}
	writes := []string{duringSave, duringDelete}
	keychain := func(kind secretstore.Kind) secretstore.Error {
		return secretstore.Error{Op: "load", Backend: "keychain", Kind: kind}
	}
	service := func(kind secretstore.Kind) secretstore.Error {
		return secretstore.Error{Op: "load", Backend: "secretservice", Kind: kind}
	}
	credman := func(kind secretstore.Kind) secretstore.Error {
		return secretstore.Error{Op: "load", Backend: "credman", Kind: kind}
	}
	unusable := func(kind secretstore.Kind) secretstore.Error {
		return secretstore.Error{Op: "exists", Backend: "keychain", Kind: kind, Reason: secretstore.ReasonKeychainUnusable}
	}

	tests := []struct {
		name    string
		goos    string
		failure secretstore.Error
		during  []string
		// skip names a trigger for which the failure is not an error.
		skip   string
		reason string
		code   errx.Code
		hint   string
	}{
		{name: "unusable keychain reporting not-found is not a miss", goos: "darwin", failure: unusable(secretstore.KindNotFound), during: all, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: unavailableHint},
		{name: "unusable keychain reporting unavailable", goos: "darwin", failure: unusable(secretstore.KindUnavailable), during: all, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: unavailableHint},
		{name: "unusable keychain reporting access denied", goos: "darwin", failure: unusable(secretstore.KindAccessDenied), during: all, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: unavailableHint},

		{name: "unavailable on darwin", goos: "darwin", failure: keychain(secretstore.KindUnavailable), during: all, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: unavailableHint},
		{name: "unavailable on a darwin build without cgo", goos: "darwin", failure: secretstore.Error{Op: "open", Backend: "none", Kind: secretstore.KindUnavailable}, during: all, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: noCgoHint},
		{name: "unavailable on linux", goos: "linux", failure: service(secretstore.KindUnavailable), during: all, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: linuxHint},
		{name: "unavailable on windows", goos: "windows", failure: credman(secretstore.KindUnavailable), during: all, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: unavailableHint},

		{name: "secret service denial", goos: "linux", failure: service(secretstore.KindAccessDenied), during: all, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: policyHint},
		{name: "credential manager denial", goos: "windows", failure: credman(secretstore.KindAccessDenied), during: all, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: policyHint},
		{name: "keychain denial on open", goos: "darwin", failure: keychain(secretstore.KindAccessDenied), during: []string{duringOpen}, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: unavailableHint},
		{name: "keychain denial on read", goos: "darwin", failure: keychain(secretstore.KindAccessDenied), during: []string{duringLoad}, reason: "KEYRING_RELOGIN_REQUIRED", code: errx.CodeAuth, hint: loginHint},
		{name: "keychain denial on a change", goos: "darwin", failure: keychain(secretstore.KindAccessDenied), during: writes, reason: "KEYRING_WRITE_DENIED", code: errx.CodeAuth, hint: deniedHint},

		{name: "interaction required", goos: "linux", failure: service(secretstore.KindInteractionRequired), during: all, reason: "KEYRING_LOCKED", code: errx.CodeAuth, hint: lockedHint},
		{name: "prompt dismissed", goos: "linux", failure: service(secretstore.KindCanceled), during: all, reason: "KEYRING_LOCKED", code: errx.CodeAuth, hint: lockedHint},

		{name: "corrupt on linux", goos: "linux", failure: service(secretstore.KindCorrupt), during: all, reason: "KEYRING_CORRUPT", code: errx.CodeAuth, hint: "retry first; if it still fails, check the Secret Service provider"},
		{name: "corrupt elsewhere", goos: "windows", failure: credman(secretstore.KindCorrupt), during: all, reason: "KEYRING_CORRUPT", code: errx.CodeAuth, hint: loginHint},

		{name: "oversized stored item on read", goos: "darwin", failure: keychain(secretstore.KindTooLarge), during: []string{duringLoad}, reason: "KEYRING_RELOGIN_REQUIRED", code: errx.CodeAuth, hint: loginHint},
		{name: "too large for the backend on save", goos: "windows", failure: credman(secretstore.KindTooLarge), during: []string{duringSave}, reason: "USAGE", code: errx.CodeUsage, hint: "pass the API key and token exactly as Trello issued them"},
		{name: "too large on open", goos: "darwin", failure: keychain(secretstore.KindTooLarge), during: []string{duringOpen}, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: unavailableHint},
		{name: "too large on delete", goos: "darwin", failure: keychain(secretstore.KindTooLarge), during: []string{duringDelete}, reason: "KEYRING_WRITE_FAILED", code: errx.CodeAuth, hint: failedHint},

		{name: "contended", goos: "linux", failure: service(secretstore.KindContended), during: all, reason: "KEYRING_CONTENDED", code: errx.CodeRetryable, hint: "retry the command"},
		{name: "invalid argument", goos: "darwin", failure: keychain(secretstore.KindInvalidArgument), during: all, reason: "INTERNAL", code: errx.CodeInternal, hint: bugHint},

		{name: "read-only on read", goos: "linux", failure: service(secretstore.KindReadOnly), during: reads, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: linuxHint},
		{name: "read-only on a change", goos: "linux", failure: service(secretstore.KindReadOnly), during: writes, reason: "KEYRING_WRITE_FAILED", code: errx.CodeAuth, hint: failedHint},
		{name: "unrecognised on read", goos: "windows", failure: credman(secretstore.KindOther), during: reads, reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: unavailableHint},
		{name: "unrecognised on a change", goos: "windows", failure: credman(secretstore.KindOther), during: writes, reason: "KEYRING_WRITE_FAILED", code: errx.CodeAuth, hint: failedHint},
		// A Load that reports not-found is a miss, covered with the legacy item.
		{name: "not-found on read", goos: "darwin", failure: keychain(secretstore.KindNotFound), during: reads, skip: "load", reason: "KEYRING_UNAVAILABLE", code: errx.CodeAuth, hint: unavailableHint},
		{name: "not-found on a change", goos: "darwin", failure: keychain(secretstore.KindNotFound), during: writes, reason: "KEYRING_WRITE_FAILED", code: errx.CodeAuth, hint: failedHint},
	}
	for _, tt := range tests {
		for _, tr := range triggers() {
			if !slices.Contains(tt.during, tr.during) || tr.name == tt.skip {
				continue
			}
			t.Run(tt.name+"/"+tr.name, func(t *testing.T) {
				failure := tt.failure
				err, f := failWith(t, context.Background(), tt.goos, tr, &failure)
				hint := strings.NewReplacer("{account}", tr.account, "{item}", tr.item).Replace(tt.hint)
				afterSave := tr.name == loginLegacyDelete
				if afterSave {
					hint = legacyRemainsHint
					if failure.Backend == "keychain" && failure.Kind == secretstore.KindAccessDenied &&
						failure.Reason != secretstore.ReasonKeychainUnusable {
						hint += legacyRemainsByHand
					}
				}
				assertContract(t, err, tt.reason, tt.code, hint)
				assertLegacyRemains(t, err, afterSave)

				// Only a failed removal of the legacy item follows a
				// completed write.
				if _, ok := f.backend.stored(t, "account:"+tr.account); ok != afterSave {
					t.Errorf("new item stored = %v, want %v", ok, afterSave)
				}
			})
		}
	}
}

// A context failure stays a context failure, so the top level can report it as
// retryable rather than as a credential problem.
func TestStoreContextErrorsPassThrough(t *testing.T) {
	tests := []struct {
		name string
		err  error
	}{
		{"canceled", context.Canceled},
		{"deadline exceeded", context.DeadlineExceeded},
	}
	for _, tt := range tests {
		for _, tr := range triggers() {
			t.Run(tt.name+"/"+tr.name, func(t *testing.T) {
				err, _ := failWith(t, context.Background(), "darwin", tr, fmt.Errorf("secretstore: x: %w", tt.err))
				if !errors.Is(err, tt.err) {
					t.Fatalf("error = %v, want %v", err, tt.err)
				}
				var typed *errx.Error
				if tr.name != loginLegacyDelete {
					if errors.As(err, &typed) {
						t.Errorf("a context failure became %s", typed.Reason)
					}
					return
				}
				// The write already happened, so the hint must say so.
				reason := "CANCELED"
				if errors.Is(tt.err, context.DeadlineExceeded) {
					reason = "TIMEOUT"
				}
				assertContract(t, err, reason, errx.CodeRetryable, legacyRemainsHint)
				assertLegacyRemains(t, err, true)
			})
		}
	}
}

func TestStoreUnclassifiedErrorIsInternalAndRedacted(t *testing.T) {
	for _, tr := range triggers() {
		t.Run(tr.name, func(t *testing.T) {
			err, _ := failWith(t, context.Background(), "darwin", tr, errors.New("provider said "+testToken))
			hint := "this is a bug in trello-cli; do not retry"
			if tr.name == loginLegacyDelete {
				hint = legacyRemainsHint
			}
			assertContract(t, err, "INTERNAL", errx.CodeInternal, hint)
		})
	}
}
