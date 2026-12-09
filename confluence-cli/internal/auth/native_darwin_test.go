//go:build darwin && cgo

package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abigotado/agent-clis/confluence-cli/internal/profile"
	"github.com/abigotado/agent-clis/core/secretstore"
	"github.com/abigotado/agent-clis/core/secretstore/secretstoretest"
)

const nativeTokenMarker = "marker-must-not-leak"

// nativeHarness backs a NativeStore with secretstoretest.Memory and records
// how the store was opened.
type nativeHarness struct {
	memory *secretstoretest.Memory
	opens  int
	opts   secretstore.Options
	store  *NativeStore
}

func newNativeHarness(t *testing.T) *nativeHarness {
	t.Helper()
	h := &nativeHarness{memory: secretstoretest.NewMemory(secretstore.Options{MaxSecretBytes: maxStoredCredentialBytes, Interaction: secretstore.InteractionNever})}
	h.store = NewNativeStore(func(_ context.Context, opts secretstore.Options) (secretstore.Store, error) {
		h.opens++
		h.opts = opts
		return h.memory, nil
	})
	return h
}

// spyStore hands out and keeps the caller's own slices, which Memory copies,
// and ignores the context, so only the adapter can refuse a canceled caller.
type spyStore struct {
	raw   []byte
	saved []byte
	err   error
	calls int
}

func (s *spyStore) Exists(context.Context, secretstore.Key) (bool, error) {
	s.calls++
	return true, s.err
}

func (s *spyStore) Load(context.Context, secretstore.Key) ([]byte, error) {
	s.calls++
	return s.raw, s.err
}

func (s *spyStore) Save(_ context.Context, _ secretstore.Key, secret []byte) error {
	s.calls++
	s.saved = secret
	return s.err
}

func (s *spyStore) Delete(context.Context, secretstore.Key) error {
	s.calls++
	return s.err
}

func openReturning(store secretstore.Store) OpenFunc {
	return func(context.Context, secretstore.Options) (secretstore.Store, error) { return store, nil }
}

func nativeCredential() Credential {
	return Credential{Token: "golden-token", ProfileIdentity: strings.Repeat("a", 64), Generation: strings.Repeat("A", 43),
		Capabilities: []profile.Capability{profile.CapabilityRead}}
}

func coreError(kind secretstore.Kind, status int64, reason secretstore.Reason) error {
	return &secretstore.Error{Op: "load", Backend: "keychain", Kind: kind, Status: status, Reason: reason}
}

var nativeSentinels = []error{
	ErrCredentialStoreUnavailable, ErrCredentialStoreReadOnly, ErrCredentialStoreWriteRefused, ErrCredentialStoreWriteDenied,
	ErrCredentialStoreContended, ErrCredentialStoreInternal, ErrNotFound, ErrKeychainMigrationRequired, ErrInteractionNotAllowed,
	ErrKeychainMigrationCanceled, ErrStoredCredentialInvalid, ErrInvalidToken, context.Canceled, context.DeadlineExceeded,
}

// assertSentinels requires err to match exactly the listed sentinels, so a row
// cannot pass while also looking like another outcome.
func assertSentinels(t *testing.T, err error, want ...error) {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want %v", want)
	}
	for _, sentinel := range nativeSentinels {
		expected := slices.ContainsFunc(want, func(w error) bool { return errors.Is(w, sentinel) })
		if got := errors.Is(err, sentinel); got != expected {
			t.Errorf("error %q: errors.Is(%q) = %t, want %t", err, sentinel, got, expected)
		}
	}
}

func assertStatusError(t *testing.T, err error, operation string, status int64) {
	t.Helper()
	assertSentinels(t, err)
	var got *StatusError
	if !errors.As(err, &got) || *got != (StatusError{Operation: operation, Status: status}) {
		t.Fatalf("error = %v, want StatusError{%s, %d}", err, operation, status)
	}
}

func TestMapNativeError(t *testing.T) {
	const unusable = secretstore.ReasonKeychainUnusable
	refused := []error{ErrCredentialStoreWriteRefused}
	tests := []struct {
		name string
		op   string
		in   error
		want []error // nil means a *StatusError carrying status
		code int64
	}{
		{"unusable reason on unavailable is unavailable", "load", coreError(secretstore.KindUnavailable, -50, unusable), []error{ErrCredentialStoreUnavailable}, 0},
		{"unusable reason outranks not found", "load", coreError(secretstore.KindNotFound, -50, unusable), []error{ErrCredentialStoreUnavailable}, 0},
		{"unusable reason outranks read access denied", "load", coreError(secretstore.KindAccessDenied, 0, unusable), []error{ErrCredentialStoreUnavailable}, 0},
		{"unusable reason outranks write access denied", "save", coreError(secretstore.KindAccessDenied, 0, unusable), []error{ErrCredentialStoreUnavailable}, 0},
		{"unusable reason outranks read-only", "save", coreError(secretstore.KindReadOnly, 100001, unusable), []error{ErrCredentialStoreUnavailable}, 0},
		{"unusable reason outranks refused other write", "save", coreError(secretstore.KindOther, -50, unusable), []error{ErrCredentialStoreUnavailable}, 0},
		{"unusable reason outranks corrupt load", "load", coreError(secretstore.KindCorrupt, 0, unusable), []error{ErrCredentialStoreUnavailable}, 0},
		{"unavailable with another reason is unavailable", "load", coreError(secretstore.KindUnavailable, 0, secretstore.ReasonNoReply), []error{ErrCredentialStoreUnavailable}, 0},
		{"unavailable without reason is unavailable", "exists", coreError(secretstore.KindUnavailable, 0, ""), []error{ErrCredentialStoreUnavailable}, 0},
		{"read-only sandbox status is read-only", "save", coreError(secretstore.KindReadOnly, 100001, ""), []error{ErrCredentialStoreReadOnly}, 0},
		{"read-only errSecWrPerm is read-only", "delete", coreError(secretstore.KindReadOnly, -61, ""), []error{ErrCredentialStoreReadOnly}, 0},
		{"read-only errSecReadOnly is read-only", "save", coreError(secretstore.KindReadOnly, -25292, ""), []error{ErrCredentialStoreReadOnly}, 0},
		{"read-only with another status is a refused write", "save", coreError(secretstore.KindReadOnly, -25291, ""), refused, 0},
		{"read-only without status is a refused write", "save", coreError(secretstore.KindReadOnly, 0, ""), refused, 0},
		{"other save with status is a refused write", "save", coreError(secretstore.KindOther, -50, ""), refused, 0},
		{"other delete with status is a refused write", "delete", coreError(secretstore.KindOther, 77, ""), refused, 0},
		{"other save without status is a status error", "save", coreError(secretstore.KindOther, 0, ""), nil, 0},
		{"other load with status is a status error", "load", coreError(secretstore.KindOther, 77, ""), nil, 77},
		{"other exists with status is a status error", "exists", coreError(secretstore.KindOther, 77, ""), nil, 77},
		{"other open with status is a status error", "open", coreError(secretstore.KindOther, 77, ""), nil, 77},
		{"contended", "save", coreError(secretstore.KindContended, 0, ""), []error{ErrCredentialStoreContended}, 0},
		{"not found", "load", coreError(secretstore.KindNotFound, 0, ""), []error{ErrNotFound}, 0},
		{"access denied load requires migration", "load", coreError(secretstore.KindAccessDenied, 0, ""), []error{ErrKeychainMigrationRequired}, 0},
		{"access denied exists requires migration", "exists", coreError(secretstore.KindAccessDenied, 0, ""), []error{ErrKeychainMigrationRequired}, 0},
		{"access denied open requires migration", "open", coreError(secretstore.KindAccessDenied, 0, ""), []error{ErrKeychainMigrationRequired}, 0},
		{"access denied save is write denied", "save", coreError(secretstore.KindAccessDenied, 0, ""), []error{ErrCredentialStoreWriteDenied}, 0},
		{"access denied delete is write denied", "delete", coreError(secretstore.KindAccessDenied, 0, ""), []error{ErrCredentialStoreWriteDenied}, 0},
		{"interaction required", "load", coreError(secretstore.KindInteractionRequired, 0, ""), []error{ErrInteractionNotAllowed}, 0},
		{"canceled prompt", "load", coreError(secretstore.KindCanceled, 0, ""), []error{ErrKeychainMigrationCanceled}, 0},
		{"corrupt load is an invalid stored credential", "load", coreError(secretstore.KindCorrupt, 0, ""), []error{ErrStoredCredentialInvalid, ErrInvalidToken}, 0},
		{"too large load is an invalid stored credential", "load", coreError(secretstore.KindTooLarge, 0, ""), []error{ErrStoredCredentialInvalid, ErrInvalidToken}, 0},
		{"corrupt save is internal", "save", coreError(secretstore.KindCorrupt, 0, ""), []error{ErrCredentialStoreInternal}, 0},
		{"too large save is internal", "save", coreError(secretstore.KindTooLarge, 0, ""), []error{ErrCredentialStoreInternal}, 0},
		{"corrupt exists is internal", "exists", coreError(secretstore.KindCorrupt, 0, ""), []error{ErrCredentialStoreInternal}, 0},
		{"too large delete is internal", "delete", coreError(secretstore.KindTooLarge, 0, ""), []error{ErrCredentialStoreInternal}, 0},
		{"invalid argument is internal", "load", coreError(secretstore.KindInvalidArgument, 0, ""), []error{ErrCredentialStoreInternal}, 0},
		{"unclassified failure is internal", "load", errors.New("not a core error"), []error{ErrCredentialStoreInternal}, 0},
		{"canceled context passes through", "save", fmt.Errorf("secretstore: save: %w", context.Canceled), []error{context.Canceled}, 0},
		{"expired context passes through", "load", context.DeadlineExceeded, []error{context.DeadlineExceeded}, 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := mapNativeError(test.op, test.in)
			if test.want == nil {
				assertStatusError(t, got, test.op, test.code)
				return
			}
			assertSentinels(t, got, test.want...)
		})
	}
}

// Each method must pass its own operation name, which decides the read/write split.
func TestNativeStoreOperationsSplitReadAndWriteFailures(t *testing.T) {
	tests := []struct {
		name  string
		op    secretstoretest.Op
		write bool
		call  func(context.Context, *NativeStore) error
	}{
		{"exists is a read", secretstoretest.OpExists, false, func(ctx context.Context, s *NativeStore) error { _, err := s.Exists(ctx, "work"); return err }},
		{"load is a read", secretstoretest.OpLoad, false, func(ctx context.Context, s *NativeStore) error { _, err := s.Load(ctx, "work"); return err }},
		{"save is a write", secretstoretest.OpSave, true, func(ctx context.Context, s *NativeStore) error { return s.Save(ctx, "work", nativeCredential()) }},
		{"delete is a write", secretstoretest.OpDelete, true, func(ctx context.Context, s *NativeStore) error { return s.Delete(ctx, "work") }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newNativeHarness(t)
			h.memory.SetErr(test.op, coreError(secretstore.KindAccessDenied, 0, ""))
			want := ErrKeychainMigrationRequired
			if test.write {
				want = ErrCredentialStoreWriteDenied
			}
			assertSentinels(t, test.call(t.Context(), h.store), want)

			h.memory.SetErr(test.op, coreError(secretstore.KindOther, 77, ""))
			err := test.call(t.Context(), h.store)
			if test.write {
				assertSentinels(t, err, ErrCredentialStoreWriteRefused)
				return
			}
			assertStatusError(t, err, test.op.String(), 77)
		})
	}
}

func TestNativeStoreKeepsStoredBytes(t *testing.T) {
	v1 := "confluence-cli:credential:v1\x00" + `{"version":1,"profile_identity":"` + strings.Repeat("a", 64) +
		`","generation":"` + strings.Repeat("A", 43) + `","capabilities":["read"],"token":"golden-token"}`
	tests := []struct {
		name   string
		stored string
		want   Credential
	}{
		{"legacy raw token round-trips byte for byte", "legacy-token", Credential{Token: "legacy-token"}},
		{"v1 payload round-trips byte for byte", v1, nativeCredential()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newNativeHarness(t)
			// The literal service and account pin the identity of existing items.
			key := secretstore.Key{Service: "confluence-cli", Account: "work"}
			if err := h.memory.Save(t.Context(), key, []byte(test.stored)); err != nil {
				t.Fatal(err)
			}
			exists, err := h.store.Exists(t.Context(), "work")
			if err != nil || !exists {
				t.Fatalf("Exists = %t, %v", exists, err)
			}
			loaded, err := h.store.Load(t.Context(), "work")
			if err != nil {
				t.Fatal(err)
			}
			if loaded.Token != test.want.Token || loaded.ProfileIdentity != test.want.ProfileIdentity ||
				loaded.Generation != test.want.Generation || !slices.Equal(loaded.Capabilities, test.want.Capabilities) {
				t.Fatal("decoded credential differs from the stored one")
			}
			if err := h.store.Delete(t.Context(), "work"); err != nil {
				t.Fatal(err)
			}
			if _, err := h.memory.Load(t.Context(), key); !errors.Is(err, secretstore.ErrNotFound) {
				t.Fatalf("item after Delete: %v", err)
			}
			if err := h.store.Save(t.Context(), "work", loaded); err != nil {
				t.Fatal(err)
			}
			got, err := h.memory.Load(t.Context(), key)
			if err != nil || string(got) != test.stored {
				t.Fatalf("stored bytes = %q, %v; want %q", got, err, test.stored)
			}
		})
	}
}

func TestNativeStoreClearsItsSecretCopies(t *testing.T) {
	zeroed := func(b []byte) bool { return len(b) > 0 && !slices.ContainsFunc(b, func(c byte) bool { return c != 0 }) }
	tests := []struct {
		name string
		err  error
		save bool
	}{
		{"successful load clears the raw bytes", nil, false},
		{"failed load clears returned bytes", coreError(secretstore.KindContended, 0, ""), false},
		{"successful save clears the encoded bytes", nil, true},
		{"failed save clears the encoded bytes", coreError(secretstore.KindContended, 0, ""), true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spy := &spyStore{raw: []byte("legacy-token"), err: test.err}
			store := NewNativeStore(openReturning(spy))
			var err error
			if test.save {
				err = store.Save(t.Context(), "work", Credential{Token: "legacy-token"})
			} else {
				_, err = store.Load(t.Context(), "work")
			}
			if (err != nil) != (test.err != nil) {
				t.Fatalf("error = %v", err)
			}
			held := spy.raw
			if test.save {
				held = spy.saved
			}
			if !zeroed(held) {
				t.Fatal("secret bytes were not cleared")
			}
		})
	}
}

func TestNativeStoreOpensLazilyOnceWithoutInteraction(t *testing.T) {
	h := newNativeHarness(t)
	if h.opens != 0 {
		t.Fatalf("constructor opened the store %d times", h.opens)
	}
	for range 3 {
		if _, err := h.store.Exists(t.Context(), "work"); err != nil {
			t.Fatal(err)
		}
	}
	if h.opens != 1 {
		t.Fatalf("opens = %d, want 1", h.opens)
	}
	want := secretstore.Options{MaxSecretBytes: maxStoredCredentialBytes, Interaction: secretstore.InteractionNever}
	if h.opts != want {
		t.Fatalf("options = %+v, want %+v", h.opts, want)
	}
}

// Only the type and the unopened state are checked: any operation would reach
// the real Keychain.
func TestNewDefaultNativeStoreIsAnUnopenedNativeStore(t *testing.T) {
	store, ok := NewDefaultNativeStore().(*NativeStore)
	if !ok || store.open == nil || store.opened {
		t.Fatalf("default store = %#v, want an unopened *NativeStore", store)
	}
}

func TestNativeStoreRemembersOpenFailuresButNotContextErrors(t *testing.T) {
	tests := []struct {
		name   string
		first  error
		want   error
		cached bool
	}{
		{"unusable keychain is remembered", coreError(secretstore.KindUnavailable, -50, secretstore.ReasonKeychainUnusable), ErrCredentialStoreUnavailable, true},
		{"unclassified failure is remembered", errors.New("boom"), ErrCredentialStoreInternal, true},
		{"canceled open is retried", fmt.Errorf("secretstore: open: %w", context.Canceled), context.Canceled, false},
		{"expired open is retried", context.DeadlineExceeded, context.DeadlineExceeded, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			opens := 0
			spy := &spyStore{}
			store := NewNativeStore(func(context.Context, secretstore.Options) (secretstore.Store, error) {
				opens++
				if opens == 1 {
					return nil, test.first
				}
				return spy, nil
			})
			_, err := store.Exists(t.Context(), "work")
			assertSentinels(t, err, test.want)
			_, err = store.Exists(t.Context(), "work")
			if test.cached {
				assertSentinels(t, err, test.want)
				if opens != 1 || spy.calls != 0 {
					t.Fatalf("opens = %d, calls = %d; want 1, 0", opens, spy.calls)
				}
				return
			}
			if err != nil || opens != 2 || spy.calls != 1 {
				t.Fatalf("second Exists = %v after %d opens and %d calls", err, opens, spy.calls)
			}
		})
	}
}

func TestNativeStoreCanceledCallerNeverOpens(t *testing.T) {
	h := newNativeHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := h.store.Load(ctx, "work")
	assertSentinels(t, err, context.Canceled)
	if h.opens != 0 {
		t.Fatalf("opens = %d, want 0", h.opens)
	}
}

// signalingContext reports its first Err call, which tells the test the caller
// is past the check made before waiting for the lock.
type signalingContext struct {
	context.Context
	once    sync.Once
	checked chan struct{}
}

func (c *signalingContext) Err() error {
	err := c.Context.Err()
	c.once.Do(func() { close(c.checked) })
	return err
}

func TestNativeStoreCanceledWaiterGetsItsContextError(t *testing.T) {
	tests := []struct {
		name    string
		openErr error
	}{
		{"waiter does not receive the opened store", nil},
		{"waiter does not receive the remembered failure", coreError(secretstore.KindUnavailable, 0, "")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			spy := &spyStore{}
			store := NewNativeStore(func(context.Context, secretstore.Options) (secretstore.Store, error) {
				close(entered)
				<-release
				return spy, test.openErr
			})
			first := make(chan error, 1)
			go func() { _, err := store.Exists(context.Background(), "work"); first <- err }()
			<-entered

			cancelable, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := &signalingContext{Context: cancelable, checked: make(chan struct{})}
			waiter := make(chan error, 1)
			go func() { _, err := store.Exists(ctx, "work"); waiter <- err }()
			<-ctx.checked
			cancel()
			close(release)

			assertSentinels(t, <-waiter, context.Canceled)
			wantCalls := 1
			if err := <-first; test.openErr != nil {
				wantCalls = 0
				assertSentinels(t, err, ErrCredentialStoreUnavailable)
			} else if err != nil {
				t.Fatalf("first caller: %v", err)
			}
			if spy.calls != wantCalls {
				t.Fatalf("store calls = %d, want %d", spy.calls, wantCalls)
			}
		})
	}
}

func TestNativeStoreWithoutOpenFunctionFailsInternally(t *testing.T) {
	_, err := NewNativeStore(nil).Load(t.Context(), "work")
	assertSentinels(t, err, ErrCredentialStoreInternal)
}

func TestNativeStoreRejectsBadInputBeforeOpening(t *testing.T) {
	calls := map[string]func(context.Context, *NativeStore, string) error{
		"exists": func(ctx context.Context, s *NativeStore, name string) error {
			_, err := s.Exists(ctx, name)
			return err
		},
		"load": func(ctx context.Context, s *NativeStore, name string) error { _, err := s.Load(ctx, name); return err },
		"save": func(ctx context.Context, s *NativeStore, name string) error {
			return s.Save(ctx, name, nativeCredential())
		},
		"delete": func(ctx context.Context, s *NativeStore, name string) error { return s.Delete(ctx, name) },
	}
	names := map[string]string{"empty": "", "leading dash": "-lead", "hash": "a#b", "space": "a b", "non-ascii": "ü", "too long": strings.Repeat("a", 65)}
	for operation, call := range calls {
		for label, name := range names {
			t.Run(operation+" with "+label+" name", func(t *testing.T) {
				h := newNativeHarness(t)
				if err := call(t.Context(), h.store, name); !errors.Is(err, profile.ErrInvalidProfile) {
					t.Fatalf("error = %v, want ErrInvalidProfile", err)
				}
				if h.opens != 0 {
					t.Fatalf("opens = %d, want 0", h.opens)
				}
			})
		}
	}
	t.Run("save with an invalid token", func(t *testing.T) {
		h := newNativeHarness(t)
		err := h.store.Save(t.Context(), "work", Credential{Token: "a\nb"})
		assertSentinels(t, err, ErrInvalidToken)
		if h.opens != 0 {
			t.Fatalf("opens = %d, want 0", h.opens)
		}
	})
}

func TestNativeStoreErrorsNeverCarryTheToken(t *testing.T) {
	leaky := errors.New("backend said " + nativeTokenMarker)
	payload := "confluence-cli:credential:v1\x00"
	tests := []struct {
		name string
		spy  spyStore
		open error
	}{
		{"unclassified open failure", spyStore{}, leaky},
		{"unclassified operation failure", spyStore{err: leaky}, nil},
		{"classified operation failure", spyStore{raw: []byte(nativeTokenMarker), err: coreError(secretstore.KindOther, 77, secretstore.Reason(nativeTokenMarker))}, nil},
		{"stored legacy token that fails validation", spyStore{raw: []byte(nativeTokenMarker + "\n")}, nil},
		{"stored payload with a marker field name", spyStore{raw: []byte(payload + `{"` + nativeTokenMarker + `":1}`)}, nil},
		{"stored payload with a bad binding", spyStore{raw: []byte(payload + `{"version":1,"token":"` + nativeTokenMarker + `","profile_identity":"x"}`)}, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spy := test.spy
			store := NewNativeStore(func(context.Context, secretstore.Options) (secretstore.Store, error) { return &spy, test.open })
			// Load runs first because it clears the bytes the other calls would reuse.
			_, loadErr := store.Load(t.Context(), "work")
			if loadErr == nil {
				t.Fatal("Load succeeded; the row exercises no error")
			}
			_, existsErr := store.Exists(t.Context(), "work")
			saveErr := store.Save(t.Context(), "work", Credential{Token: nativeTokenMarker})
			deleteErr := store.Delete(t.Context(), "work")
			for _, err := range []error{loadErr, existsErr, saveErr, deleteErr} {
				if err == nil {
					continue
				}
				if text := fmt.Sprintf("%v %+v %#v", err, err, err); strings.Contains(text, nativeTokenMarker) {
					t.Fatalf("error carries the token: %s", text)
				}
			}
		})
	}
}
