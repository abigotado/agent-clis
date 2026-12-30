package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unicode/utf8"

	"github.com/abigotado/agent-clis/core/secretstore"
	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
)

const (
	// MaxSecretBytes bounds one stored credential value.
	MaxSecretBytes = 8 << 10
	// valuePrefix marks a value this format wrote. A value without it is never
	// decoded.
	valuePrefix = "trello-cli:credential:v1\x00"
)

// OpenFunc opens the native secret store. Production passes secretstore.Open;
// tests pass a function that returns an in-memory fake.
type OpenFunc func(context.Context, secretstore.Options) (secretstore.Store, error)

// NativeStore keeps credentials in the operating system's credential store
// through core/secretstore. It opens the store on first use, so building it
// reads nothing. A successful open and a classified open failure are
// remembered; a context error is not, so a canceled first call cannot poison
// later calls.
type NativeStore struct {
	open OpenFunc
	goos string

	mu     sync.Mutex
	opened bool
	store  secretstore.Store
	err    error
}

var _ LoginStore = (*NativeStore)(nil)

// NewNativeStore returns a lazily opened store. goos selects the platform
// behaviour and the recovery hints; empty means the running platform.
func NewNativeStore(open OpenFunc, goos string) *NativeStore {
	return &NativeStore{open: open, goos: platform(goos)}
}

// NewDefaultStore returns the production store. It does not touch the
// operating system's store until it is used.
func NewDefaultStore() *NativeStore {
	return NewNativeStore(secretstore.Open, runtime.GOOS)
}

// platform resolves an injected operating system name, where empty means the
// running one, so a zero value never silently selects another platform's rules.
func platform(goos string) string {
	if goos == "" {
		return runtime.GOOS
	}
	return goos
}

// backend returns the opened store. interaction takes effect only on the call
// that opens it, because core fixes the mode for the whole process.
func (s *NativeStore) backend(ctx context.Context, interaction secretstore.Interaction) (secretstore.Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("open credential store: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The wait for the lock can outlast the caller's context.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("open credential store: %w", err)
	}
	if s.opened {
		return s.store, s.err
	}
	if s.open == nil {
		return nil, errors.New("credential store has no open function")
	}
	store, err := s.open(ctx, secretstore.Options{MaxSecretBytes: MaxSecretBytes, Interaction: interaction})
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			s.opened, s.err = true, err
		}
		return nil, err
	}
	s.opened, s.store = true, store
	return store, nil
}

func itemKey(item string) secretstore.Key {
	return secretstore.Key{Service: KeyringService, Account: item}
}

// isNotFound reports a genuine miss. The reason is checked first: a keychain
// that cannot be used from this process says nothing about the credential.
func isNotFound(err error) bool {
	var failure *secretstore.Error
	return errors.As(err, &failure) &&
		failure.Reason != secretstore.ReasonKeychainUnusable &&
		failure.Kind == secretstore.KindNotFound
}

// Load reads one account's credentials without ever allowing interaction. A
// missing entry is not an error: it returns the zero Credentials so the caller
// can fall through. An entry this format did not write is an error.
func (s *NativeStore) Load(ctx context.Context, account string) (Credentials, error) {
	if err := ValidateAccountName(account); err != nil {
		return Credentials{}, err
	}
	item := entryName(account)
	store, err := s.backend(ctx, secretstore.InteractionNever)
	if err != nil {
		return Credentials{}, mapStoreError(s.goos, opOpen, account, item, err)
	}
	raw, err := store.Load(ctx, itemKey(item))
	// Best effort: only this Go copy is cleared, never the platform's.
	defer clear(raw)
	if isNotFound(err) {
		return Credentials{}, s.checkLegacy(ctx, store, account)
	}
	if err != nil {
		return Credentials{}, mapStoreError(s.goos, opLoad, account, item, err)
	}
	creds, ok := decodeValue(raw)
	if !ok {
		return Credentials{}, reloginRequired(account, nil)
	}
	return creds, nil
}

// checkLegacy turns a surviving pre-accounts item into a login request for the
// default account. Its value is never read.
func (s *NativeStore) checkLegacy(ctx context.Context, store secretstore.Store, account string) error {
	if account != DefaultAccount {
		return nil
	}
	exists, err := store.Exists(ctx, itemKey(legacyUser))
	if err != nil {
		return mapStoreError(s.goos, opLoad, account, legacyUser, err)
	}
	if exists {
		return reloginRequired(account, nil)
	}
	return nil
}

// Save writes one account's credentials for a rename. It never allows
// interaction and never removes the pre-accounts item.
func (s *NativeStore) Save(ctx context.Context, account string, creds Credentials) error {
	value, err := prepareSave(ctx, account, creds)
	if err != nil {
		return err
	}
	defer clear(value)
	item := entryName(account)
	store, err := s.backend(ctx, secretstore.InteractionNever)
	if err != nil {
		return mapStoreError(s.goos, opOpen, account, item, err)
	}
	if account == DefaultAccount {
		exists, err := store.Exists(ctx, itemKey(legacyUser))
		if err != nil {
			return mapStoreError(s.goos, opSave, account, legacyUser, err)
		}
		if exists {
			return legacyAccountExists()
		}
	}
	if err := store.Save(ctx, itemKey(item), value); err != nil {
		return mapStoreError(s.goos, opSave, account, item, err)
	}
	return nil
}

// SaveForLogin writes credentials the user just supplied. For the default
// account it then removes the pre-accounts item, so a failed write leaves that
// item untouched; if only the removal fails, the error is a
// [*LegacyItemRemainsError] and the new credentials are stored. On Linux it may
// ask to unlock the keyring, which works only when this is the first store use
// of the process.
func (s *NativeStore) SaveForLogin(ctx context.Context, account string, creds Credentials) error {
	value, err := prepareSave(ctx, account, creds)
	if err != nil {
		return err
	}
	defer clear(value)
	interaction := secretstore.InteractionNever
	if s.goos == "linux" {
		interaction = secretstore.InteractionAllowed
	}
	item := entryName(account)
	store, err := s.backend(ctx, interaction)
	if err != nil {
		return mapStoreError(s.goos, opOpen, account, item, err)
	}
	if err := store.Save(ctx, itemKey(item), value); err != nil {
		return mapStoreError(s.goos, opSave, account, item, err)
	}
	if account == DefaultAccount {
		if err := store.Delete(ctx, itemKey(legacyUser)); err != nil {
			return legacyItemRemains(s.goos, account, err)
		}
	}
	return nil
}

// Delete removes one account's items and confirms each is gone. Deleting a
// missing item succeeds.
func (s *NativeStore) Delete(ctx context.Context, account string) error {
	if err := ValidateAccountName(account); err != nil {
		return err
	}
	store, err := s.backend(ctx, secretstore.InteractionNever)
	if err != nil {
		return mapStoreError(s.goos, opOpen, account, entryName(account), err)
	}
	// The pre-accounts item goes first: if the current item were removed and
	// this failed, the default account would still hold a secret.
	if account == DefaultAccount {
		if err := s.deleteItem(ctx, store, account, legacyUser); err != nil {
			return err
		}
	}
	return s.deleteItem(ctx, store, account, entryName(account))
}

func (s *NativeStore) deleteItem(ctx context.Context, store secretstore.Store, account, item string) error {
	if err := store.Delete(ctx, itemKey(item)); err != nil {
		return mapStoreError(s.goos, opDelete, account, item, err)
	}
	exists, err := store.Exists(ctx, itemKey(item))
	if err != nil {
		return mapStoreError(s.goos, opDelete, account, item, err)
	}
	if exists {
		return deleteIncomplete(account)
	}
	return nil
}

// prepareSave runs every check that needs no store access and returns the
// encoded value.
func prepareSave(ctx context.Context, account string, creds Credentials) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("save credentials: %w", err)
	}
	if err := ValidateAccountName(account); err != nil {
		return nil, err
	}
	if !creds.Valid() {
		return nil, errx.Usage("both an API key and a token are required")
	}
	// JSON encoding would silently replace invalid bytes, storing a different
	// credential from the one supplied.
	if !utf8.ValidString(creds.APIKey) || !utf8.ValidString(creds.Token) {
		return nil, errx.Usage("the API key and token must be valid UTF-8").
			WithHint("pass the API key and token exactly as Trello issued them")
	}
	payload, err := json.Marshal(creds)
	if err != nil {
		return nil, errx.Internal("encode credentials: %v", err).
			WithHint("this is a bug in trello-cli; do not retry")
	}
	defer clear(payload)
	value := append([]byte(valuePrefix), payload...)
	if len(value) > MaxSecretBytes {
		return nil, credentialsTooLarge()
	}
	return value, nil
}

// decodeValue accepts exactly what prepareSave emits. Comparing the re-encoded
// bytes refuses unknown, repeated, or differently spelled fields and any
// surrounding data.
func decodeValue(value []byte) (Credentials, bool) {
	payload, found := bytes.CutPrefix(value, []byte(valuePrefix))
	if !found {
		return Credentials{}, false
	}
	var creds Credentials
	if err := json.Unmarshal(payload, &creds); err != nil || !creds.Valid() {
		return Credentials{}, false
	}
	canonical, err := json.Marshal(creds)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, payload) {
		return Credentials{}, false
	}
	return creds, true
}
