package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/abigotado/agent-clis/core/secretstore"
	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
)

// operation is what the caller was doing when the store failed. It is the
// outer operation, not the store call: an existence check made while removing
// or saving is part of a write, and must not suggest logging in.
type operation int

const (
	opOpen operation = iota
	opLoad
	opSave
	opDelete
)

func (o operation) writes() bool { return o == opSave || o == opDelete }

// mapStoreError turns a core/secretstore failure into a contract error. The
// reason is checked before the kind, so a keychain that cannot be used from
// this process is never read as a missing or unreadable credential. account is
// the CLI account name and item the store's account attribute. The quoted core
// text comes from a closed vocabulary and carries no secret.
//
// Every error sets its own hint: the errx.Auth default tells the caller to log
// in, which is wrong for most of these.
func mapStoreError(goos string, op operation, account, item string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("credential store: %w", err)
	}
	var failure *secretstore.Error
	if !errors.As(err, &failure) {
		return errx.Internal("the credential store returned an unclassified failure").
			WithHint("this is a bug in trello-cli; do not retry").
			Wrap(err)
	}
	if failure.Reason == secretstore.ReasonKeychainUnusable {
		return storeUnavailable(goos, failure).Wrap(err)
	}
	switch failure.Kind {
	case secretstore.KindUnavailable:
		return storeUnavailable(goos, failure).Wrap(err)
	case secretstore.KindAccessDenied:
		if failure.Backend != "keychain" {
			return errx.Auth("KEYRING_UNAVAILABLE", "the credential store denied access: %v", failure).
				WithHint("check the credential store provider's access policy, or set %s and %s", EnvAPIKey, EnvToken).
				Wrap(err)
		}
		switch {
		case op.writes():
			return errx.Auth("KEYRING_WRITE_DENIED", "the keychain denied the change for account %q: %v", account, failure).
				WithHint("remove the item with service '%s' and account '%s' in Keychain Access, then re-run the command", KeyringService, item).
				Wrap(err)
		case op == opLoad:
			return reloginRequired(account, err)
		}
	case secretstore.KindInteractionRequired, secretstore.KindCanceled:
		return errx.Auth("KEYRING_LOCKED", "the credential store needs to be unlocked: %v", failure).
			WithHint("unlock the keychain or keyring, then retry").
			Wrap(err)
	case secretstore.KindCorrupt:
		corrupt := errx.Auth("KEYRING_CORRUPT", "the stored entry for account %q is unreadable: %v", account, failure)
		if goos == "linux" {
			return corrupt.WithHint("retry first; if it still fails, check the Secret Service provider").Wrap(err)
		}
		return corrupt.WithHint("run 'trello-cli auth login --account %s'", account).Wrap(err)
	case secretstore.KindTooLarge:
		switch op {
		case opLoad:
			return reloginRequired(account, err)
		case opSave:
			return credentialsTooLarge().Wrap(err)
		}
	case secretstore.KindContended:
		return errx.Retryable("KEYRING_CONTENDED", 0, "the stored entry for account %q changed during the operation", account).
			WithHint("retry the command").
			Wrap(err)
	case secretstore.KindInvalidArgument:
		return errx.Internal("the credential store rejected a request: %v", failure).
			WithHint("this is a bug in trello-cli; do not retry").
			Wrap(err)
	}
	if op.writes() {
		return errx.Auth("KEYRING_WRITE_FAILED", "the credential store did not accept the change for account %q: %v", account, failure).
			WithHint("report this error; do not re-authenticate").
			Wrap(err)
	}
	return storeUnavailable(goos, failure).Wrap(err)
}

func storeUnavailable(goos string, failure *secretstore.Error) *errx.Error {
	unavailable := errx.Auth("KEYRING_UNAVAILABLE", "the credential store is unavailable: %v", failure)
	switch {
	// Only a build without cgo has no macOS backend to name.
	case goos == "darwin" && failure.Backend == "none":
		return unavailable.WithHint("set %s and %s, or use a macOS build with cgo enabled", EnvAPIKey, EnvToken)
	case goos == "linux":
		return unavailable.WithHint("set %s and %s, or run outside the sandbox with a Secret Service provider that has a 'default' collection alias", EnvAPIKey, EnvToken)
	default:
		return unavailable.WithHint("set %s and %s, or run trello-cli outside the sandbox", EnvAPIKey, EnvToken)
	}
}

// LegacyItemRemainsError reports a login that stored the new credentials but
// could not remove the pre-accounts item. It unwraps to the contract error.
type LegacyItemRemainsError struct{ cause *errx.Error }

func (e *LegacyItemRemainsError) Error() string { return e.cause.Error() }

func (e *LegacyItemRemainsError) Unwrap() error { return e.cause }

// legacyItemRemains keeps the code of the usual mapping and replaces its hint,
// which would otherwise read as if nothing had been stored.
func legacyItemRemains(goos, account string, err error) error {
	mapped := errx.Translate(mapStoreError(goos, opSave, account, legacyUser, err))
	var contract *errx.Error
	if !errors.As(mapped, &contract) {
		// Unreachable: the mapping returns contract or context errors only.
		contract = errx.Internal("remove the old entry: %v", mapped)
	}
	hint := fmt.Sprintf("the new credentials are stored; run 'trello-cli auth login --account %[1]s' again to remove the old entry ('trello-cli auth logout --account %[1]s' removes it together with the new credentials)", account)
	var failure *secretstore.Error
	if errors.As(err, &failure) && failure.Backend == "keychain" &&
		failure.Kind == secretstore.KindAccessDenied && failure.Reason != secretstore.ReasonKeychainUnusable {
		hint += fmt.Sprintf("; or remove the item with service '%s' and account '%s' in Keychain Access", KeyringService, legacyUser)
	}
	contract.Hint = hint
	return &LegacyItemRemainsError{cause: contract}
}

// reloginRequired reports an entry this build cannot use. cause may be nil.
func reloginRequired(account string, cause error) error {
	return errx.Auth("KEYRING_RELOGIN_REQUIRED", "the entry for account %q was stored by an older version or another build of trello-cli", account).
		WithHint("run 'trello-cli auth login --account %s'", account).
		Wrap(cause)
}

func credentialsTooLarge() *errx.Error {
	return errx.Usage("the API key and token are too large to store").
		WithHint("pass the API key and token exactly as Trello issued them")
}

func deleteIncomplete(account string) error {
	return errx.Auth("KEYRING_DELETE_INCOMPLETE", "an entry for account %q is still stored after removal", account).
		WithHint("run 'trello-cli auth logout --account %s' again", account)
}

func legacyAccountExists() error {
	return (&errx.Error{
		Code:    errx.CodeUsage,
		Reason:  "ACCOUNT_EXISTS",
		Message: fmt.Sprintf("an entry stored by an older version already exists for account %q", DefaultAccount),
	}).WithHint("run 'trello-cli auth logout --account %s' first if you mean to replace it", DefaultAccount)
}
