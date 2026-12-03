package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/abigotado/agent-clis/confluence-cli/internal/auth"
	"github.com/abigotado/agent-clis/confluence-cli/internal/errx"
	"github.com/abigotado/agent-clis/confluence-cli/internal/profile"
)

func TestTranslateLocalContract(t *testing.T) {
	const (
		marker      = "SENTINEL-TOKEN-MARKER-7f3a"
		sandboxHint = "stop and ask the operator to run this outside the sandbox; do not change a sandbox policy yourself; do not re-authenticate"
		refusedHint = "the credential store refused the write; run 'confluence-cli auth status --profile work' and report the failure to the operator; do not re-authenticate"
		loginCmd    = "'confluence-cli auth login --profile work --site <site> --email <email> --capability <capability> --token-stdin --yes' with the profile's own values (see 'confluence-cli auth list')"
		relogin     = "re-run " + loginCmd + " and a new API token, then revoke the old token"
		deniedHint  = "remove the confluence-cli item for profile work in Keychain Access, then run 'confluence-cli auth login' again"
		contendHint = "another process replaced the stored credential; run 'confluence-cli auth login' again only after checking which process wrote it"
		authHint    = "run 'confluence-cli auth login --profile NAME' or rotate the API token"
		bugHint     = "this is a bug in confluence-cli; do not retry unchanged"
		usageHint   = "check the flags against --help"
	)
	type want struct {
		reason string
		exit   errx.Code
		hint   string
	}
	var (
		loginIncomplete = want{"LOGIN_INCOMPLETE", 5, "re-run " + loginCmd}
		refused         = want{"CREDENTIAL_STORE_UNAVAILABLE", 8, refusedHint}
		unavailable     = want{"CREDENTIAL_STORE_UNAVAILABLE", 8, sandboxHint}
		readOnly        = want{"CREDENTIAL_STORE_READ_ONLY", 8, sandboxHint}
		denied          = want{"CREDENTIAL_STORE_WRITE_DENIED", 8, deniedHint}
		contended       = want{"CREDENTIAL_STORE_CONTENDED", 9, contendHint}
		internal        = want{"INTERNAL", 1, bugHint}
		usage           = want{"USAGE", 2, usageHint}
		canceled        = want{"CANCELED", 6, "re-run the command"}
		timeout         = want{"TIMEOUT", 6, "raise --timeout, then retry"}
	)
	join := errors.Join
	type row struct {
		name string
		err  error
		want want
	}
	tests := []row{
		{"login incomplete is auth", auth.ErrLoginIncomplete, loginIncomplete},
		{"write refused keeps neutral hint", auth.ErrCredentialStoreWriteRefused, refused},
		{"unavailable asks to leave the sandbox", auth.ErrCredentialStoreUnavailable, unavailable},
		{"read only store", auth.ErrCredentialStoreReadOnly, readOnly},
		{"write denied has its own code", auth.ErrCredentialStoreWriteDenied, denied},
		{"contended is conflict with own hint", auth.ErrCredentialStoreContended, contended},
		{"store internal is internal", auth.ErrCredentialStoreInternal, internal},
		{"migration retired asks for relogin", auth.ErrKeychainMigrationRetired, want{"KEYCHAIN_MIGRATION_RETIRED", 5, relogin}},
		{"migration required hint is relogin", auth.ErrKeychainMigrationRequired, want{"KEYCHAIN_MIGRATION_REQUIRED", 5, relogin}},

		{"profile required", profile.ErrProfileRequired, want{"PROFILE_REQUIRED", 2, "re-run with --profile NAME"}},
		{"invalid profile metadata", profile.ErrInvalidProfile, usage},
		{"missing profile", profile.ErrNotFound, want{"NOT_FOUND_PROFILE", 3, "verify the profile key or name and --profile"}},
		{"existing profile needs confirmation", profile.ErrAlreadyExists, want{"CONFIRMATION_REQUIRED", 7, "obtain approval, then re-run with --yes"}},
		{"overwrite needs confirmation", auth.ErrOverwriteConfirmationRequired, want{"CONFIRMATION_REQUIRED", 7, "obtain approval, then re-run with --yes"}},
		{"corrupt registry", profile.ErrCorruptRegistry, internal},
		{"insecure registry permissions", profile.ErrInsecurePermissions, internal},
		{"missing credential", auth.ErrNotFound, want{"CREDENTIAL_NOT_FOUND", 5, authHint}},
		{"binding mismatch", auth.ErrCredentialBindingMismatch, want{"CREDENTIAL_BINDING_MISMATCH", 5, "re-run auth login for this exact profile; existing write allowlists will remain stale until explicitly replaced"}},
		{"unsupported build", auth.ErrUnsupported, want{"KEYCHAIN_UNSUPPORTED", 5, authHint}},
		{"interaction not allowed", auth.ErrInteractionNotAllowed, want{"KEYCHAIN_INTERACTION_REQUIRED", 5, authHint}},
		{"keychain entry not found", auth.ErrKeychainEntryNotFound, want{"KEYCHAIN_ENTRY_NOT_FOUND", 5, "run 'confluence-cli auth login --profile work --token-stdin'"}},
		{"migration blocked", auth.ErrKeychainMigrationBlocked, want{"KEYCHAIN_MIGRATION_BLOCKED", 5, "run from an interactive macOS session: 'confluence-cli auth migrate-keychain --profile work --yes'"}},
		{"migration canceled", auth.ErrKeychainMigrationCanceled, want{"KEYCHAIN_MIGRATION_CANCELED", 5, "retry 'confluence-cli auth migrate-keychain --profile work --yes'"}},
		{"migration unavailable", auth.ErrKeychainMigrationUnavailable, want{"KEYCHAIN_MIGRATION_UNAVAILABLE", 5, "use a cgo-enabled macOS build, then retry 'confluence-cli auth migrate-keychain --profile work --yes'"}},
		{"invalid token", auth.ErrInvalidToken, usage},
		{"stored invalid token stays usage", fmt.Errorf("%w: %w", auth.ErrStoredCredentialInvalid, auth.ErrInvalidToken), usage},
		{"stored invalid payload stays internal", fmt.Errorf("%w: %w", auth.ErrStoredCredentialInvalid, errors.New("payload")), internal},
		{"unknown error is internal", errors.New("unknown"), internal},
		{"canceled", context.Canceled, canceled},
		{"deadline", context.DeadlineExceeded, timeout},

		{"write refused wins over the unavailable it wraps, joined", join(auth.ErrCredentialStoreUnavailable, auth.ErrCredentialStoreWriteRefused), refused},
		{"write denied wins over migration required", join(auth.ErrKeychainMigrationRequired, auth.ErrCredentialStoreWriteDenied), denied},
		{"login incomplete wins over canceled", join(context.Canceled, auth.ErrLoginIncomplete), loginIncomplete},
		{"login incomplete wins over deadline", join(context.DeadlineExceeded, auth.ErrLoginIncomplete), loginIncomplete},
		{"login incomplete wins over store failure", join(auth.ErrCredentialStoreUnavailable, auth.ErrLoginIncomplete), loginIncomplete},
		{"login incomplete wins over registry failure", join(profile.ErrCorruptRegistry, auth.ErrLoginIncomplete), loginIncomplete},
	}
	for _, store := range []struct {
		name string
		err  error
		want want
	}{
		{"write refused", auth.ErrCredentialStoreWriteRefused, refused},
		{"unavailable", auth.ErrCredentialStoreUnavailable, unavailable},
		{"read only", auth.ErrCredentialStoreReadOnly, readOnly},
		{"write denied", auth.ErrCredentialStoreWriteDenied, denied},
		{"contended", auth.ErrCredentialStoreContended, contended},
		{"store internal", auth.ErrCredentialStoreInternal, internal},
	} {
		tests = append(tests,
			row{store.name + " is not hidden by a missing credential", join(auth.ErrNotFound, store.err), store.want},
			row{store.name + " is not hidden by a missing profile", join(profile.ErrNotFound, store.err), store.want},
		)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The marker stands for secret material carried by a lower layer.
			wrapped := fmt.Errorf("%s: %w: %w", marker, tt.err, errors.New(marker))
			var got *errx.Error
			if err := translateLocal(wrapped, "work"); !errors.As(err, &got) {
				t.Fatalf("translateLocal = %T, want *errx.Error", err)
			}
			if got.Reason != tt.want.reason || got.Code != tt.want.exit || got.Hint != tt.want.hint {
				t.Fatalf("got %s/%d hint %q, want %s/%d hint %q", got.Reason, got.Code, got.Hint, tt.want.reason, tt.want.exit, tt.want.hint)
			}
			if got.Message == "" || strings.Contains(got.Message, marker) || strings.Contains(got.Hint, marker) {
				t.Fatalf("unsafe or empty message %q hint %q", got.Message, got.Hint)
			}
		})
	}
}
