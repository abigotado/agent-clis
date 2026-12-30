package auth

import (
	"fmt"

	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
)

// MayKeepOldEntry reports whether, on goos, an older trello-cli stored items
// that this build can neither see nor remove. On macOS the item names did not
// change, so removing an account removes the old item too. Empty goos means the
// running platform.
func MayKeepOldEntry(goos string) bool {
	switch platform(goos) {
	case "linux", "windows":
		return true
	default:
		return false
	}
}

// oldEntryRemoval tells the user how to remove the old item by hand. It never
// suggests 'secret-tool search', which prints the secret.
func oldEntryRemoval(goos, account string) string {
	// Reached only for a name too long to address: otherwise removing an
	// account removes the old item on macOS too.
	if platform(goos) == "darwin" {
		return fmt.Sprintf("remove the item with service '%s' and account '%s' in Keychain Access", KeyringService, entryName(account))
	}
	if platform(goos) == "windows" {
		removal := fmt.Sprintf("remove the Generic Credential named '%s:%s' in Windows Credential Manager", KeyringService, entryName(account))
		if account == DefaultAccount {
			removal += fmt.Sprintf(", and '%s:%s' if it is there", KeyringService, legacyUser)
		}
		return removal
	}
	removal := fmt.Sprintf("unlock the keyring, then run 'secret-tool clear service %s username %s'", KeyringService, entryName(account))
	if account == DefaultAccount {
		removal += fmt.Sprintf(", and 'secret-tool clear service %s username %s'", KeyringService, legacyUser)
	}
	return removal
}

// OldEntryNote is what a successful login adds for a name that may still have
// an old item.
func OldEntryNote(goos, account string) string {
	return "an entry stored by an older trello-cli may remain: " + oldEntryRemoval(goos, account)
}

// OldEntryAfterLogout reports a logout that removed the current item and the
// name, but cannot vouch for an old item. twin says another registered account
// differs only in case, which leaves no promise about a later logout.
func OldEntryAfterLogout(goos, account string, twin bool) error {
	next := "the name is forgotten, so another logout will succeed without finding it"
	if twin {
		next = "the name is forgotten"
	}
	return errx.Auth("KEYRING_OLD_ENTRY_REMAINS", "the current entry and the name of account %q were removed, but an entry stored by an older trello-cli may remain; %s", account, next).
		WithHint("%s; then revoke that token in Trello and use a new one", oldEntryRemoval(goos, account))
}

// OldEntryUnderOtherSpelling is OldEntryAfterLogout for a name that is not
// registered while other, differing only in case, is. The old item may be that
// account's, whose current login is separate, so only manual removal is advised.
func OldEntryUnderOtherSpelling(goos, account, other string) error {
	return errx.Auth("KEYRING_OLD_ENTRY_REMAINS", "the current entry of account %q was removed, but an entry stored by an older trello-cli may remain, and Windows does not tell %q and %q apart there; this is reported while %q is registered", account, account, other, other).
		WithHint("%s (it may be the old entry of account %q, whose current login is separate and stays); then revoke that token in Trello and log in again wherever it is still used", oldEntryRemoval(goos, account), other)
}

// OversizedNameAfterLogout reports the logout of a registered name longer than
// the store can address: the name is forgotten, and nothing in the store was
// touched.
func OversizedNameAfterLogout(goos, account string) error {
	return errx.Auth("KEYRING_OLD_ENTRY_REMAINS", "the name of account %q was removed, but the entry an older trello-cli stored under it was not: this version cannot address a name longer than %d bytes", account, maxAccountNameBytes).
		WithHint("%s; then revoke that token in Trello and use a new one", oldEntryRemoval(goos, account))
}

// OldEntryBlocksRename refuses a rename that would drop the only record of the
// name an old item is stored under.
func OldEntryBlocksRename(from, to string) error {
	return errx.Auth("KEYRING_OLD_ENTRY_REMAINS", "account %q was not renamed: an entry stored by an older trello-cli may remain under that name", from).
		WithHint("run 'trello-cli auth login --account %s', then 'trello-cli auth logout --account %s'", to, from)
}

// MissingRegistered reports a registered account for which the store has
// nothing, as happens to an entry an older version wrote where this build
// cannot see it. On Linux a locked keyring can look the same.
func MissingRegistered(goos, account string) error {
	missing := errx.Auth("KEYRING_RELOGIN_REQUIRED", "account %q is registered, but no credentials were found; an older version of trello-cli may have stored them", account)
	if platform(goos) == "linux" {
		return missing.WithHint("unlock the keyring and retry; if it still fails, run 'trello-cli auth login --account %s'", account)
	}
	return missing.WithHint("run 'trello-cli auth login --account %s'", account)
}
