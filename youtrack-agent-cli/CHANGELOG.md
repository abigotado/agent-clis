# Changelog

All notable changes to `youtrack-agent-cli` are listed here. Release tags are
`youtrack-agent-cli/vX.Y.Z`. The text of a `## vX.Y.Z` section is the body of
that version's GitHub release, so each section is written for the people who
install it.

## v0.13.1

The macOS binaries are notarized.

### Install

- The macOS archives (`youtrack-agent-cli_0.13.1_darwin_arm64.tar.gz` and
  `youtrack-agent-cli_0.13.1_darwin_amd64.tar.gz`) carry binaries signed with
  the same Developer ID identity as v0.13.0 and now notarized by Apple, so a
  copy downloaded with a browser passes Gatekeeper. A bare executable cannot
  carry a stapled ticket, so Gatekeeper checks the ticket online the first
  time a downloaded copy runs.
- The identifier and the designated requirement are unchanged, so Keychain
  access granted to v0.13.0 carries over without a re-login or a migration.
- Commands, flags and output are unchanged.

## v0.13.0

First release with signed macOS binaries.

### Install

- macOS archives for Apple silicon and Intel are attached to the release
  (`youtrack-agent-cli_0.13.0_darwin_arm64.tar.gz` and
  `youtrack-agent-cli_0.13.0_darwin_amd64.tar.gz`, checksums in
  `checksums-darwin.txt`). The binaries are signed with a Developer ID
  certificate under the identifier `dev.abigotado.youtrack-agent-cli` and need
  macOS 13 (Ventura) or later.
- The Homebrew formula in `abigotado/tap` is switching from a source build to
  these signed binaries. Until the tap update for this version is merged,
  `brew install` still builds from source with an ad hoc identity.
- A source build (`go install`, `go build`) is a developer mode. It gets a new
  identity on every rebuild.

### Credentials move to the shared secret store

- The CLI now stores credentials through the shared core secret store. The item
  keeps its service and account names, so the stored credential is found
  unchanged.
- A credential saved by an earlier build needs a one-time transition per
  profile. Until then the CLI reports `CONFIRMATION_REQUIRED` (exit 7) without
  showing a dialog, and its hint names the next step. Either:
  - log in again with `auth login --profile NAME --yes` and revoke the old
    token (recommended); or
  - run `auth migrate-keychain --profile NAME --yes --timeout 5m`. It shows one
    system dialog; choose **Allow**, never **Always Allow**.
- After the transition, later signed upgrades need no migration. An ad hoc or
  source build is refused the same way after each rebuild and needs a re-login
  or a migrate each time.
- `auth login` and `auth import-token` can now replace a credential the build
  cannot read, once the overwrite is confirmed.
- A refresh that is due first re-saves the current credential. If the store
  refuses, the command stops with the store's own error code before any token
  request, so nothing is redeemed.
- The process lowers its core-dump limit at start-up. If that fails, every
  invocation fails with `INTERNAL` (exit 1).

### New error codes

- `CREDENTIAL_STORE_UNAVAILABLE` (exit 8): the Keychain cannot be used from this
  process, as in a sandbox. Stop, ask the operator to run the command outside
  the sandbox, and do not re-authenticate.
- `CREDENTIAL_STORE_READ_ONLY` (exit 8): the Keychain refuses writes because the
  store is read-only or sandboxed.
- `CREDENTIAL_STORE_CONTENDED` (exit 9): another process replaced the stored
  credential. Run `auth status --profile NAME`, then retry.
- `LOGIN_INCOMPLETE` (exit 5): a confirmed login replaced an unreadable
  credential but could not save the profile metadata; the previous credential is
  gone. Log in again for that profile.

No exit code was renumbered and the envelope is unchanged.

### Behaviour changes

- Inside a sandbox that blocks the Keychain, a stored credential used to report
  `CREDENTIAL_NOT_FOUND` (exit 5, "re-authenticate"). It now reports
  `CREDENTIAL_STORE_UNAVAILABLE` (exit 8). An agent that treated exit 5 as a
  reason to log in again must now stop and ask the operator instead.
- An ad hoc rebuild at the same path used to fail with a raw Keychain status
  error. It now reports `CONFIRMATION_REQUIRED` (exit 7).
- A Keychain write refused for an unrecognized status reports
  `CREDENTIAL_STORE_UNAVAILABLE` (exit 8) instead of `INTERNAL` (exit 1).
- The hint of `CONFIRMATION_REQUIRED` for an unreadable stored credential now
  names `auth migrate-keychain` or a fresh login.
- `auth migrate-keychain` has new help text. Its flags are unchanged, and it
  still requires `--yes` and refuses `--dry-run`.

The full list is in the credential store section of
[docs/contract.md](https://github.com/abigotado/agent-clis/blob/main/youtrack-agent-cli/docs/contract.md).
