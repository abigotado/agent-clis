# Credentials

This binary holds a Trello API key and token that grant full read/write access
to every board the user can see. Treat both as live credentials.

## Storage

Credentials are stored per named account, one keychain entry each
(`account:<name>`). Selection is **per invocation and never stateful**: there is
deliberately no command that switches an active account. An active-account
setting is hidden global state, two concurrent invocations would race over it,
and the loser would silently act on the wrong board — the failure this tool is
built to prevent everywhere else.

The item name is compatibility-sensitive: service `trello-cli`, account
`account:<name>`, plus the legacy `credentials` account for the default account
only. Do not rename these identifiers: on macOS they are how an entry written by
an older version is found, replaced and removed.

The stored value is `trello-cli:credential:v1`, a NUL byte and strict JSON.
Anything else under the name is an older version's entry: it is never decoded
and reads as `KEYRING_RELOGIN_REQUIRED`. Change the format only with a new
version marker.

`auth logout` must never report success while a secret the tool knows about is
still stored. On Linux and Windows an older version's entry lives under a name
this version cannot see, so the account registry records the names known to have
none (`noOldEntry`), and logout of any other name fails with
`KEYRING_OLD_ENTRY_REMAINS`. A name removed with that error is never marked
again, and a damaged registry file must never lead to such a mark, neither when
it is read nor after it has been replaced.

Resolution order, most specific first. Explicit beats implicit, per-invocation
beats stored:

1. `--account NAME`
2. `TRELLO_API_KEY` / `TRELLO_TOKEN`
3. `TRELLO_CLI_ACCOUNT`
4. the stored default account
5. the only account, when exactly one exists

The order matters and is not arbitrary. The environment path is the headless,
CI, and agent path, and it must be reachable without opening the store at all.

Credentials are **never** written to a config file, a cache file, a log, or the
repository. `internal/config` holds defaults; it does not hold secrets. The
account registry under the user config directory holds account *names* only —
the store cannot be enumerated, which is why that file exists.

Store access goes through `core/secretstore` and nothing else: no cgo, no
`go-keyring`, no `/usr/bin/security` or other subprocess, no file fallback. The
store is opened lazily with `InteractionNever`; the one exception is `auth
login` on Linux, which may ask the keyring to unlock. A store that cannot be
used is never reported as a missing credential, and no hint for it, for a locked
store or for a refused write tells the user to log in again. A Darwin build with
`CGO_ENABLED=0` is environment-only.

On Linux and Windows another process already running as the same local user is
outside the threat model. On macOS an item is limited to the binary that wrote
it, so another program reaching it without a dialog is in scope. Credential
exposure to a different local OS user at ordinary permissions is in scope
everywhere.

Every change to stored credentials or the registry runs under
`Registry.LockWrites`, which fails closed. Records that an older binary must not
be able to drop (forgotten names, lost names) live in `old-entries.json`, not in
`accounts.json`. Login saves the new item before removing the legacy one.

## Handling

- Never print a token. `auth status` prints a fingerprint — a short hash prefix
  — and the key's last four characters at most.
- Never put a credential in a URL that gets logged. Trello takes `key` and
  `token` as query parameters, so any request-logging path must redact the query
  string before writing it.
- Redact in error messages too. A wrapped `*url.Error` contains the full URL
  including the token; translate it before it reaches the user or a log.
- `-v/--verbose` output goes to stderr and is subject to the same redaction.
- Never write a real token into a test fixture, a golden file, or a comment.

## Review triggers

Any change touching `internal/auth`, request construction in `internal/trello`,
logging, or error formatting needs an explicit check that no code path can emit
a token. Grep the diff for `token`, `key`, `Authorization`, `security`,
`os/exec`, and `%v` on a request or URL value.
