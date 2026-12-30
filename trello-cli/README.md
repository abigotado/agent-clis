# trello-cli

Manage Trello from the command line, or from an AI agent shelling out to it.

Every invocation prints one JSON envelope on stdout and exits with a code that
names the caller's next move, so an agent can drive it with no model in the
parsing loop. `--help` is the one exception: it is prose, for people.

- **Stable envelope** — `{"ok":true,"v":1,"data":…,"meta":…}` or
  `{"ok":false,"v":1,"error":…,"hint":…}` on stdout, for every invocation except
  `--help`, which is prose for humans. JSON automatically whenever stdout is not
  a terminal, text when you are at one. stderr carries logs only.
- **Documented exit codes** — 0 through 7, one per distinct recovery action.
  `trello-cli contract` prints the table as JSON at runtime.
- **Resolution that never guesses** — pass `--board "Sprint 12" --list Doing`,
  not ids. Exact name wins, then a unique case-insensitive prefix. Two matches
  is exit 4 with every candidate attached, never a coin flip. Substring matching
  exists behind `--fuzzy` and is off by default.
- **Dry-run rails** — every mutating command takes `--dry-run` and reports the
  ids the names resolved to without calling Trello. `cards delete` needs
  `--yes`. `TRELLO_CLI_READONLY` turns every write to Trello into a usage error.
- **Installable skill** — `trello-cli skills install` teaches Claude Code,
  Codex, and Cursor how to call it, reference docs included.

## Install

The source now lives in the
[`agent-clis`](https://github.com/abigotado/agent-clis) monorepo. No release has
been published from it yet, so the commands below still build the old
[`abigotado/trello-cli`](https://github.com/abigotado/trello-cli) repository.

The old Homebrew cask is being retired because it installed a downloaded,
unsigned macOS executable and removed its quarantine metadata. Do not reinstall
it. A source-building macOS Formula will replace it after the next stable tag
provides an immutable source archive and SHA-256. Until then, build the merged
`main` branch locally to use the native Keychain backend:

```bash
git clone https://github.com/abigotado/trello-cli.git
cd trello-cli
CGO_ENABLED=1 go build -o trello-cli ./cmd/trello-cli
```

Go 1.26.0 or newer:

```bash
go install github.com/abigotado/trello-cli/cmd/trello-cli@latest
```

Until the next stable tag, `@latest` still resolves to the previous release;
use the checkout build above when you specifically need the new native macOS
credential backend.

On macOS, source builds need cgo and the macOS SDK. Stored credentials go
through the shared `core/secretstore` package on every platform: the Keychain on
macOS, Credential Manager on Windows and a Secret Service provider on Linux.
Nothing runs `/usr/bin/security` or another helper program, and nothing falls
back to a file. A macOS build with `CGO_ENABLED=0` is environment-only:
commands can use `TRELLO_API_KEY` and `TRELLO_TOKEN`, but stored credentials are
unavailable.

Or from a checkout:

```bash
go build -o trello-cli ./cmd/trello-cli
```

Or download a prebuilt binary from
[Releases](https://github.com/abigotado/trello-cli/releases) — Linux and
Windows on amd64 and arm64. Each release carries a checksums file. Prebuilt
Darwin binaries are deliberately unavailable until they can be Developer ID
signed and notarized:

```bash
shasum -a 256 -c trello-cli_VERSION_checksums.txt --ignore-missing
```

`trello-cli version` reports the build any of these produced, which is the first
thing to include in a bug report. A release download or local checkout also
reports the commit it was built from; a `go install` build compiles the module
zip, which carries no VCS history, so it reports its version and leaves
`commit` empty. Source distributions such as the upcoming Homebrew Formula
inject their release tag as a fallback without changing the response shape.

## Authenticate

Get an API key at <https://trello.com/power-ups/admin> and authorize it to get a
token. Then store the pair in the OS keychain, giving it to `auth login` on
stdin — the key on the first line, the token on the second:

```bash
{ read -rs 'k?API key: '; echo; read -rs 't?Token: '; echo; printf '%s\n%s\n' "$k" "$t" | trello-cli auth login; unset k t; }
```

Paste that as **one line**. Split across several, the shell hands the next line
to `read` instead of waiting for you to type. Nothing echoes while you paste the
key or the token; that is `read -s` doing its job, not the terminal hanging.

Add `--account work` for a second account — repeat the same line, changing only
the name. `trello-cli auth default work` then picks which one is used when no
account is named.

Add `--dry-run` to rehearse: it reports the account it would write to and stores
nothing.

### Stored credentials

Versions before this one kept credentials in a different form, and this one does
not read them. Log in once per account with `auth login`; a new API token is the
safest choice, followed by revoking the old one. Until then a command for that
account fails with `KEYRING_RELOGIN_REQUIRED` and names the command to run.
`auth migrate-keychain` is retired: it changes nothing and answers
`KEYCHAIN_MIGRATION_RETIRED`.

A registered account with nothing stored is an error, in `auth status` and
`auth list --check` too. On Linux and Windows, a login made before accounts
existed is not visible at all: commands answer that you are not logged in.

Account names are limited to 120 bytes. `auth logout` still forgets a longer
name registered by an older version, and tells you to remove its entry by hand.

**macOS: log in again after every rebuild or upgrade.** A Keychain item is
readable only by the binary that wrote it, and trello-cli is built from source
there without a signing identity, so each new build is a new application.
Remove older builds: one of them can log in over a newer item and leave it
readable by any application again.

No command shows Keychain UI. An operation that would need a dialog fails with a
typed error. On Linux, `auth login` may ask your keyring to unlock; every other
command reports `KEYRING_LOCKED` instead.

**Linux and Windows: remove the old entry by hand.** Older versions stored
entries under other names, which this version can neither see nor delete. When
such an entry may exist, `auth logout` removes what this version stored, forgets
the name and fails with `KEYRING_OLD_ENTRY_REMAINS`. It says this once: the name
is forgotten, so a second logout succeeds without finding the old entry, and that
success does not mean the entry is gone. A later login under the name mentions it
again, and logging that out fails the same way. On Windows, where older entries
ignored case, logout of `work` keeps reporting while `Work` is still registered;
the current login of `Work` is separate and stays. Remove the old entry, then
revoke its token:

- Linux (unlock the keyring first):
  `secret-tool clear service trello-cli username account:NAME`
- Windows: in Credential Manager, under Generic Credentials, remove
  `trello-cli:account:NAME`.

`auth rename` refuses such an account. Log in under the new name, then log out
the old one. A login made before accounts existed is removed by `auth logout` or `auth
login` of `default` on macOS. On Linux and Windows it is removed by hand:
`secret-tool clear service trello-cli username credentials`, or the Generic
Credential `trello-cli:credentials`.

Known limits on Linux: a keyring that hides items while locked can look empty, so
unlock it before `auth logout`; and `--timeout` may not bound every call to the
keyring.

Put the wrong credential under a name? `trello-cli auth rename old new` moves it
without ever displaying it, and carries the default across if it was the
default. It refuses to overwrite a name that already exists.

`--api-key` and `--token` still work and are still part of the contract, but
prefer stdin. A credential passed as a flag lands in the shell history, and for
as long as the process runs it is in the argv that `ps` will print for anything
running as you.

For CI and headless agents, set `TRELLO_API_KEY` and `TRELLO_TOKEN` instead.
The environment is read first, and the credential store is not touched at all.

Credentials are chosen per invocation, most specific first:

1. `--account NAME`
2. `TRELLO_API_KEY` + `TRELLO_TOKEN`
3. `TRELLO_CLI_ACCOUNT`
4. the account set by `trello-cli auth default <account>`
5. the only stored account, when exactly one exists

There is deliberately no "switch account" command: an active-account setting is
hidden global state that two concurrent invocations would race over, and the
loser would act on the wrong board. `trello-cli auth status` reports what this
invocation would use; `trello-cli auth list` shows the stored names.

## Agent quickstart

```bash
trello-cli skills install --provider claude   # or: codex, cursor, all
```

That writes a `trello` skill — the agent-facing instructions plus the generated
command and contract references — into the directory the provider reads
(`~/.claude/skills`, `~/.codex/skills`, `~/.cursor/skills`). Use
`--scope project` to install into the current repository instead.

Re-running is safe: files this tool wrote are refreshed in place, and it refuses
to touch a file it did not write unless you pass `--yes`. `--dry-run` reports
exactly what would change and writes nothing. `trello-cli skills uninstall`
removes only the files it installed that still match what it installed.

## A worked example

Names go in. When one is ambiguous, the tool stops instead of picking:

```console
$ trello-cli cards list --board Sprint; echo "exit=$?"
{
  "ok": false,
  "v": 1,
  "error": {
    "code": "AMBIGUOUS_BOARD",
    "message": "\"Sprint\" matches 2 boards",
    "candidates": [
      { "id": "5f2b1c9e4a1d2b3c4d5e6f70", "name": "Sprint 12", "kind": "board" },
      { "id": "5f2b1c9e4a1d2b3c4d5e6f71", "name": "Sprint 13", "kind": "board" }
    ]
  },
  "hint": "re-run with --board-id using an id from candidates"
}
exit=4
```

Exit 4 means one thing and has one fix: pick a candidate and re-run with its id.
Exit 3 does the same with `did_you_mean`. Before a write, `--dry-run` shows what
the names resolved to:

```console
$ trello-cli cards create --board-id 5f2b1c9e4a1d2b3c4d5e6f70 \
    --list Doing --name "Fix login" --dry-run
{
  "ok": true,
  "v": 1,
  "data": {
    "action": "cards create",
    "changes": { "name": "Fix login" },
    "dryRun": true,
    "target": {
      "board": "5f2b1c9e4a1d2b3c4d5e6f70",
      "list": "6a2b1c9e4a1d2b3c4d5e6f80"
    }
  }
}
```

Drop `--dry-run` to apply it.

## Reference

- [`docs/commands.md`](docs/commands.md) — every command and flag, which are
  required, and which are gated. Generated from the binary.
- [`docs/contract.md`](docs/contract.md) — the envelope and the exit-code table.
  Generated from the binary.
- `trello-cli <command> --help` for the same, at the terminal.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — how to build, test, and send a change:
  the validation gate, the generated files, and what counts as a contract break.
- [`AGENTS.md`](AGENTS.md) — the rule router the scoped working rules hang off.
- [`SECURITY.md`](SECURITY.md) — how to report a vulnerability privately.

Environment: `TRELLO_CLI_BOARD` and `TRELLO_CLI_LIST` supply defaults for
`--board` and `--list`; `TRELLO_CLI_READONLY` disables every write to Trello —
it takes `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`, and refuses anything
else rather than guess which way you meant it; `TRELLO_CLI_TIMEOUT`,
`TRELLO_CLI_CONCURRENCY`, and `TRELLO_CLI_BASE_URL` tune the rest.
