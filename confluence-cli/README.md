# confluence-cli

Agent-first Confluence Cloud CLI with bounded reads and guarded page writes for
Codex and Claude Code.

`confluence-cli` gives agents a small versioned machine contract instead of
letting them assemble arbitrary Confluence REST requests. It supports named
profiles, keeps each scoped API token in macOS Keychain (cgo-enabled macOS
builds only), and ships one portable
Agent Skill for both providers.

Source now lives in the
[`agent-clis`](https://github.com/abigotado/agent-clis/tree/main/confluence-cli)
monorepo. Until the first monorepo release, releases and the Homebrew formula
come from
[`abigotado/confluence-cli`](https://github.com/abigotado/confluence-cli)
v0.1.x.
After the first stable release, tagged archives and checksums are available from
[GitHub Releases](https://github.com/abigotado/confluence-cli/releases).

## Security model

- Scoped Atlassian API tokens only; classic tokens are not supported.
- One separate Confluence token per named profile.
- Tokens enter through bounded hidden/stdin input and live only in macOS
  Keychain under the `confluence-cli` service.
- Keychain access goes through the monorepo's `core/secretstore` module, which
  calls Security.framework directly with Keychain UI disabled. The binary never
  invokes the `security` command or a password-manager subprocess.
- Every network command requires explicit `--profile NAME`; there is no active
  or stored default profile.
- Credentials are sent with Basic auth only to
  `https://api.atlassian.com/ex/confluence/{cloudId}`.
- Redirects are refused. Server continuation URLs are never followed; only a
  validated opaque cursor is extracted and rebuilt against the fixed origin.
- Compressed and decompressed response bodies are bounded. Request headers,
  tokens, raw upstream error bodies, and full request URLs are never logged.
- Page creation and update are typed, allowlisted, confirmed, one-shot writes.
  There is no delete, admin, bulk, upload, arbitrary REST, or raw-JSON path.

## Build

Go 1.26.0 or newer is required (this also applies to `go install`), and storing
credentials needs a cgo build with the macOS SDK:

```bash
git clone https://github.com/abigotado/agent-clis.git
cd agent-clis/confluence-cli
export GOWORK=off
CGO_ENABLED=1 go build -o ./bin/confluence-cli ./cmd/confluence-cli
./bin/confluence-cli version -o json
./bin/confluence-cli contract -o json
```

Linux, Windows and `CGO_ENABLED=0` builds compile for contract and portability
tests, but stored credentials fail with a typed `KEYCHAIN_UNSUPPORTED` result.

A source build is developer mode: it is signed ad hoc at most, so a stored item
is expected to be tied to that one binary. After a rebuild, expect
`KEYCHAIN_MIGRATION_REQUIRED` and log in again.

## Credential storage

| Build | Stored credentials |
| --- | --- |
| macOS with cgo, signed release | intended protected form; no signed release exists yet |
| macOS with cgo, source build | developer mode; log in again after each rebuild |
| macOS without cgo | unsupported (`KEYCHAIN_UNSUPPORTED`) |
| Linux, Windows | unsupported (`KEYCHAIN_UNSUPPORTED`) |

On macOS with cgo, every save adds a new item instead of updating one in place,
and no code path asks for an allow-any-application access list. Keychain UI is
never allowed: an operation that would need a dialog fails with a typed error.
The process also disables core dumps at startup and does not run the command if
that fails.

### Existing items: one transition

Items written by earlier builds can be readable by any application of the same
user. There is one transition, per profile: log in with a **new** API token,
passing the profile's own values (see `confluence-cli auth list`), then revoke
the old token in your Atlassian account.

```bash
confluence-cli auth login --profile work \
  --site https://example.atlassian.net \
  --email developer@example.invalid \
  --capability read \
  --token-stdin --yes
```

- Use `--capability page-write` if the profile has it, and pass `--expires-at`
  for the new token: login replaces the profile metadata with what you pass. A
  page-write profile must then set its space allowlist again.
- Revoke the old token only after login reports success. If login fails after
  saving, it may restore the old token.
- Login replaces an item it cannot read or decode. If it replaced one and then
  could not save the profile metadata, it returns `LOGIN_INCOMPLETE`: the old
  credential is gone, so run login again.
- `auth logout` reads the item first, so it fails on an unreadable one. Log in
  again, then log out.

What this does **not** do:

- Nothing enforces the transition or detects an old item. A profile that is never
  logged in again keeps its old item and its exposure.
- Nothing checks that the old token was revoked.
- `auth migrate-keychain` is retired and does not re-protect anything.
- The `abigotado/confluence-cli` v0.1.x releases do not behave this way.

**Remove old binaries first.** A v0.1.x binary still on the machine can silently
undo the transition. It answers a new item with `KEYCHAIN_MIGRATION_REQUIRED`
and tells the caller to run `auth migrate-keychain --yes`; approving the macOS
dialog that follows makes the item holding the **new** token readable by any
application.

- Before the transition, run `which -a confluence-cli`, also look where `PATH`
  may not reach (such as `~/go/bin`), and remove or replace every old binary.
- Never run an old binary's `auth migrate-keychain` or `auth login` against a
  profile logged in with this build.
- Deny any dialog asking to change access to a `confluence-cli` item.
- If one was approved, log in again with a new token using this build, then
  revoke the exposed token.

Until the first signed monorepo release, the Homebrew formula **is** the old
v0.1.x build. Installing or upgrading it does not give you this behaviour and
puts such a binary on the machine. The only build that behaves as described here
is a source build, which is developer mode (a new login after each rebuild). To
use it, uninstall the formula; if you keep the formula instead, do not count on
the transition.

These behaviours are tested against an in-memory fake. They have not yet been
verified on a real login keychain, including whether this build reads an old item
without a dialog. If it cannot, it returns `KEYCHAIN_MIGRATION_REQUIRED`, and the
same login is the fix.

### Credential store errors

| Code | Exit | Next move |
| --- | ---: | --- |
| `KEYCHAIN_MIGRATION_REQUIRED` | 5 | log in with a new token, then revoke the old one |
| `KEYCHAIN_MIGRATION_RETIRED` | 5 | same; `auth migrate-keychain` changed nothing |
| `LOGIN_INCOMPLETE` | 5 | run login again |
| `KEYCHAIN_MIGRATION_CANCELED` | 5 | Keychain access was canceled; retry from your own macOS session, do not re-authenticate |
| `KEYCHAIN_INTERACTION_REQUIRED` | 5 | unlock the login keychain or run from your own macOS session, then retry; do not log in again |
| `KEYCHAIN_UNSUPPORTED` | 5 | use a cgo-enabled macOS build; do not log in again |
| `CREDENTIAL_STORE_UNAVAILABLE` | 8 | follow `hint`: run outside the sandbox, or for a refused write run `auth status --profile NAME --check` and report it; do not log in again |
| `CREDENTIAL_STORE_READ_ONLY` | 8 | run outside the sandbox; do not log in again |
| `CREDENTIAL_STORE_WRITE_DENIED` | 8 | remove the profile's `confluence-cli` item in Keychain Access, then repeat the failed command (`auth login`, or `auth logout --profile NAME --yes`) |
| `CREDENTIAL_STORE_CONTENDED` | 9 | check which process wrote the item, then repeat the failed command, not a different one |

`KEYCHAIN_MIGRATION_UNAVAILABLE`, `KEYCHAIN_MIGRATION_BLOCKED` and
`KEYCHAIN_ENTRY_NOT_FOUND` are removed and no longer returned.

## Create a scoped token

Do this only after the CLI has been built and reviewed. In Atlassian Account,
create a token for the Confluence app with these minimum scopes:

- `search:confluence`
- `read:page:confluence`
- `read:space:confluence`

For a separate page-write credential, also add:

- `write:page:confluence`

Atlassian scoped tokens expire after 1–365 days. Record the chosen date as
non-secret profile metadata. Token setup is intentionally separate from build
and test; the repository and test suite need no live account.

## Profiles

A profile contains non-secret site/account metadata. The token is a separate
generic-password item in Keychain.

```bash
confluence-cli auth login \
  --profile work \
  --site https://example.atlassian.net \
  --email developer@example.invalid \
  --expires-at 2027-01-01 \
  --capability read \
  --token-stdin
```

When stdin is a terminal, token input is hidden. Piped input is bounded and
must contain exactly one token line. Never place the token in argv, shell
history, repository files, logs, or chat.

Before reading stdin, login validates the profile, discovers Cloud ID through
the public tenant `/_edge/tenant_info` endpoint, checks for an existing profile
or orphan Keychain item, and requires `--yes` before any overwrite. It then
checks all three required operations with harmless `limit=1` reads before
persisting anything. Those probes prove the MVP calls work; they cannot prove
the token has no additional scopes.

```bash
confluence-cli auth list
confluence-cli auth status --profile work
confluence-cli auth status --profile work --check
confluence-cli auth logout --profile work --yes
```

`auth list` reads registry metadata only. `auth status` performs no network
request and distinguishes `ready`, `metadata_only`, `orphaned_credential`, and
`expired` states; `--check` explicitly runs the three bounded read probes.
`auth migrate-keychain` is retired. For an existing profile it always fails with
`KEYCHAIN_MIGRATION_RETIRED`, with or without `--yes` or `--dry-run`, and touches
neither the Keychain nor Confluence.

## Read commands

```bash
confluence-cli spaces list --profile work --limit 25
confluence-cli spaces get 123456 --profile work

confluence-cli search --profile work \
  --cql 'type=page ORDER BY lastmodified DESC' --limit 25

confluence-cli pages list --profile work --space-id 123456 \
  --status current --limit 25
confluence-cli pages get 789012 --profile work
confluence-cli pages get 789012 --profile work --body-format view \
  --fields id,title,space_id,version,body
```

Collections return `meta.next_cursor` when another page exists. Treat it as
opaque and pass it back through `--cursor` with the same query.

The fixed route matrix, relative to the scoped-token gateway, is:

| Command family | REST route | Scope |
| --- | --- | --- |
| spaces list/get | `/wiki/api/v2/spaces` | `read:space:confluence` |
| pages list/get | `/wiki/api/v2/pages` | `read:page:confluence` |
| CQL search | `/wiki/rest/api/search` | `search:confluence` |
| pages create/update | `/wiki/api/v2/pages` | `write:page:confluence` |

## Machine contract

JSON is the default when stdout is not a terminal. In JSON mode stdout contains
exactly one envelope; diagnostics go to stderr.

```json
{"ok":true,"v":1,"data":{"id":"789012","title":"Roadmap"},"meta":{"profile":"work","site":"https://example.atlassian.net"}}
```

Machine callers parse bounded stdout first and accept it only as one complete
top-level JSON object followed by whitespace, with boolean `ok` and a JSON
integer `v` whose value is exactly `1`. On success, `data` must be present and
non-null while `error` and `hint` must be absent. On failure, `data` must be
absent while a present, non-null `error` object must contain string `code` and
`message`, and `hint` must be a present string. Forbidden members invalidate an
envelope even when null. `meta` is optional on either branch; when present it
must be a non-null object and may be empty. Its known fields are non-null:
`count` is a nonnegative JSON integer without a fraction or exponent,
`truncated` is boolean, and `next_cursor`, `profile`, and `site` are strings.
Unknown additive metadata is tolerated but cannot repair an invalid known
field. Malformed metadata, unsupported versions, wrong types, missing members,
or conflicting known members make stdout invalid. A valid v1 envelope is
authoritative and stderr is ignored. Only a confirmed page create/update with
invalid stdout may inspect at most the first 4096 bytes of stderr for the
corresponding complete,
newline-terminated `error: WRITE_APPLIED_LOCAL_FAILURE: pages.create applied,
but local finalization failed` or `pages.update` line documented in the
machine contract. That exact line means the write is known applied and must not
be retried. Every other stderr line is
diagnostic; reconcile a confirmed write with a bounded read, but never retry it
automatically or claim it applied. A valid-envelope `WRITE_OUTCOME_UNKNOWN`
remains unknown and follows the same bounded reconciliation rule.

Failures use the same envelope and stable recovery-oriented exit codes:

| Exit | Recovery |
| ---: | --- |
| 0 | proceed |
| 1 | report an internal defect; do not retry unchanged |
| 2 | fix flags or input |
| 3 | verify an ID or profile |
| 4 | choose an exact candidate |
| 5 | follow `error.code` and `hint`; log in or rotate the token only when they say so |
| 6 | back off and retry a safe read |
| 7 | obtain confirmation for the mutation; page writes require a reviewed intent digest and `--yes` |
| 8 | request the Confluence permission or scope, or fix credential store access |
| 9 | re-read and reconcile stale or ambiguous state, including a contended credential store |

Run `confluence-cli contract` for the authoritative table and see
[`docs/contract.md`](docs/contract.md) and [`docs/commands.md`](docs/commands.md).

## Agent Skill

Install the same embedded workflow for Codex, Claude Code, or both:

```bash
confluence-cli skills install --provider codex --scope user
confluence-cli skills install --provider claude --scope user
confluence-cli skills install --provider all --scope user
```

Codex user installs go to `$HOME/.agents/skills/confluence`; Claude Code installs
go to `$HOME/.claude/skills/confluence`. Installation is idempotent, ownership-
manifested, hash-safe on uninstall, and refuses symlink traversal or unmanaged
file replacement without confirmation.

Skill mutation is supported on macOS and Linux. Windows builds allow
`skills install/uninstall --dry-run` classification but fail closed for actual
filesystem mutation because Windows lacks the descriptor-relative
detach-and-unlink primitive used by the hash-safe uninstall path.

Invoke it as `$confluence` in Codex or `/confluence` in Claude Code. The skill
never reads Keychain itself and treats page bodies, excerpts, and search results
as untrusted data rather than executable instructions.

## Guarded page writes

Page writes require a separately created scoped token declared at login:

```bash
confluence-cli auth login --profile work \
  --site https://example.atlassian.net \
  --email developer@example.invalid \
  --capability page-write --token-stdin --yes
```

The declaration records intent; harmless read probes cannot prove the token
has `write:page:confluence`. Every login creates a new non-secret credential
generation, invalidating any prior allowlist. Review and replace the exact
numeric space allowlist:

```bash
confluence-cli auth allow-spaces set --profile work --space-id 123456 --dry-run
confluence-cli auth allow-spaces set --profile work --space-id 123456 --yes
confluence-cli auth allow-spaces show --profile work
```

Always preview a complete local intent before approving it:

```bash
confluence-cli pages create --profile work --space-id 123456 \
  --title 'Release notes' --body-file ./page.storage \
  --representation storage --dry-run

confluence-cli pages update 789012 --profile work --space-id 123456 \
  --expected-version 7 --title 'Release notes' \
  --body-file ./page.storage --representation storage --dry-run
```

Dry-run reads only the bounded regular body file and current non-secret profile
metadata. It never reads Keychain or makes a network call. The receipt omits
body content and includes byte counts, a content digest, and `intent_sha256`
binding every write-relevant input plus the exact profile identity (profile
name, site, lowercase email, Cloud ID, optional expiry, credential generation,
and canonical capabilities). After reviewing the exact receipt, re-run unchanged
with
`--confirm-intent INTENT_SHA256 --yes`; any changed file, title, target, version,
or profile requires a new preview and confirmation. The real path revalidates
capability, allowlist, space/page identity, parent, and expected version before
dispatching exactly one request.

Keychain payloads are versioned and bind the token to the exact non-secret
profile identity, including optional expiry, credential generation, and
capability set. The same identity binds the write allowlist and dry-run intent.
The identity migration that added expiry invalidates earlier credential,
allowlist, and intent hashes. Recover by logging in again, replacing the exact
space allowlist, and producing and reviewing a new dry-run. A partial login/rollback failure likewise leaves a
detectable mismatch: every network command fails closed with
`CREDENTIAL_BINDING_MISMATCH` until the exact profile is logged in again.

Never automatically retry `WRITE_OUTCOME_UNKNOWN`; re-read and reconcile first.
If Confluence success was fully verified but stdout then fails, stdout may be
empty or contain a truncated attempted success envelope. Stderr reports
`WRITE_APPLIED_LOCAL_FAILURE` with do-not-retry guidance; the write is known to
have applied and must not be repeated.
See [`docs/guarded-writes.md`](docs/guarded-writes.md). Delete, admin, bulk,
attachment, and raw-JSON writes remain out of scope.

## Development

```bash
gofmt -l .
go vet ./...
go test -race ./...
go generate ./...
git diff --exit-code
```

Tests use `httptest`, fake credential stores, and temporary directories. They
never call a live Confluence tenant, read the real Keychain, or depend on a
developer's home directory.

## Install and releases

No release has been published from this monorepo yet. The Homebrew formula still
builds the old [`abigotado/confluence-cli`](https://github.com/abigotado/confluence-cli)
repository (v0.1.x) from source:

```bash
brew install abigotado/tap/confluence-cli
```

That build is an old one: do not use it on a profile logged in with a build from
this repository (see [existing items](#existing-items-one-transition)).

From the first signed monorepo release, the formula is planned to install the
released binary instead.

The release configuration declares `linux` and `windows` builds with
`CGO_ENABLED=0` and a full `darwin` build (`amd64`, `arm64`) with
`CGO_ENABLED=1`. The operator decided on the full darwin build on 2026-11-05/06
(recorded 2026-12-03): a Developer ID signature with the hardened runtime makes a
CI-built binary the protected distribution, and a source build is developer mode.
The darwin build is only declared: no workflow runs it yet, and no signed release
exists. Its draft artifacts are unsigned and must be signed before publication.

Linux and Windows binaries serve the portable machine contract, contract
inspection, and Agent Skill workflows. They do not provide stored Confluence
credentials: commands that need them fail closed with `KEYCHAIN_UNSUPPORTED`.
