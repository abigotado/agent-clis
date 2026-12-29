# Contributing

`confluence-cli` is a single Go binary whose command surface is consumed far more
often by an AI agent shelling out to it than by a human typing. Most of the
rules below follow from that one fact: exit codes, the JSON envelope, and flag
names are a published API, and a caller cannot notice a silent change to them.

## Before you open a pull request

A self-contained bug fix needs no preamble — send it. For anything that adds a
command, changes a flag, changes output, or touches the exit-code table, open
an issue first and agree on the surface. That conversation is cheaper than a
rewritten PR, and a rejected command surface is the most expensive thing to
discover after the code is written.

## Setup

`confluence-cli` is a module in the
[`agent-clis`](https://github.com/abigotado/agent-clis) monorepo. `go.mod` is
the source of truth for the Go version: it declares the language version and the
`toolchain` that CI builds with. The language version floor is Go 1.26, which
`core` requires.

```bash
git clone https://github.com/abigotado/agent-clis.git
cd agent-clis
.githooks/install
cd confluence-cli
export GOWORK=off
go build ./...
```

`go.work` is not committed, so build and test this module with `GOWORK=off`.

`.githooks/install`, run from the repository root, points `core.hooksPath` at
the root `.githooks/`, so the pre-push hook gates every module and the agent
harness before anything leaves your machine. It mutates local Git config, which
is why it is a deliberate opt-in rather than something the repo does to you;
`.githooks/uninstall` reverses it.

## The validation gate

Inside `confluence-cli/`:

```bash
export GOWORK=off
gofmt -l $(git ls-files '*.go')   # must print nothing
go vet ./...
go test -race ./...
```

On macOS, also run `CGO_ENABLED=0 go test ./...`. A change to
`.goreleaser.yaml` or to the release-config checks needs this, from the
repository root:

```bash
ruby .github/scripts/verify-confluence-cli-release-config_test.rb
```

`-race` is not optional here. The Confluence client paces and retries from shared
state, and a data race in it surfaces as a wrong rate-limit decision rather
than a crash — the kind of bug that reproduces once a week in someone else's
terminal.

Say in the pull request what you ran. Never describe a surface you did not
touch as green.

## Generated files — read this before your first pull request

Three sets of files are generated. Hand-editing any of them fails CI with a
message that will not explain itself, so it is worth two minutes now.

**`.claude/` and `.codex/`** are compiled from the root `.agents/` and are
git-ignored.
Never commit them. The compiler that produces them is vendored at the repository root, in
`.agents/scripts/compiler.py`; run `python3 .agents/scripts/compiler.py` from the
root to regenerate them. CI checks that they stay untracked. (Hook commands render with an absolute path, so a committed copy
would bake one machine's checkout into the repository.)

**`.cursor/rules/*.mdc`** at the repository root are tracked mirrors of the
canonical rules (`.agents/rules/*.md` and each module's `rules/*.md`) and are
the one generated artifact that *is* committed, because Cursor has no compile
step. If you change a canonical rule, run from the repository root:

```bash
python3 .agents/scripts/sync-rules.py
python3 -m unittest discover -s .agents/tests -p 'test_*.py'
```

A new rule must also be registered in `.agents/scripts/sync-rules.py`: shared
rules in `RULES`, this module's rules in `CLI_RULES["confluence-cli"]`. The
script rejects an unregistered or nested rule.

**`docs/commands.md`, `docs/contract.md`, and `assets/skills/confluence/reference/`**
are generated from the binary itself, which is what makes the claim that the
shipped agent skill cannot drift from the code true. Any change to the command
surface or to `internal/errx` means:

```bash
go generate ./...
```

Commit the result in the same commit as the code. CI regenerates and fails on
any diff.

## Rules that apply to the code

[`AGENTS.md`](AGENTS.md) is the entry point and routes to the scoped rules in
`rules/` and in the root `.agents/rules/`. Read the ones your change touches —
they are short, and they exist because each one has already been broken once:

| Surface | Rules |
| --- | --- |
| Package boundaries or a new dependency | [architecture](rules/architecture.md) |
| Exit codes, the envelope, flags, output | [architecture](rules/architecture.md), [CLI contract](rules/cli-contract.md) |
| Any Go code | [Go style](../.agents/rules/go-style.md) |
| Any behavior change | [testing](rules/testing.md) |
| Credentials, auth, requests, logging, errors | [secrets](rules/secrets.md) |

Three that catch most first pull requests:

- **JSON-mode stdout carries only the response envelope.** Every log, warning,
  progress line, and prompt goes to stderr. Text, raw, and help are explicit
  caller-selected exceptions.
- **Dependency direction is verified, not assumed.** `internal/cli` never calls
  `net/http`, `internal/confluence` never imports `internal/auth`, and
  `internal/errx` imports nothing else from this module.
- **Every network command requires `--profile`.** There is no active profile
  switch. Future page mutations must follow `docs/guarded-writes.md`, including
  capability migration, local-only dry-run, confirmation, and a bound space
  allowlist.

## Contract changes

Adding a field, a command, or an `error.code` is additive and needs no
ceremony. Renaming or removing an envelope field, changing its type, renaming a
flag, or reassigning an exit code is breaking — discuss it in an issue first.

Two specifics worth knowing before you write the code:

- **Prefer a new `error.code` over a new exit code.** An exit code is justified
  only by a *distinct recovery action*. If the caller's next move is the same as
  for an existing code, it is a new `error.code`.
- **`TestEnvelopeKeySetIsPinned` fails on any rename, removal, or addition to
  the envelope key set.** That failing test is the moment to decide whether `v`
  bumps — not an obstacle to route around.

## Tests

Every behavior change needs a test that fails without the change.

Test at boundaries, not internals: `net/http/httptest` for HTTP, an injected
fake `CredentialStore` for command and transaction behavior, `core`'s
`secretstoretest.Memory` for the native adapter, `t.TempDir()` for the filesystem,
and `t.Setenv()` for the environment. Tests never reach Confluence Cloud, the
real OS Keychain, or the developer's home directory.

Do not weaken an assertion to make a failing test pass. Report the failure.

## Credentials

This binary holds a Confluence API token that grants the permissions of its Atlassian
account. Treat it as a live credential.

Never commit one — not in source, a fixture, a golden file, or a comment. Never
paste Authorization headers, Keychain output, environment dumps, or verbose
credential-bearing traces into an issue. See [SECURITY.md](SECURITY.md) if a
token may have leaked.

## Branches, commits, and merges

- Branch from `main` and name the branch for the change.
- Commit subjects are imperative and say what changes and why it matters, not
  which files moved — for example, *"Stop auth list reading the keychain, defer
  index writes, pin the envelope"*.
- **Pull requests are squash-merged**, so the pull request title becomes the
  commit subject on `main`. Give it the same care as a commit subject.
- One concern per pull request. Repository-wide formatting, `go mod tidy`, and
  dependency upgrades do not ride along with a feature — Dependabot owns the
  last two.

## What CI enforces

The root workflow `.github/workflows/ci.yaml` runs these jobs:

| Job | Enforces |
| --- | --- |
| `confluence` | on Linux, macOS, and Windows: the toolchain matches `go.mod`, `gofmt`, `go vet`, `go mod verify`, `go build`, tests (`-race` on Linux/macOS, `-count=1` on Windows), and that `go generate` produces no diff; `govulncheck` and the release version ldflags on Linux; the credential backend build modes and CGO-disabled tests on macOS |
| `confluence-windows` | the Windows skill-mutation fail-closed test under `-race`, and the Windows build |
| `repo` | repository-wide checks, including workflow linting, the agent harness, and the release-config test |

The required check is `ci-ok`, which fails if any job it needs fails. If you
contribute from a fork, the first run waits for a maintainer to approve the
workflow — that is GitHub's default for new contributors, not a problem with your
pull request.

## Releasing

This monorepo cannot release `confluence-cli` yet: no workflow here publishes
it, and CI does not run GoReleaser on its config. A later release pull request
adds that. `.goreleaser.yaml` already declares the full darwin build, which needs
a macOS runner and local signing, but nothing runs it yet. Until then, releases and the Homebrew formula stay at
[`abigotado/confluence-cli`](https://github.com/abigotado/confluence-cli)
(v0.1.x). Do not create a root `v*` tag.

## License

This project is MIT licensed. By contributing you agree that your contribution
is licensed under the same terms.
