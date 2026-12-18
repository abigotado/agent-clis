# confluence-cli agent rules

`confluence-cli` is a single Go binary that manages Confluence. Its command
surface is a machine contract. `README.md` here is the product reference. The
shared rules in the root [`AGENTS.md`](../AGENTS.md) apply as well.

Inside this directory, where a root shared rule names YouTrack specifics, the
rules under [`rules/`](rules/) govern.

## Rule router

| Surface | Required rules |
| --- | --- |
| Package boundaries, a new package, or a dependency change | [architecture](rules/architecture.md) |
| Exit codes, the JSON envelope, flag names, or output format | [architecture](rules/architecture.md), [CLI contract](rules/cli-contract.md) |
| Any Go code | [Go style](../.agents/rules/go-style.md) |
| Any behavior change | [testing](rules/testing.md) |
| Credentials, auth, request construction, logging, or error formatting | [secrets](rules/secrets.md) |
| Pushing, validating, or CI | [quality gates](../.agents/rules/quality-gates.md) |

## Dependency direction

`internal/cli` never imports `net/http`. `internal/confluence` never imports
`internal/auth` or `internal/profile`. `internal/errx` imports nothing from this
module. `core/secretstore` is imported only from `darwin && cgo` files in
`internal/auth` and `cmd/confluence-cli`; other builds must not depend on it.
Anything user-facing goes through `internal/output`. Check this with
`go list -deps` or an import grep, not by eye.

## Generated files

The contract's single source is `internal/errx`, and the command reference comes
from the Cobra tree. `docs/contract.md`, `docs/commands.md`, and the same two
files under `assets/skills/confluence/reference/` are generated; never edit them
by hand.

## Gates

Run these inside this directory, with `GOWORK=off`, for what the change touches:

```bash
export GOWORK=off
gofmt -l $(git ls-files '*.go')
go vet ./...
go test -race ./...
CGO_ENABLED=0 go test ./...      # on macOS: the build without the Keychain backend
go generate ./...                # the result must be committed
```

On Windows the tests run as `go test -count=1 ./...`. The release configuration
test runs from the repository root:

```bash
ruby .github/scripts/verify-confluence-cli-release-config_test.rb
```

## Never

- Print, log, or commit a Confluence API token. See
  [secrets](rules/secrets.md).
- In JSON mode, write to stdout anything but the response envelope. Text, raw,
  and explicit help output are caller-selected exceptions.
- Renumber an exit code or rename an envelope field without treating it as a
  breaking change.
