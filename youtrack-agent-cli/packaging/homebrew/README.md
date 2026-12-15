# Homebrew Formula inputs

`modules.json` and `homebrewcheck` protect the complete Go dependency closure
and rehearse an offline standard-CLI build with CGO enabled. Since v0.13.0 the
published Formula installs a signed prebuilt binary rather than building from
source (see [Homebrew](../../docs/homebrew.md)), so these files no longer feed
the Formula's install. They remain the dependency-closure gate for the release
build and for any source build. They do not publish a Formula to the tap,
validate a Formula, or establish signing, native Gate evidence, or write
readiness.

The manifest must match the complete `require` closure in `go.mod`. Each digest
is for the corresponding Go proxy `.zip`, not for a VCS or GitHub archive.
`homebrewcheck` rejects replacements and validates both `go.sum` entries before
it accepts a module.

Stage downloads with the standard Go proxy layout:

```text
<proxy-dir>/<module-path>/@v/<version>.zip
```

Then run the network-free dependency-closure and standard-CLI build rehearsal:

```bash
go run ./tools/homebrewcheck --proxy-dir <proxy-dir>
```

Add `--build` to rehearse the source build. The checker creates a disposable
source tree, derives `vendor/` and `vendor/modules.txt` from the verified proxy
zips, and builds with empty caches, `CGO_ENABLED=1`, `GOPROXY=off`,
`GOSUMDB=off`, and `GOTOOLCHAIN=local`. It does not contact YouTrack or the
Keychain.

The tap PR remains the Formula validation boundary: it must pass `brew audit`,
an install from the pinned release archives, and `brew test`, and the tap's CI
checks the installed binary's Developer ID signature. The Formula itself is
rendered from `youtrack-agent-cli.rb.tmpl` in this directory by the release
tooling after it re-verifies the signed archives; see [Verifying a
download](../../docs/homebrew.md#verifying-a-download). Passing this checker
alone does not prove that the Formula is publishable, signed, or eligible to
enable guarded writes.
