# Security policy

`trello-cli` holds a Trello API key and token that grant full read/write access
to every board the account can see. Anything that can expose them, or make the
binary act on a board you did not select, is a security issue rather than a bug.

## Supported versions

The latest release only. This is a `0.x` series: fixes ship in the next
release, and there are no backports to earlier tags.

## Reporting a vulnerability

Report privately through GitHub:
[**Report a vulnerability**](https://github.com/abigotado/agent-clis/security/advisories/new).
That opens a draft advisory visible only to the maintainer.

Do not open a public issue for a suspected vulnerability, and do not describe
one in a pull request.

This is a personally maintained project — expect an acknowledgement within
about a week. A fix ships in the next release, and the advisory is published
with credit once it does, unless you would rather not be named.

## Never include a live credential in a report

A redacted reproduction is always enough. `trello-cli auth status` prints a
fingerprint and the last four characters of the key, which is the right level
of detail for a report.

If you believe a token has already been exposed, revoke it first — Trello
account settings, *Allowed Applications* — and then report. Revoking is
immediate and costs you one `trello-cli auth login`.

## Credential store boundary

Stored credentials go through the shared `core/secretstore` package: the macOS
Keychain, Windows Credential Manager or a Linux Secret Service provider. It never
delegates to a subprocess and never falls back to a file. The repository
[security policy](../SECURITY.md) records what each platform protects.

On macOS an item trusts only the binary that wrote it, so a different build of
trello-cli cannot read it and asks for a new `auth login`. No command shows
Keychain UI; an operation that would need it fails with a typed error. A
CGO-disabled macOS build is environment-only.

Versions before this one wrote items that are not read any more. On macOS
`auth login` replaces such an item. On Linux and Windows it lives under another
name and stays until removed by hand; `auth logout` says so instead of reporting
success.

## macOS distribution integrity

macOS is distributed from source rather than as a downloaded executable. The
planned Homebrew package will be a Formula that pins an immutable tag archive
by SHA-256 and builds locally with cgo, selecting the Keychain backend. Until that Formula lands, install from a source checkout. The release
pipeline publishes prebuilt archives only for Linux and Windows.

Until Developer ID signing and Apple notarization are available, adding a
prebuilt Darwin archive or cask is a policy violation. Removing
`com.apple.quarantine` is not a substitute for establishing artifact identity;
no supported installer runs `xattr` or otherwise bypasses Gatekeeper.

## In scope

- Any path that writes a key or token to disk, a log, stdout, or an error
  message. `*url.Error` carrying a full request URL is the classic one.
- Any path where attacker-controlled Trello content — a board, list, card, or
  label name — changes what the binary executes, or escapes the envelope on
  stdout.
- Anything that makes an invocation act on a different account or board than
  the resolution order in
  [`rules/secrets.md`](rules/secrets.md) specifies.
- Credential material reachable by another local OS user at ordinary
  permissions.
- A credential path that invokes `/usr/bin/security`, a password-manager helper,
  or another subprocess instead of the native credential store.
- A macOS keychain query that can open authentication UI instead of returning a
  typed failure.
- `auth logout` reporting success while a secret the tool knows about is still
  stored.
- A release or installer path that distributes an unsigned prebuilt Darwin
  executable or removes Gatekeeper quarantine instead of building from source.

## Out of scope

- Trello's own API behavior, rate limits, and permission model.
- A token you pasted into your own shell history or exported into a shared
  environment.
- On Linux and Windows, credential access by another process already running as
  the same local user. On macOS a Keychain item is limited to the binary that
  wrote it, so reaching it from another program without a dialog is in scope.
  Exposure to a different local user is in scope everywhere.
- Compromise of the machine, its user account, or its OS keychain. The keychain
  is a trust boundary this tool relies on; it does not replace it.
- Reports produced solely by a scanner, with no path from the finding to an
  exposed credential or a wrong write.
