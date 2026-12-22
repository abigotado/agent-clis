# Homebrew

## Standard macOS Formula

The standard macOS distribution channel is a published Formula in the
maintained tap that installs a signed prebuilt binary (decision of 2026-12,
first signed release v0.13.0). A merged source change reaches Homebrew only
after its own release tag, a signed release and a merged tap update; check
`version` before relying on newly documented behavior:

An untagged source checkout reports `devel`. A `devel` build can be used for
development, but it is not a tagged Formula release. The released v0.3.0
supports reads; new operator-write source changes require their own release
and tap update before they appear in an installed binary.

```bash
brew install abigotado/tap/youtrack-agent-cli
youtrack-agent-cli version -o json
```

The Formula downloads the darwin archive for the machine's architecture from
the GitHub release and pins its SHA-256. It installs the single executable
and builds nothing, so it has no Go dependency. The executable is signed with
a Developer ID Application certificate (team `5XCS9FFW5Z`, hardened runtime,
code identifier `dev.abigotado.youtrack-agent-cli`) and carries a designated
requirement pinned to that certificate's leaf hash, which is how the Keychain
recognizes the same program across upgrades. The minimum macOS version is 13.
From v0.13.1 the binaries are also notarized by Apple; v0.13.0 is signed but
not notarized. Notarization matters for a file downloaded with a browser, which
gets a Gatekeeper quarantine mark (`brew` and `curl` do not set one): a
notarized binary passes Gatekeeper, an unnotarized one is blocked. A bare
executable in a `.tar.gz` cannot carry a stapled ticket, so Gatekeeper looks the
ticket up online the first time a downloaded copy runs. See [Verifying a
download](#verifying-a-download) to check what you installed.

### Decision record: signed prebuilt binary formula (2026-12)

Status: accepted, effective with v0.13.0.

The Formula switches from building from source to installing a signed
prebuilt binary. Reason: Homebrew's source build produced an ad hoc signature
whose identity changed with every build, so each upgrade or reinstall lost
Keychain access and needed a re-login or a migrate. A binary signed with one
Developer ID certificate and a leaf-pinned designated requirement keeps one
identity across upgrades, so only the first move to a signed build needs a
one-time transition per profile (see below).

Superseded decision (2026-09 and earlier, source-built, no Developer ID): the
Formula pinned a checksummed immutable source release and had Homebrew build
it locally with Go and `CGO_ENABLED=1`, linking the native macOS
Security.framework Keychain backend. It was not a downloaded binary, so it
needed neither Apple Developer membership nor Developer ID signing,
notarization, or an installer that removes Gatekeeper quarantine. This
decision is superseded by the one above; it still describes `go install`,
`go build` and any source build, which stay a developer mode with an ad hoc
identity.

The Formula carries the standard CLI, including explicit-profile OAuth,
Keychain credential storage, REST reads, local journal operations, and the
Agent Skill installer. The Linux portable Remote-MCP-only release is unchanged:
it remains credential-free and does not gain a macOS archive from this Formula.

The release sequence is deliberately simple: merge the source change, push the
release tag so CI builds and attests the unsigned darwin binaries, sign and
publish the archives on the operator's Mac (`tools/sign-release`), then merge
the tap PR that pins the published archives and their SHA-256. The
`tap.yaml` workflow opens that tap PR only after it re-verifies the signed
binaries. A Formula update never builds from a mutable branch.

`TAP_TOKEN`, the credential that can open the tap PR, is protected by the
required reviewer of the `tap` environment, not by the workflow file: a
`release` event runs the `tap.yaml` of the tagged commit, so that commit's copy
of the workflow decides what runs. Before approving a run, the approver must
confirm that the run's commit is on `main` and that its `tap.yaml` is the
reviewed one.

### OAuth error-code transition — historical v0.2.0 design

The following compatibility notes describe the original v0.2.0 transition;
their historical "planned" wording does not mean the standard Formula is
unpublished today. Operator writes have the separate release boundary above.

The planned tagged `v0.2.0` standard CLI changes machine recovery for
authorization-code token exchange failures. The JSON envelope remains `v:1`,
but callers branching on the published `OAUTH_TOKEN_EXCHANGE_FAILED` code
must handle six new categories. Before this classification, the affected
authorization-code exchange failures used that code and exit 5. This is not
true of every *local post-refresh* failure: binding, invalid-token, Keychain,
context, and unknown-store errors formerly crossed different translation
paths. The planned `v0.2.0` CLI collapses them to
`OAUTH_TOKEN_EXCHANGE_FAILED` / exit 5. See the compact old-to-new local mapping
in the [OAuth recovery guide](oauth-errors.md) and the seven canonical
code/exit/recovery rows in the generated [machine contract](contract.md#oauth-token-errors-standard-macos-cli-planned-v020).

Refresh request failures after an attempt begins keep the published
`OAUTH_TOKEN_EXCHANGE_FAILED` / exit 5 recovery in this release, including
DNS/TLS failures even if they occurred before wire dispatch. A cancellation or
deadline detected before an attempt remains a normal `CANCELED` or `TIMEOUT`.
The post-attempt category is conservative because dispatch cannot always be
established. Agents must not trigger another refresh after an ambiguous result:
the server may have rotated the old token before the response was lost.
An HTTP 200 token-body read error is also non-retryable for authorization-code
exchange because the server may already have consumed the code.
A durable refresh fence across CLI processes is required before changing that
behavior; this release does not provide one. The CLI makes no repeat attempt
within the same invocation. A failed token request or pre-Save binding
rejection leaves the old credential in place; after a local save error, the
persisted credential state is unknown.
The fixed public hint identifies local repair for each pre-Save validation or
Save failure category: profile/credential binding, token validation, Keychain
interaction or ACL, canceled/interrupted/timed-out save, Keychain availability,
or another local store failure. It never includes the raw cause or OSStatus.
Hints are repair prose, not stable machine IDs; branch on `error.code` and exit.
A later auth-dependent invocation, including `auth status --check` or a read,
may automatically retry the old token. Agents should avoid those commands after
failure and start a fresh interactive login instead.
If the old credential remains present, replacement requires explicit
operator approval (`auth login --profile NAME --yes`); agents must not add
`--yes` automatically. The exchange-specific
failure codes are also listed in the
[machine-error reference](oauth-errors.md).

Only the fixed category and numeric HTTP status appear in an error. The token
endpoint response, OAuth code, verifier, and tokens remain private. Do not
retry a rejected request unchanged. Never replay an invalid-response token
POST, regardless of subsequent configuration changes: check compatibility,
then start a fresh interactive login for a new authorization code. A failed
first login stores no new credential; restarting login starts a fresh browser
authorization.

### Authentication and upgrades

Create or select a named profile, then use the normal browser OAuth flow:

```bash
youtrack-agent-cli auth login --profile work -o json
youtrack-agent-cli auth status --profile work --check -o json
```

Homebrew never reads, copies, deletes, or automatically migrates a credential.
Credentials go through the shared core secret store. A credential saved by a
build before v0.13.0 needs a one-time transition per profile. The recommended
path is to log in again (`auth login --profile work --yes`) and revoke the old
token; the alternative, only when the CLI reports that the existing Keychain
item needs migration, rebind its ACL:

```bash
youtrack-agent-cli auth migrate-keychain --profile work --yes --timeout 5m -o json
```

The command shows one system dialog; choose Allow, never Always Allow. It
operates on exactly one selected profile and does not expose its secret. It is
deliberately an operator action, never a post-install hook. The one-time
transition happens when a profile first meets a signed build. Later signed
upgrades need no migration. A source build has an ad hoc identity that changes
with every rebuild, so each rebuild needs a re-login or a migrate. In a sandbox that blocks Keychain writes, commands
report `CREDENTIAL_STORE_UNAVAILABLE` or `CREDENTIAL_STORE_READ_ONLY` (exit 8);
run them outside the sandbox and do not re-authenticate.

## Verifying a download

The Formula pins the SHA-256 of each signed archive, so `brew` already refuses
a download that differs from what the tap recorded. To check where the binary
came from, verify it yourself. The signature checks need macOS; the
attestation check needs the `gh` CLI (logged in) and Go.

1. Check the signature and the pinned certificate. Replace `<sha1>` with the
   certificate hash in `tools/sign-release/config.json` (the `cert_sha1` of
   `youtrack-agent-cli`), taken from the commit you trust:

   ```bash
   codesign --verify --strict \
     -R='identifier "dev.abigotado.youtrack-agent-cli" and anchor apple generic and certificate leaf = H"<sha1>"' \
     "$(brew --prefix)/opt/youtrack-agent-cli/bin/youtrack-agent-cli"
   codesign -dvv "$(brew --prefix)/opt/youtrack-agent-cli/bin/youtrack-agent-cli"
   codesign -d -r- "$(brew --prefix)/opt/youtrack-agent-cli/bin/youtrack-agent-cli"
   ```

   The first command proves the signature and the pinned certificate. The
   others show the `Identifier=`, the `runtime` flag, `TeamIdentifier=5XCS9FFW5Z`,
   a `Timestamp=` line and one `designated =>` requirement; they only print
   text and must agree with the first. Entitlements sit in the signature area,
   which the Mach-O stream in step 2 excludes, so check them here as well:

   ```bash
   codesign -d --entitlements - "$(brew --prefix)/opt/youtrack-agent-cli/bin/youtrack-agent-cli"
   ```

   The binary is signed without entitlements, so this must show none (no
   entitlement dictionary or an empty one). Any entitlement is a failure.
2. Bind the binary to the CI build. The release workflow attests a
   signature-independent stream of each unsigned binary (the bytes before the
   code signature, with the fields that signing changes zeroed). Recompute that
   stream from the signed binary and verify it against the attestation. Take
   `<commit>` from the release tag `youtrack-agent-cli/v<version>`:

   ```bash
   GOWORK=off go run github.com/abigotado/agent-clis/tools/sign-release/cmd/machodigest@<commit> \
     -o stream "$(brew --prefix)/opt/youtrack-agent-cli/bin/youtrack-agent-cli"
   gh attestation verify stream \
     --repo abigotado/agent-clis \
     --signer-workflow abigotado/agent-clis/.github/workflows/release.yaml \
     --source-ref refs/tags/youtrack-agent-cli/v<version> \
     --source-digest <commit> \
     --deny-self-hosted-runners
   ```

   `machodigest` refuses a file that is not a thin 64-bit Mach-O with exactly
   one signature in the expected place. The attestation covers the machine
   code only, not the signature, so step 1 stays mandatory: the stream proves
   which code was built, the signature proves who signed it.
3. Check notarization (v0.13.1 and later). Gatekeeper's verdict matters for a
   browser download, so check such a copy: download the darwin archive for
   your architecture from the release page with a browser, unpack it in Finder
   (Archive Utility carries the quarantine mark over to the extracted file),
   and run in the unpacked folder:

   ```bash
   xattr -p com.apple.quarantine ./youtrack-agent-cli
   spctl -a -vv -t install ./youtrack-agent-cli
   ```

   The first command must print a quarantine value, which shows you are
   checking a browser download. The second must print `accepted` and
   `source=Notarized Developer ID`. The ticket is not stapled to the binary (a
   bare executable cannot carry one), so `spctl` and Gatekeeper look it up
   online; without a network connection the check cannot confirm the ticket.
   v0.13.0 and earlier report `Unnotarized Developer ID` here.

What this chain does and does not prove:

- The CI attestation covers the unsigned archives and the stream of each
  binary. Publishing replaces the unsigned archives with signed ones, so the
  signed archives' own SHA-256 is attested nowhere. The attested stream, the
  Developer ID signature and the Formula's pinned SHA-256 together bind the
  installed binary to CI; none of them attests the archive file itself.
- The release is published as an immutable release, so its assets cannot be
  replaced afterwards; a faulty release is superseded by the next patch
  version, never re-uploaded.
- From v0.13.1 the binaries are notarized: Apple checked the signed binaries
  and issued a ticket for their code directory hashes before the release was
  published. Notarization says Apple's automated scan found no problem; it
  does not bind the binary to the CI build, which steps 1 and 2 do. v0.13.0 is
  signed but not notarized.

## Write boundaries

The new [operator-confirmed lane](operator-writes.md) is source-supported,
not part of the previously released v0.3.0. It requires a new reviewed source
release and tap update; use `capabilities --profile NAME -o json` to check the
installed build and local profile configuration. It supports single custom
field updates and public comment additions with operator-declared confirmation,
not a native receipt. It never activates the separate strict `mutation` lane.

The Formula does not activate native-presence YouTrack writes. `mutation prepare`
remains a network-free local planning operation, while `mutation confirm`,
`mutation apply`, and `mutation reconcile` fail closed until Gate 1A and Gate
1B have passed and a separately authorized write-capable release exists. Do
not use raw REST as a workaround; the lane does not limit MCP tools.

Formula support therefore does not claim a signed native approval helper,
confirmation receipt, or mutation authority. The existing dependency manifest
and `tools/homebrewcheck` provide a dependency-closure and network-free
standard-CLI CGO build rehearsal. They do not validate a Homebrew Formula and
are not proof of native Gate readiness. Formula validation happens in the tap
PR against the pinned release: `brew audit`, a binary install of the pinned
archive, and `brew test` must all pass there.

## Separate future Cask channels

The [macOS identity-only ADR](macos-identity-readonly-adr.md) describes a
separate, optional, not-yet-activated signed identity Cask. It is not a
precondition for the Formula and is not a write path.

A future Gate 1A write-capable Cask is also a separate proposed channel. It
would carry a completed signed/notarized application and native approval helper
without rebuilding either artifact. Its prerequisites remain the Gate 1A and
Gate 1B evidence, independent review, release-policy update, and the artifact
authorization requirements in [the trust-root topology](gate1a-trust-root.md),
[exact-artifact authorization](gate1a-artifact-authorization.md), and the
[mutation lifecycle](guarded-mutations.md). Neither Cask is required to
install, authenticate with, or use the standard Formula today.
