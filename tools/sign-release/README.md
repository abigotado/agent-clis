# sign-release

Signs the darwin archives of a draft release on the operator's Mac, has Apple
notarize the signed binaries, uploads them and publishes the release. It is the
only place the Developer ID signing key and the notary credential are used: CI
builds and attests unsigned darwin binaries, and this tool signs and notarizes
them after verifying that they are the ones CI built.

```bash
cd tools/sign-release
GOWORK=off go run . youtrack-agent-cli 0.13.0
```

The tool is its own module, and the repository has no root `go.mod`, so run it
from `tools/sign-release`. Use a clean checkout of `main`: the configuration
it embeds, including the pinned certificate, comes from that checkout. The
version has no leading `v`. The release tag is `youtrack-agent-cli/v0.13.0`. The
configuration (`config.json`) is embedded in the binary. The tool exits 0 on
success, 1 on any failure or refusal, and 2 on a wrong command line. One run
at a time holds an exclusive lock for the repository and tag (a file in
`Library/Caches/sign-release` under the account's home directory, taken from the
account database, not `$HOME`); a second run of the same
release refuses at once.

## What it does and never does

- It never executes a binary: not the downloaded one and not the signed one.
  The only programs it starts are `gh`, `/usr/bin/codesign` and
  `/usr/bin/xcrun`, the last only as `xcrun notarytool history`, `submit` and
  `log`.
- It never handles a key file, a password or a passphrase, and its only token is the owner's gh token, kept in the environment of its gh commands. `codesign`
  finds the identity in the login keychain and macOS asks you for access.
  `notarytool` gets only `--keychain-profile <name>` and reads the stored
  credential itself; no other credential flag is ever passed.
- No signing key goes to CI.
- It signs only a binary whose machodigest stream carries a `release.yaml`
  attestation for the tag's commit, and it checks that signing changed only the
  signature.
- It publishes only after every check passed and you typed the tag twice. A
  failure at any step stops the run before the one request that publishes.

The tool defends against a wrong or tampered release, not against another
process of the same account: a process running as you can read the work
directory, change the files `gh` uploads, edit `gh`'s config or take the
Keychain prompt. That is outside the threat model, as it is for the rest of
this repository. The tool narrows the window (it compares the upload files with
the verified bytes right before `gh` reads them, and checks the digests after)
but does not claim protection against such a process.

## Prerequisites

- macOS with the `Developer ID Application` identity in the login keychain.
  `cert_sha1` in `config.json` must hold the 40-hex SHA-1 of that certificate;
  the tool refuses to start while it is empty or malformed.
- `gh` logged in to `github.com` as the repository owner (`abigotado`,
  the part of `repository` before the slash) through `gh auth login`. The tool
  never reads or changes which gh account is active, so the active account can
  stay another one (`abigotado-niko`) for the whole run: there is no
  `gh auth switch`. It asks gh for the owner's stored token with
  `gh auth token --hostname github.com --user <owner>` and hands it to its own
  gh commands only as `GH_TOKEN` in their environment (`codesign` and `xcrun`
  never get it). The token is never in an
  argument, in stdout or stderr, in the work directory or in an error message,
  and the run refuses unless `gh api user --jq .login` prints the owner under
  that token. If the owner is not logged in, the tool says to run
  `gh auth login` as the owner and stops before any other command.
  The tool starts `gh` with a minimal environment: `PATH`,
  `TMPDIR`, `USER`, the locale, and a `HOME` taken from the account database
  (not from the `HOME` variable). A `GH_TOKEN` or `GITHUB_TOKEN` in your own
  environment, `GH_HOST`,
  `GH_REPO`, `GH_CONFIG_DIR`, `XDG_CONFIG_HOME`, proxy variables and the rest are
  ignored on purpose, so nothing in the environment can redirect a call,
  replace the login or point `gh` at another configuration. If
  `GH_CONFIG_DIR` or `XDG_CONFIG_HOME` is set, the tool prints one line saying
  it is ignored and that `gh`'s default config under the account's home is
  used. A network that needs a proxy therefore fails closed.
  `gh`'s own config file (for example `http_unix_socket`) is trusted: whoever
  can write it controls where `gh` sends its requests.
- A controlling terminal. The two typed-tag confirmations read from `/dev/tty`,
  never from stdin, and the tool refuses to start without one (no `ssh` without
  a tty, no detached run, no CI).
- A notarytool keychain profile whose name is `notary_profile` in
  `config.json` (`agent-clis-notary`), created once as described in
  [One-time notarization setup](#one-time-notarization-setup). The tool refuses
  to start while `notary_profile` is empty or malformed, and refuses before any
  download when `xcrun notarytool history` cannot use the profile; it never
  skips notarization. `xcrun` must find `notarytool` through the `xcode-select`
  default (Xcode or the Command Line Tools); `DEVELOPER_DIR` and the other
  toolchain variables are ignored like the rest of the environment.
- Immutable releases enabled on the repository (a repository-wide setting).
  Published assets of an immutable release cannot be changed.
- The draft release that CI produced for the `youtrack-agent-cli/vX.Y.Z` tag:
  exactly one draft with that tag and exactly six assets (two Linux archives,
  `checksums.txt`, two darwin archives, `checksums-darwin.txt`).

## One-time notarization setup

Notarization needs an Apple credential that only the operator holds. Store it
once in the login keychain under the profile name `agent-clis-notary`; the tool
never sees it. Choose one of the two kinds:

- **App Store Connect API key (preferred).** In App Store Connect, Users and
  Access, Integrations, create a Team key with the Developer role and download
  the `.p8` file (it can be downloaded only once). Note its Key ID and the
  Issuer ID, then:

  ```bash
  xcrun notarytool store-credentials agent-clis-notary \
    --key <path-to-AuthKey_KEYID.p8> --key-id <KEYID> --issuer <issuer-uuid>
  ```

  The key now lives in the keychain item. Delete the `.p8` file afterwards; a
  key that leaks is revoked in App Store Connect.
- **App-specific password.** At account.apple.com, Sign-In and Security,
  create an app-specific password for the Apple ID of the developer account,
  then:

  ```bash
  xcrun notarytool store-credentials agent-clis-notary \
    --apple-id <apple-id> --team-id 5XCS9FFW5Z
  ```

  Type the password at the prompt. Never pass it with `--password`: a command
  line is visible to other processes and lands in shell history.

`store-credentials` validates the credential with Apple before it saves it.
Check the profile afterwards; this is the same call the tool makes before it
downloads anything:

```bash
xcrun notarytool history --keychain-profile agent-clis-notary
```

## The run, in order

Progress lines go to stderr, one after each group of steps. Any mismatch is a
refusal that names the step; nothing is published after one.

1. **Checks before any command.** The configuration parses, the CLI is ready
   to sign (certificate hash set) and to notarize (`notary_profile` set), and
   the version is a plain semantic version. The whole-run lock for the
   repository and tag is taken and the controlling terminal is opened (a run
   without one refuses here). Then the account's home is looked up, `gh` is
   located on `PATH` once and its symbolic links are resolved, `gh auth token
   --user <owner>` must return the owner's token, `gh api user --jq .login` under
   it must print the owner, and `xcrun notarytool history
   --keychain-profile <profile> --output-format json` must exit 0 and print a
   JSON object with a `history` list, which proves the profile exists and Apple
   accepts its credential before anything is downloaded or signed.
2. **Resolve.** The release list is read; exactly one release has the tag, it
   is a draft and it carries exactly the expected assets.
3. **Download and checksum.** `checksums-darwin.txt` and both darwin archives
   are downloaded by asset ID into a new work directory (mode 0700) with size
   bounds. Both archives must match their checksum line.
4. **Tag commit.** The tag is read through the API (an annotated tag is
   followed to its commit). That commit is the one every attestation must name.
5. **Attestations.** `gh attestation verify` runs for both archives, then (after
   the archives are unpacked and checked) for both machodigest streams, with
   the repository, the `release.yaml` signer workflow, the tag as source ref,
   the commit as source digest, `--deny-self-hosted-runners` and
   `--predicate-type https://slsa.dev/provenance/v1`. The tool also compares the
   printed certificate itself: the OIDC issuer, the build signer URI (the
   workflow at the tag), the build signer digest, the build config URI (equal to
   the signer URI), a GitHub-hosted runner, the source repository URI, the
   source ref and the source commit. It binds each attestation to the bytes in
   use: the predicate type is SLSA provenance and a subject's sha256 equals the
   sha256 of the archive or stream the tool holds in memory.
6. **Unpack and parse.** Each archive holds exactly the entries in
   `archive_entries`, all plain regular files with bounded sizes. Each binary
   is a thin Mach-O of the expected CPU. Nothing is written until both pass.
7. **Immutable releases.** `repos/<repo>/immutable-releases` must answer with
   `enabled: true`. This runs before signing so that a missing setting costs no
   Keychain prompt.
8. **Sign.** For each binary, in the work directory: the stream must still
   equal the attested one, then `codesign --force --sign <sha1> --options
   runtime --timestamp --identifier <id> --requirements <requirement>` runs.
   **macOS shows one Keychain prompt per binary. Choose Allow, never Always
   Allow.**
9. **Verify.** `codesign --verify --strict -R=...` must exit 0, and
   `codesign -dvvv`, `-d -r-` and `-d --entitlements -` must show the expected
   identifier, the hardened runtime flag, the team identifier, a secure
   timestamp, a `CDHash=` of 40 hex characters, exactly the leaf-pinned
   requirement (no implicit one) and no entitlements. The signed binary's
   machodigest stream must be byte-identical to the attested stream: signing
   may change only the signature.
10. **Notarize.** Both signed binaries go into one zip (stored, not
    compressed; entries `darwin_amd64/<binary>` and `darwin_arm64/<binary>`,
    mode 0755) written to `notarize/` in the work directory and read back
    before the submit, which must return the same bytes. Then
    `xcrun notarytool submit <zip> --keychain-profile <profile> --wait
    --timeout 30m --output-format json --no-progress` runs. The result must be
    a submission UUID with status `Accepted`; `Invalid`, `Rejected`, a status
    still `In Progress` after the timeout, a non-zero exit or the tool's own
    backstop (the wait plus five minutes) refuses. Then
    `xcrun notarytool log <id> --keychain-profile <profile>` must show the
    same job ID, status `Accepted`, the sha256 of the zip, no issues at all
    (a warning refuses too) and exactly two tickets, one per architecture
    (`x86_64` and `arm64`), each with digest algorithm `SHA-256`, the path of
    that binary in the zip and the `CDHash` codesign printed for it. A ticket
    for a bare executable cannot be stapled, so Gatekeeper looks it up online.
    A refusal here that names a log field means Apple's format changed: report
    it, and do not loosen the check to get past it.
11. **Repackage.** New `.tar.gz` archives are written deterministically (same
    names and entries, USTAR, uid and gid 0, mtime equal to the tagged commit's
    committer date, modes 0755 for the binary and 0644 for the rest, a fixed
    gzip header) with a new `checksums-darwin.txt`.
12. **First confirmation.** Type the tag. The answer must match exactly. Before
    each question the tool discards everything already waiting on the
    terminal, so a key pressed over a Keychain dialog or a command typed into
    the same pane is never taken as an answer; only what you type after the
    question appears counts.
13. **Upload.** The releases are listed: exactly one has the tag and it is the
    pinned release, still a draft. Each file in `signed/` is read again and must
    equal the bytes built and verified. Then `gh release upload <tag> <files>
    --clobber --repo github.com/<repo>` replaces the three darwin assets, and
    the releases are listed again with the same requirement. The release is
    read again by ID: still a draft, exactly the same asset set, the Linux assets
    untouched, and each darwin asset's `digest` equals the local sha256 (an
    asset without a `digest` is downloaded and hashed).
14. **Tag check.** The tag must still point at the attested commit.
15. **Second confirmation.** Type the tag again. Right after the answer the tag
    is checked once more, the release is read again by ID (still a draft, the
    exact asset set, the digests, the Linux asset IDs) and immutable releases
    must still be enabled.
16. **Publish.** `gh api -X PATCH repos/<repo>/releases/<id> --input -` with the
    body `{"draft":false}`. There is no `tag_name` and no `target_commitish`.
17. **Re-read.** The release is read by ID: not a draft, `immutable` is true,
    the tag is unchanged, the assets and digests are unchanged and the tag still
    points at the commit.

Each prompt takes up to three answers, each read from the terminal after
discarding pending input; a wrong one asks again, and the third wrong answer
refuses. Ctrl-C takes effect only after you press Enter, because
the tool is waiting for a line.

## The work directory

The tool prints the work directory (a new `sign-release-*` directory, mode 0700, under
`<home>/Library/Caches/sign-release/work`; the account's home comes from the
account database, and neither `TMPDIR` nor `HOME` is read. That parent is
created 0700 if missing and refused unless it is a real directory, not a
symbolic link, owned by the current user, with mode 0700) and keeps it after the run. It holds the release files and
the signed binaries, and no secrets: the downloaded archives and
`checksums-darwin.txt` (the originals) at the top, one directory per
architecture with the extracted files, the machodigest streams, `notarize/`
with the zip submitted to Apple, and `signed/` with the three uploaded files.

The tool checks owners and mode bits on every directory from `/` down to
`~/Library/Caches/sign-release/work`, but it cannot see ACLs: no ACL on any of
those directories may grant another user write access. The operator controls
this, and `ls -led <dir>` shows a directory's own ACL.

Keep it until the release is published and re-read successfully. After a
failure that left the draft changed it holds the originals the tool restores
from (and the ones the manual recovery below needs), so keep it until the
draft is restored. Delete it afterwards.

## Failure and recovery

- **Before the upload (steps 1 to 12).** Nothing on GitHub changed. Fix the
  cause and run again; the tool starts from the beginning in a new work
  directory. A rerun after the notarize step signs again (a new timestamp, so
  new CDHashes) and makes a new submission; an earlier submission left behind
  is harmless.
- **Notarization refused or timed out (step 10).** The refusal names the
  submission ID when it is known. Read Apple's verdict with
  `xcrun notarytool log <id> --keychain-profile agent-clis-notary`; after a
  timeout Apple may still be processing it, and
  `xcrun notarytool history --keychain-profile agent-clis-notary` lists it.
  Fix the cause and run again.
- **After the upload, before the publish (steps 13 to 16).** The draft may now
  carry signed darwin assets that no attestation covers. The tool restores it
  by itself: it re-uploads the downloaded originals (both darwin archives and
  `checksums-darwin.txt`, from the top of the work directory, not `signed/`)
  with `--clobber`, then reads the release by ID and requires every darwin
  asset's digest to equal its original and the Linux assets to be untouched. A
  declined second confirmation, a failed check, a tag that moved and a failed
  PATCH that left a draft all end this way, and the error says the draft was
  restored and verified; then run again. It restores only a release that is
  still a draft and the one pinned release carrying the tag, and it never
  touches a published release (the error says nothing was restored). It does
  not guess which release took the files after an identity failure.

  If the restore itself fails, the error says so and prints the pinned release
  ID, its tag, the absolute path and sha256 of each of the three originals and
  a pointer to this section. It prints no command, so no credential is ever in
  the text. If the error says "release state unknown", the restore upload ran
  but the release could not be read afterwards: read it first (step 1) and do
  nothing else until you know whether it is still a draft.

  Recover by hand, only while the pinned release is still a draft. Run every
  `gh` command below as the repository owner by giving that one command the
  owner's token in `GH_TOKEN` (for example `GH_TOKEN=$(gh auth token --hostname
  github.com --user <owner>) gh ...`), never exported and never left in your
  shell; the active gh account is not the owner. Before the first write, check
  that `gh api user --jq .login` prints the owner under that same token.

  1. Read the pinned release by ID and confirm it is a draft:
     `gh api --hostname github.com repos/<owner>/<repo>/releases/<id>`. If it
     is published, stop: published assets cannot be changed; cut the next
     patch version.
  2. List the releases of the tag from the error and make sure exactly one
     draft carries it and that it is the pinned release. `gh release upload`
     finds its target by tag, so resolve any second release with the tag first
     (this is also what the "not proven that the pinned release took the
     files" refusal asks for).
  3. Check that each of the three originals in the work directory still has
     the sha256 the error printed (`shasum -a 256 <file>`). If one differs,
     download the asset again from a release you trust before uploading.
  4. Upload the three originals (both darwin archives and
     `checksums-darwin.txt`, from the top of the work directory, not `signed/`)
     with `gh release upload <tag from the error> <files> --clobber --repo
     github.com/<owner>/<repo>`. `--clobber` deletes an existing asset before
     it uploads, which is acceptable only on a draft.
  5. Read the release by ID again, confirm it is still a draft and that each
     darwin asset's `digest` equals the sha256 of its original, then run the
     tool again.

  **Accepted limit (operator-accepted).** `gh release upload` resolves its
  target by tag and has no way to name a release ID, so a draft swapped in
  under the tag between the tool's ID check and the upload could receive the
  originals (the tool, and step 2 above, check the ID before the write and
  read it back after, which detects the swap only after the fact). The
  operator accepted this: only the repository owner and CI can create releases
  here. The same applies to the signed upload itself.
- **The PATCH fails.** The release may or may not be public. Read it before
  anything else: `gh api --hostname github.com repos/abigotado/agent-clis/releases/<id>`.
  If it is still a draft the tool has already restored it (see above); if it is
  published, do not touch it. Never repeat the PATCH blindly.
- **The read after the publish fails.** The release is probably public.
  Read release `<id>` with `gh` before doing anything else.
- **A check after the publish fails.** The release is public and immutable, and
  its assets cannot be changed. Cut the next patch version and never
  re-upload.

## After the publish: check Gatekeeper

Download the darwin archive for your Mac from the published release with a
browser, unpack it in Finder and run `spctl -a -vv -t install` on the
extracted binary. It must print `accepted` and `source=Notarized Developer ID`.
The full check, including how to confirm the copy came from a browser, is step
3 of [Verifying a
download](../../youtrack-agent-cli/docs/homebrew.md#verifying-a-download).

## First run: compare the attestation output

Before the first real run, check by hand that `gh` prints what the tool
expects. Download a darwin archive of the draft and run:

```bash
gh attestation verify <archive> \
  --repo abigotado/agent-clis \
  --signer-workflow abigotado/agent-clis/.github/workflows/release.yaml \
  --source-ref refs/tags/youtrack-agent-cli/v0.13.0 \
  --source-digest <tag commit> \
  --deny-self-hosted-runners \
  --predicate-type https://slsa.dev/provenance/v1 \
  --format json --hostname github.com
```

The output is a JSON array. In every entry,
`verificationResult.signature.certificate` must show:

| Field | Value |
| --- | --- |
| `issuer` | `https://token.actions.githubusercontent.com` |
| `buildSignerURI` | `https://github.com/abigotado/agent-clis/.github/workflows/release.yaml@refs/tags/youtrack-agent-cli/v0.13.0` |
| `buildSignerDigest` | the tag commit |
| `buildConfigURI` | the same as `buildSignerURI` |
| `runnerEnvironment` | `github-hosted` |
| `sourceRepositoryURI` | `https://github.com/abigotado/agent-clis` |
| `sourceRepositoryRef` | `refs/tags/youtrack-agent-cli/v0.13.0` |
| `sourceRepositoryDigest` | the tag commit |

In every entry, `verificationResult.statement` must have
`predicateType` `https://slsa.dev/provenance/v1` and a `subject` whose
`digest.sha256` is the sha256 of the archive you verified (`shasum -a 256`).

If a field name or value differs, the tool refuses at the attestation step.
Report it. Do not change the tool or the check to get past it.

## The codesign requirement forms

The tool uses two spellings of one requirement, and codesign accepts only the
right one in each place. `<id>` is the identifier from `config.json` and
`<sha1>` the lowercase certificate hash:

- Signing takes a requirement set, with a leading `=` that marks inline text:
  `--requirements '=designated => identifier "<id>" and anchor apple generic and certificate leaf = H"<sha1>"'`
- `codesign -d -r-` prints that same set without the `=`, as one line starting
  with `designated =>`. A line starting with `# designated =>` is an implicit
  requirement and is refused.
- Verifying takes the bare expression after `-R=`. `designated =>` is a syntax
  error there:
  `-R='identifier "<id>" and anchor apple generic and certificate leaf = H"<sha1>"'`

To check a binary by hand:

```bash
codesign --verify --strict \
  -R='identifier "dev.abigotado.youtrack-agent-cli" and anchor apple generic and certificate leaf = H"<sha1>"' \
  ./youtrack-agent-cli
codesign -dvv ./youtrack-agent-cli          # Identifier, TeamIdentifier, the runtime flag, Timestamp=
codesign -d -r- ./youtrack-agent-cli        # one designated => line
codesign -d --entitlements - ./youtrack-agent-cli   # empty
```

The text checks read what a program printed, so only the first command proves
the signature and the pinned certificate; the others must agree with it.
