#!/usr/bin/env ruby

# This guard is line- and step-based. It matches workflow text and compares YAML
# steps against pinned copies; it does not model shell context (quoting, here-docs,
# functions, eval, variable indirection), so it narrows what a workflow can
# spell, it does not prove what a shell will run. Review shell-level changes by hand.

require "pathname"
require "yaml"

ALLOWED_ACTIONS = %w[actions/checkout actions/setup-go actions/setup-python].freeze
READONLY_TAG = "portable_readonly"
MODULE_PREFIX = "github.com/abigotado/agent-clis/youtrack-agent-cli"
CHECKOUT_STEP = {
  "name" => "Git checkout",
  "uses" => "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
  "with" => { "fetch-depth" => 0, "persist-credentials" => false },
}.freeze
# Release builds must not restore mutable caches.
SETUP_GO_STEP = {
  "name" => "Set up Go",
  "uses" => "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5",
  "with" => {
    "go-version-file" => "youtrack-agent-cli/go.mod",
    "cache" => false,
    "cache-dependency-path" => "youtrack-agent-cli/go.sum",
  },
}.freeze
VERIFY_TAG_RUN = <<~'SH'
  set -euo pipefail
  test "${GITHUB_REF_TYPE}" = tag
  printf '%s' "${GITHUB_REF_NAME}" | grep -Eq '^youtrack-agent-cli/v0\.[0-9]+\.[0-9]+$'
  release_commit="$(git rev-parse "${GITHUB_SHA}^{commit}")"
  git fetch origin main:refs/remotes/origin/main
  git merge-base --is-ancestor "${release_commit}" origin/main
  git tag --points-at "${release_commit}" | grep -Fxq "${GITHUB_REF_NAME}"
SH
VERIFY_BOUNDARY_RUN = <<~'SH'
  set -euo pipefail
  go test -race ./...
  go test -tags portable_readonly ./...
  deps="$(go list -tags portable_readonly -deps ./cmd/youtrack-agent-cli)"
  test -n "${deps}"
  rc=0
  forbidden="$(grep -E '^net/http(/|$)|/internal/(approval|auth|application|intent|journal|mutation|oauth|oauthrecovery|operatorwrite|writepolicy|youtrack)(/|$)|^github\.com/abigotado/agent-clis/core(/|$)|^github\.com/godbus/' <<<"${deps}")" || rc=$?
  test "${rc}" -le 1
  if [ -n "${forbidden}" ]; then echo "portable build links forbidden packages:" >&2; echo "${forbidden}" >&2; exit 1; fi
  go build -tags portable_readonly -o "${RUNNER_TEMP}/portable-readonly" ./cmd/youtrack-agent-cli
  "${RUNNER_TEMP}/portable-readonly" --help | grep -Eq '^  profile +Manage non-secret read-only Remote MCP profiles$'
  ! "${RUNNER_TEMP}/portable-readonly" --help | grep -Eiq 'auth|inspect|mutation|operator-write'
SH
VERIFY_POLICY_RUN = <<~'SH'
  set -euo pipefail
  go install github.com/goreleaser/goreleaser/v2@v2.17.1
  (cd youtrack-agent-cli && goreleaser check --config .goreleaser.yaml)
  ruby .github/scripts/verify-portable-release-policy_test.rb
  ruby .github/scripts/verify-portable-release-policy.rb youtrack-agent-cli/.goreleaser.yaml .
SH
BUILD_RUN = <<~'SH'
  set -euo pipefail
  test -z "$(git status --porcelain)"
  export CLI_VERSION="${GITHUB_REF_NAME#youtrack-agent-cli/v}"
  goreleaser release --config .goreleaser.yaml --snapshot --clean
  binary="$(ls -d dist/portable-readonly_linux_amd64*/)youtrack-agent-cli"
  report="$("${binary}" version -o json)"
  test "$(jq -r '.data.version' <<<"${report}")" = "${CLI_VERSION}"
  test "$(jq -r '.data.commit' <<<"${report}")" = "$(git rev-parse "${GITHUB_REF}^{commit}")"
  for arch in amd64 arm64; do
    test "$(tar -tzf "dist/youtrack-agent-cli_${CLI_VERSION}_linux_${arch}.tar.gz" | LC_ALL=C sort | tr '\n' ' ')" = "LICENSE README.md youtrack-agent-cli "
  done
SH
UPLOAD_PATHS = <<~'PATHS'
  youtrack-agent-cli/dist/youtrack-agent-cli_*_linux_amd64.tar.gz
  youtrack-agent-cli/dist/youtrack-agent-cli_*_linux_arm64.tar.gz
  youtrack-agent-cli/dist/checksums.txt
PATHS
REVERIFY_DRAFT_RUN = <<~'SH'
  set -euo pipefail
  test "${GITHUB_REF_TYPE}" = tag
  printf '%s' "${GITHUB_REF_NAME}" | grep -Eq '^youtrack-agent-cli/v0\.[0-9]+\.[0-9]+$'
  object="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/${GITHUB_REF_NAME}" --jq '.object.type + " " + .object.sha')"
  if [ "${object%% *}" = tag ]; then
    object="$(gh api "repos/${GITHUB_REPOSITORY}/git/tags/${object##* }" --jq '.object.type + " " + .object.sha')"
  fi
  test "${object%% *}" = commit
  commit="${object##* }"
  test "${commit}" = "${GITHUB_SHA}"
  status="$(gh api "repos/${GITHUB_REPOSITORY}/compare/${commit}...main" --jq '.status')"
  [ "${status}" = ahead ] || [ "${status}" = identical ]
  {
    echo "COMMIT=${commit}"
    echo "CLI_VERSION=${GITHUB_REF_NAME#youtrack-agent-cli/v}"
  } >> "${GITHUB_ENV}"
SH
VERIFY_FILES_RUN = <<~'SH'
  set -euo pipefail
  linux="$(printf '%s\n' "youtrack-agent-cli_${CLI_VERSION}_linux_amd64.tar.gz" "youtrack-agent-cli_${CLI_VERSION}_linux_arm64.tar.gz" | LC_ALL=C sort)"
  darwin="$(printf '%s\n' "youtrack-agent-cli_${CLI_VERSION}_darwin_amd64.tar.gz" "youtrack-agent-cli_${CLI_VERSION}_darwin_arm64.tar.gz" | LC_ALL=C sort)"
  test "$(find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort)" = "$(printf '%s\n%s\n%s\n%s\n' "${linux}" "${darwin}" checksums.txt checksums-darwin.txt | LC_ALL=C sort)"
  test "$(awk '{print $2}' checksums.txt | LC_ALL=C sort)" = "${linux}"
  test "$(awk '{print $2}' checksums-darwin.txt | LC_ALL=C sort)" = "${darwin}"
  sha256sum --check --strict checksums.txt
  sha256sum --check --strict checksums-darwin.txt
SH
CREATE_DRAFT_RUN = <<~'SH'
  set -euo pipefail
  existing="$(gh api --paginate "repos/${GITHUB_REPOSITORY}/releases" --jq '.[].tag_name')"
  if grep -Fxq "${GITHUB_REF_NAME}" <<<"${existing}"; then
    echo "a release already exists for ${GITHUB_REF_NAME}" >&2
    exit 1
  fi
  changelog="${RUNNER_TEMP}/CHANGELOG.md"
  gh api -H "Accept: application/vnd.github.raw+json" "repos/${GITHUB_REPOSITORY}/contents/youtrack-agent-cli/CHANGELOG.md?ref=${COMMIT}" > "${changelog}"
  if [ "$(grep -Fxc "## v${CLI_VERSION}" "${changelog}")" != 1 ]; then
    echo "::error::youtrack-agent-cli/CHANGELOG.md must hold exactly one '## v${CLI_VERSION}' section"
    exit 1
  fi
  awk -v heading="## v${CLI_VERSION}" '$0 == heading { found = 1; next } found && /^## / { exit } found { print }' "${changelog}" > "${RUNNER_TEMP}/notes.md"
  if ! grep -q '[^[:space:]]' "${RUNNER_TEMP}/notes.md"; then
    echo "::error::the '## v${CLI_VERSION}' section of youtrack-agent-cli/CHANGELOG.md is empty"
    exit 1
  fi
  gh release create "${GITHUB_REF_NAME}" \
    "artifacts/youtrack-agent-cli_${CLI_VERSION}_linux_amd64.tar.gz" \
    "artifacts/youtrack-agent-cli_${CLI_VERSION}_linux_arm64.tar.gz" \
    artifacts/checksums.txt \
    "artifacts/youtrack-agent-cli_${CLI_VERSION}_darwin_amd64.tar.gz" \
    "artifacts/youtrack-agent-cli_${CLI_VERSION}_darwin_arm64.tar.gz" \
    artifacts/checksums-darwin.txt \
    --draft --verify-tag --target "${COMMIT}" \
    --title "youtrack-agent-cli v${CLI_VERSION}" \
    --notes-file "${RUNNER_TEMP}/notes.md"
  object="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/${GITHUB_REF_NAME}" --jq '.object.type + " " + .object.sha')"
  if [ "${object%% *}" = tag ]; then
    object="$(gh api "repos/${GITHUB_REPOSITORY}/git/tags/${object##* }" --jq '.object.type + " " + .object.sha')"
  fi
  if [ "${object%% *}" != commit ] || [ "${object##* }" != "${COMMIT}" ]; then
    echo "::error::tag ${GITHUB_REF_NAME} no longer resolves to ${COMMIT}; it moved during the job. The operator must delete the draft release before retrying."
    exit 1
  fi
SH
BUILD_DARWIN_RUN = <<~'SH'
  set -euo pipefail
  test -z "$(git status --porcelain)"
  export CLI_VERSION="${GITHUB_REF_NAME#youtrack-agent-cli/v}"
  release_commit="$(git rev-parse "${GITHUB_REF}^{commit}")"
  commit_time="$(TZ=UTC0 git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ "${release_commit}")"
  module=github.com/abigotado/agent-clis/youtrack-agent-cli
  core_version="$(go mod edit -json | jq -r '.Require[] | select(.Path == "github.com/abigotado/agent-clis/core") | .Version')"
  test -n "${core_version}"
  echo "sdk $(xcrun --show-sdk-version)"
  clang --version
  arch -x86_64 /usr/bin/true || { echo "::error::Rosetta is missing; the amd64 binary cannot run"; exit 1; }
  rm -rf dist/darwin dist/stage
  mkdir -p dist/darwin
  for arch in amd64 arm64; do
    case "${arch}" in
      amd64) lipo_arch=x86_64; run=(arch -x86_64) ;;
      arm64) lipo_arch=arm64; run=(arch -arm64) ;;
    esac
    stage="dist/stage/${arch}"
    binary="${stage}/youtrack-agent-cli"
    mkdir -p "${stage}"
    GOOS=darwin GOARCH="${arch}" go build -trimpath \
      -ldflags "-extldflags=-Wl,-adhoc_codesign -X ${module}/internal/cli.releaseVersion=v${CLI_VERSION} -X ${module}/internal/cli.releaseCommit=${release_commit} -X ${module}/internal/cli.releaseCommitTime=${commit_time}" \
      -o "${binary}" ./cmd/youtrack-agent-cli
    signature="$(codesign -dv "${binary}" 2>&1)"
    grep -Eq 'flags=0x[0-9a-f]+\(adhoc,linker-signed\)' <<<"${signature}"
    test "$(lipo -archs "${binary}")" = "${lipo_arch}"
    test "$(vtool -show-build "${binary}" | awk '$1 == "minos" { print $2 }')" = "${MACOSX_DEPLOYMENT_TARGET}"
    linked="$(otool -L "${binary}")"
    grep -Fq '/Security.framework/' <<<"${linked}"
    if grep -aFq '/usr/bin/security' "${binary}"; then
      echo "::error::the ${arch} binary contains the forbidden security subprocess path"
      exit 1
    fi
    modules="$(go version -m "${binary}")"
    awk -v want="${core_version}" '$1 == "dep" && $2 == "github.com/abigotado/agent-clis/core" && $3 == want { found = 1 } END { exit !found }' <<<"${modules}"
    report="$("${run[@]}" "${binary}" version -o json)"
    test "$(jq -r '.data.version' <<<"${report}")" = "v${CLI_VERSION}"
    test "$(jq -r '.data.commit' <<<"${report}")" = "${release_commit}"
    test "$(jq -r '.data.commit_time' <<<"${report}")" = "${commit_time}"
    test "$(jq -r '.data.arch' <<<"${report}")" = "${arch}"
    cp LICENSE README.md "${stage}/"
    archive="dist/darwin/youtrack-agent-cli_${CLI_VERSION}_darwin_${arch}.tar.gz"
    COPYFILE_DISABLE=1 tar --no-mac-metadata -czf "${archive}" -C "${stage}" LICENSE README.md youtrack-agent-cli
    test "$(tar -tzf "${archive}" | LC_ALL=C sort | tr '\n' ' ')" = "LICENSE README.md youtrack-agent-cli "
  done
  (
    cd dist/darwin
    shasum -a 256 "youtrack-agent-cli_${CLI_VERSION}_darwin_amd64.tar.gz" "youtrack-agent-cli_${CLI_VERSION}_darwin_arm64.tar.gz" > checksums-darwin.txt
    shasum -a 256 -c checksums-darwin.txt
  )
SH
DARWIN_STREAMS_RUN = <<~'SH'
  set -euo pipefail
  export CLI_VERSION="${GITHUB_REF_NAME#youtrack-agent-cli/v}"
  dist="${GITHUB_WORKSPACE}/youtrack-agent-cli/dist"
  for arch in amd64 arm64; do
    go run -mod=readonly ./cmd/machodigest -o "${dist}/darwin/youtrack-agent-cli_${CLI_VERSION}_darwin_${arch}.machostream" "${dist}/stage/${arch}/youtrack-agent-cli"
  done
SH
ATTEST_VERSION_RUN = <<~'SH'
  set -euo pipefail
  test "${GITHUB_REF_TYPE}" = tag
  printf '%s' "${GITHUB_REF_NAME}" | grep -Eq '^youtrack-agent-cli/v0\.[0-9]+\.[0-9]+$'
  echo "CLI_VERSION=${GITHUB_REF_NAME#youtrack-agent-cli/v}" >> "${GITHUB_ENV}"
SH
ATTEST_FILES_RUN = <<~'SH'
  set -euo pipefail
  archives="$(printf '%s\n' "youtrack-agent-cli_${CLI_VERSION}_darwin_amd64.tar.gz" "youtrack-agent-cli_${CLI_VERSION}_darwin_arm64.tar.gz" | LC_ALL=C sort)"
  streams="$(printf '%s\n' "youtrack-agent-cli_${CLI_VERSION}_darwin_amd64.machostream" "youtrack-agent-cli_${CLI_VERSION}_darwin_arm64.machostream" | LC_ALL=C sort)"
  test "$(find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort)" = "$(printf '%s\n%s\n%s\n' "${archives}" checksums-darwin.txt "${streams}" | LC_ALL=C sort)"
  test "$(awk '{print $2}' checksums-darwin.txt | LC_ALL=C sort)" = "${archives}"
  sha256sum --check --strict checksums-darwin.txt
SH
DARWIN_UPLOAD_PATHS = <<~'PATHS'
  youtrack-agent-cli/dist/darwin/youtrack-agent-cli_*_darwin_amd64.tar.gz
  youtrack-agent-cli/dist/darwin/youtrack-agent-cli_*_darwin_arm64.tar.gz
  youtrack-agent-cli/dist/darwin/checksums-darwin.txt
PATHS
DARWIN_STREAM_PATHS = <<~'PATHS'
  youtrack-agent-cli/dist/darwin/youtrack-agent-cli_*_darwin_amd64.machostream
  youtrack-agent-cli/dist/darwin/youtrack-agent-cli_*_darwin_arm64.machostream
PATHS
ATTEST_SUBJECTS = <<~'PATHS'
  darwin/youtrack-agent-cli_*_darwin_amd64.tar.gz
  darwin/youtrack-agent-cli_*_darwin_arm64.tar.gz
  darwin/youtrack-agent-cli_*_darwin_amd64.machostream
  darwin/youtrack-agent-cli_*_darwin_arm64.machostream
PATHS
GH_ENV = { "GH_REPO" => "${{ github.repository }}", "GH_TOKEN" => "${{ github.token }}" }.freeze
EXPECTED_RELEASE_WORKFLOW = {
  "name" => "release-youtrack-agent-cli",
  true => { "push" => { "tags" => ["youtrack-agent-cli/v0.*"] } },
  "permissions" => { "contents" => "read" },
  "env" => { "GOWORK" => "off" },
  "concurrency" => { "group" => "release-${{ github.ref }}", "cancel-in-progress" => false },
  "jobs" => {
    "verify" => {
      "name" => "Verify portable Remote-MCP read-only release", "runs-on" => "ubuntu-latest",
      "steps" => [
        CHECKOUT_STEP, SETUP_GO_STEP,
        { "name" => "Verify release tag is on main", "run" => VERIFY_TAG_RUN },
        { "name" => "Verify portable read-only boundary", "working-directory" => "youtrack-agent-cli", "run" => VERIFY_BOUNDARY_RUN },
        { "name" => "Verify release policy and config", "env" => { "GOTOOLCHAIN" => "auto" }, "run" => VERIFY_POLICY_RUN },
      ],
    },
    "build" => {
      "name" => "Build checksummed portable archives", "needs" => "verify", "runs-on" => "ubuntu-latest",
      "steps" => [
        CHECKOUT_STEP, SETUP_GO_STEP,
        { "name" => "Reverify release tag is on main", "run" => VERIFY_TAG_RUN },
        { "name" => "Install pinned GoReleaser", "env" => { "GOTOOLCHAIN" => "auto" }, "run" => "go install github.com/goreleaser/goreleaser/v2@v2.17.1" },
        { "name" => "Build and check the archives", "working-directory" => "youtrack-agent-cli", "run" => BUILD_RUN },
        {
          "name" => "Upload the archives",
          "uses" => "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
          "with" => { "name" => "portable-archives", "path" => UPLOAD_PATHS, "if-no-files-found" => "error" },
        },
      ],
    },
    "build-darwin" => {
      "name" => "Build unsigned darwin archives", "needs" => "verify", "runs-on" => "macos-15",
      "timeout-minutes" => 45, "permissions" => { "contents" => "read" },
      "steps" => [
        CHECKOUT_STEP, SETUP_GO_STEP,
        { "name" => "Reverify release tag is on main", "run" => VERIFY_TAG_RUN },
        {
          "name" => "Build and check the darwin archives", "working-directory" => "youtrack-agent-cli",
          "env" => { "CGO_ENABLED" => "1", "GOTOOLCHAIN" => "local", "MACOSX_DEPLOYMENT_TARGET" => "13.0" },
          "run" => BUILD_DARWIN_RUN,
        },
        {
          "name" => "Upload the darwin archives",
          "uses" => "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
          "with" => { "name" => "darwin-archives", "path" => DARWIN_UPLOAD_PATHS, "if-no-files-found" => "error" },
        },
        {
          "name" => "Write the Mach-O streams", "working-directory" => "tools/sign-release",
          "env" => { "GOTOOLCHAIN" => "local" }, "run" => DARWIN_STREAMS_RUN,
        },
        {
          "name" => "Upload the Mach-O streams",
          "uses" => "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
          "with" => { "name" => "darwin-machostreams", "path" => DARWIN_STREAM_PATHS, "if-no-files-found" => "error" },
        },
      ],
    },
    "attest" => {
      "name" => "Attest the darwin archives and Mach-O streams", "needs" => "build-darwin", "runs-on" => "ubuntu-latest",
      "timeout-minutes" => 15,
      "permissions" => { "contents" => "read", "id-token" => "write", "attestations" => "write" },
      "steps" => [
        { "name" => "Check the tag and derive the version", "run" => ATTEST_VERSION_RUN },
        {
          "name" => "Download the darwin archives",
          "uses" => "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
          "with" => { "name" => "darwin-archives", "path" => "darwin" },
        },
        {
          "name" => "Download the Mach-O streams",
          "uses" => "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
          "with" => { "name" => "darwin-machostreams", "path" => "darwin" },
        },
        { "name" => "Verify the exact files and checksums", "working-directory" => "darwin", "run" => ATTEST_FILES_RUN },
        {
          "name" => "Attest the archives and streams",
          "uses" => "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8",
          "with" => { "subject-path" => ATTEST_SUBJECTS },
        },
      ],
    },
    "draft" => {
      "name" => "Create the draft release", "needs" => %w[verify build build-darwin attest],
      "permissions" => { "contents" => "write" }, "runs-on" => "ubuntu-latest", "timeout-minutes" => 15,
      "steps" => [
        { "name" => "Reverify the tag against main", "env" => GH_ENV, "run" => REVERIFY_DRAFT_RUN },
        {
          "name" => "Download the portable archives",
          "uses" => "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
          "with" => { "name" => "portable-archives", "path" => "artifacts" },
        },
        {
          "name" => "Download the darwin archives",
          "uses" => "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
          "with" => { "name" => "darwin-archives", "path" => "artifacts" },
        },
        { "name" => "Verify the exact files and checksums", "working-directory" => "artifacts", "run" => VERIFY_FILES_RUN },
        { "name" => "Create the draft", "env" => GH_ENV, "run" => CREATE_DRAFT_RUN },
      ],
    },
  },
}.freeze
TAP_SELECT_RUN = <<~'SH'
  set -euo pipefail
  config=tools/sign-release/config.json
  cli=youtrack-agent-cli
  repository="$(jq -er '.repository' "${config}")"
  prefix="$(jq -er --arg cli "${cli}" '.clis[$cli].tag_prefix' "${config}")"
  formula="$(jq -er --arg cli "${cli}" '.clis[$cli].formula' "${config}")"
  printf '%s' "${formula}" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'
  test "${GITHUB_REPOSITORY}" = "${repository}"
  test "${GITHUB_EVENT_NAME}" = release
  test "${GITHUB_REF_TYPE}" = tag
  test "${RELEASE_TAG}" = "${GITHUB_REF_NAME}"
  printf '%s' "${RELEASE_TAG}" | grep -Eq "^${prefix}0\.[0-9]+\.[0-9]+\$"
  version="${RELEASE_TAG#"${prefix}"}"
  releases="$(gh api --paginate "repos/${repository}/releases" | jq -s --arg tag "${RELEASE_TAG}" '[.[][] | select(.tag_name == $tag)]')"
  test "$(jq 'length' <<<"${releases}")" = 1
  release="$(jq -c '.[0]' <<<"${releases}")"
  test "$(jq -r '.id' <<<"${release}")" = "${RELEASE_ID}"
  test "$(jq -r '.draft' <<<"${release}")" = false
  test "$(jq -r '.immutable' <<<"${release}")" = true
  expected="$(jq -r --arg cli "${cli}" --arg version "${version}" '.clis[$cli].assets | ([.darwin_archives.amd64, .darwin_archives.arm64, .linux_archives.amd64, .linux_archives.arm64] | map(split("{version}") | join($version))) + [.darwin_checksums, .linux_checksums] | .[]' "${config}" | LC_ALL=C sort)"
  test "$(jq -r '.assets[].name' <<<"${release}" | LC_ALL=C sort)" = "${expected}"
  test "$(jq -r '[.assets[] | select(.state != "uploaded")] | length' <<<"${release}")" = 0
  object="$(gh api "repos/${repository}/git/ref/tags/${RELEASE_TAG}" --jq '.object.type + " " + .object.sha')"
  if [ "${object%% *}" = tag ]; then
    object="$(gh api "repos/${repository}/git/tags/${object##* }" --jq '.object.type + " " + .object.sha')"
  fi
  test "${object%% *}" = commit
  commit="${object##* }"
  printf '%s' "${commit}" | grep -Eq '^[0-9a-f]{40}$'
  test "${commit}" = "${GITHUB_SHA}"
  test "$(git rev-parse HEAD)" = "${commit}"
  status="$(gh api "repos/${repository}/compare/${commit}...main" --jq '.status')"
  [ "${status}" = ahead ] || [ "${status}" = identical ]
  commit_time="$(TZ=UTC0 git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ "${commit}")"
  work="${RUNNER_TEMP}/tap"
  rm -rf "${work}"
  mkdir -m 700 "${work}"
  jq -c '.' <<<"${release}" > "${work}/release.json"
  {
    echo "COMMIT=${commit}"
    echo "COMMIT_TIME=${commit_time}"
    echo "CLI_VERSION=${version}"
  } >> "${GITHUB_ENV}"
  {
    echo "formula=${formula}"
    echo "version=${version}"
  } >> "${GITHUB_OUTPUT}"
SH
TAP_DOWNLOAD_RUN = <<~'SH'
  set -euo pipefail
  config=tools/sign-release/config.json
  cli=youtrack-agent-cli
  repository="$(jq -er '.repository' "${config}")"
  work="${RUNNER_TEMP}/tap"
  release="${work}/release.json"
  download="${work}/download"
  mkdir -m 700 "${download}"
  fetch() {
    name="$1"
    limit="$2"
    id="$(jq -er --arg name "${name}" '[.assets[] | select(.name == $name)] | if length == 1 then .[0].id else empty end' "${release}")"
    printf '%s' "${id}" | grep -Eq '^[0-9]+$'
    size="$(jq -er --arg name "${name}" '.assets[] | select(.name == $name) | .size' "${release}")"
    printf '%s' "${size}" | grep -Eq '^[0-9]+$'
    [ "${size}" -le "${limit}" ] || { echo "::error::${name} is ${size} bytes, over the ${limit} byte limit"; exit 1; }
    url="$(jq -er --arg name "${name}" '.assets[] | select(.name == $name) | .browser_download_url' "${release}")"
    case "${url}" in
      "https://github.com/${repository}/releases/download/"*) ;;
      *) echo "::error::${name} has a download URL outside https://github.com/${repository}/releases/download/"; exit 1 ;;
    esac
    gh api -H "Accept: application/octet-stream" "repos/${repository}/releases/assets/${id}" | head -c "${limit}" > "${download}/${name}"
    test "$(wc -c < "${download}/${name}" | tr -d ' ')" = "${size}"
    digest="$(jq -r --arg name "${name}" '.assets[] | select(.name == $name) | .digest // empty' "${release}")"
    if [ -n "${digest}" ]; then
      test "${digest}" = "sha256:$(shasum -a 256 "${download}/${name}" | awk '{print $1}')"
    fi
  }
  for arch in amd64 arm64; do
    fetch "$(jq -er --arg cli "${cli}" --arg arch "${arch}" --arg version "${CLI_VERSION}" '.clis[$cli].assets.darwin_archives[$arch] | split("{version}") | join($version)' "${config}")" 67108864
  done
  fetch "$(jq -er --arg cli "${cli}" '.clis[$cli].assets.darwin_checksums' "${config}")" 4096
SH
TAP_EXTRACT_RUN = <<~'SH'
  set -euo pipefail
  config=tools/sign-release/config.json
  cli=youtrack-agent-cli
  work="${RUNNER_TEMP}/tap"
  download="${work}/download"
  checksums="$(jq -er --arg cli "${cli}" '.clis[$cli].assets.darwin_checksums' "${config}")"
  entries="$(jq -r --arg cli "${cli}" '.clis[$cli].assets.archive_entries[]' "${config}" | LC_ALL=C sort)"
  names=""
  for arch in amd64 arm64; do
    name="$(jq -er --arg cli "${cli}" --arg arch "${arch}" --arg version "${CLI_VERSION}" '.clis[$cli].assets.darwin_archives[$arch] | split("{version}") | join($version)' "${config}")"
    names="${names}${name}"$'\n'
  done
  names="$(printf '%s' "${names}" | LC_ALL=C sort)"
  test "$(cd "${download}" && printf '%s\n' * | LC_ALL=C sort)" = "$(printf '%s\n%s\n' "${names}" "${checksums}" | LC_ALL=C sort)"
  test "$(awk '{print $2}' "${download}/${checksums}" | LC_ALL=C sort)" = "${names}"
  test "$(wc -l < "${download}/${checksums}" | tr -d ' ')" = 2
  (cd "${download}" && shasum -a 256 --strict -c "${checksums}")
  for arch in amd64 arm64; do
    name="$(jq -er --arg cli "${cli}" --arg arch "${arch}" --arg version "${CLI_VERSION}" '.clis[$cli].assets.darwin_archives[$arch] | split("{version}") | join($version)' "${config}")"
    archive="${download}/${name}"
    test "$(tar -tzf "${archive}" | LC_ALL=C sort)" = "${entries}"
    test "$(tar -tvzf "${archive}" | cut -c1 | sort -u)" = "-"
    mkdir -m 700 "${work}/${arch}"
    tar -xzf "${archive}" -C "${work}/${arch}"
    test -f "${work}/${arch}/youtrack-agent-cli"
    test ! -L "${work}/${arch}/youtrack-agent-cli"
  done
SH
TAP_SIGNATURE_RUN = <<~'SH'
  set -euo pipefail
  config=tools/sign-release/config.json
  cli=youtrack-agent-cli
  work="${RUNNER_TEMP}/tap"
  identifier="$(jq -er --arg cli "${cli}" '.clis[$cli].identifier' "${config}")"
  team="$(jq -er --arg cli "${cli}" '.clis[$cli].team' "${config}")"
  cert="$(jq -er --arg cli "${cli}" '.clis[$cli].cert_sha1' "${config}" | tr 'A-F' 'a-f')"
  printf '%s' "${identifier}" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
  printf '%s' "${team}" | grep -Eq '^[A-Z0-9]{10}$'
  printf '%s' "${cert}" | grep -Eq '^[0-9a-f]{40}$'
  expression="identifier \"${identifier}\" and anchor apple generic and certificate leaf = H\"${cert}\""
  empty_plist='<?xmlversion="1.0"encoding="UTF-8"?><!DOCTYPEplistPUBLIC"-//Apple//DTDPLIST1.0//EN""https://www.apple.com/DTDs/PropertyList-1.0.dtd"><plistversion="1.0"><dict/></plist>'
  for arch in amd64 arm64; do
    binary="${work}/${arch}/youtrack-agent-cli"
    /usr/bin/codesign --verify --strict "-R=${expression}" "${binary}"
    details="$(/usr/bin/codesign -dvv "${binary}" 2>&1)"
    test "$(grep -c '^Identifier=' <<<"${details}" || true)" = 1
    grep -Fxq "Identifier=${identifier}" <<<"${details}"
    test "$(grep -c '^TeamIdentifier=' <<<"${details}" || true)" = 1
    grep -Fxq "TeamIdentifier=${team}" <<<"${details}"
    test "$(grep -c '^Timestamp=[^[:space:]]' <<<"${details}" || true)" = 1
    test "$(grep -c '^Timestamp=' <<<"${details}" || true)" = 1
    test "$(grep -c '^CodeDirectory ' <<<"${details}" || true)" = 1
    flags="$(sed -nE 's/^CodeDirectory .*flags=(0x[0-9a-fA-F]+)\(([^)]*)\).*$/\1 \2/p' <<<"${details}")"
    test -n "${flags}"
    flag_value="${flags%% *}"
    flag_names="${flags#* }"
    test $(( flag_value & 0x10000 )) -ne 0
    printf '%s' "${flag_names}" | tr ',' '\n' | grep -Fxq runtime
    requirements="$(/usr/bin/codesign -d -r- "${binary}" 2>/dev/null)"
    test "$(grep -c '' <<<"${requirements}")" = 1
    normalized="$(awk '{ if (match($0, /H"[0-9A-Fa-f]+"$/)) { $0 = substr($0, 1, RSTART + 1) tolower(substr($0, RSTART + 2, RLENGTH - 3)) "\"" } print }' <<<"${requirements}")"
    test "${normalized}" = "designated => ${expression}"
    entitlements="$(/usr/bin/codesign -d --entitlements - "${binary}" 2>/dev/null | tr -d '[:space:]')"
    case "${entitlements}" in
      "" | "[Dict]" | "${empty_plist}") ;;
      *) echo "::error::the ${arch} binary carries entitlements or an unrecognized entitlement output"; exit 1 ;;
    esac
  done
SH
TAP_ATTEST_RUN = <<~'SH'
  set -euo pipefail
  config=config.json
  cli=youtrack-agent-cli
  repository="$(jq -er '.repository' "${config}")"
  signer="$(jq -er '.signer_workflow' "${config}")"
  work="${RUNNER_TEMP}/tap"
  mkdir -m 700 "${work}/streams"
  for arch in amd64 arm64; do
    stream="${work}/streams/${cli}_${CLI_VERSION}_darwin_${arch}.machostream"
    go run -mod=readonly ./cmd/machodigest -o "${stream}" "${work}/${arch}/youtrack-agent-cli"
    gh attestation verify "${stream}" \
      --repo "${repository}" \
      --signer-workflow "${repository}/${signer}" \
      --source-ref "refs/tags/${RELEASE_TAG}" \
      --source-digest "${COMMIT}" \
      --deny-self-hosted-runners \
      --predicate-type https://slsa.dev/provenance/v1 \
      --hostname github.com
  done
SH
TAP_RENDER_RUN = <<~'SH'
  set -euo pipefail
  config=tools/sign-release/config.json
  cli=youtrack-agent-cli
  work="${RUNNER_TEMP}/tap"
  release="${work}/release.json"
  formula="$(jq -er --arg cli "${cli}" '.clis[$cli].formula' "${config}")"
  sums="$(jq -er --arg cli "${cli}" '.clis[$cli].assets.darwin_checksums' "${config}")"
  for arch in amd64 arm64; do
    name="$(jq -er --arg cli "${cli}" --arg arch "${arch}" --arg version "${CLI_VERSION}" '.clis[$cli].assets.darwin_archives[$arch] | split("{version}") | join($version)' "${config}")"
    url="$(jq -er --arg name "${name}" '.assets[] | select(.name == $name) | .browser_download_url' "${release}")"
    sum="$(awk -v name="${name}" '$2 == name { print $1 }' "${work}/download/${sums}")"
    case "${arch}" in
      amd64) amd64_url="${url}"; amd64_sum="${sum}" ;;
      arm64) arm64_url="${url}"; arm64_sum="${sum}" ;;
    esac
  done
  mkdir formula-out
  ruby .github/scripts/render-tap-formula.rb \
    --config "${config}" \
    --template youtrack-agent-cli/packaging/homebrew/youtrack-agent-cli.rb.tmpl \
    --cli "${cli}" \
    --version "${CLI_VERSION}" \
    --commit "${COMMIT}" \
    --commit-time "${COMMIT_TIME}" \
    --amd64-url "${amd64_url}" \
    --amd64-sha256 "${amd64_sum}" \
    --arm64-url "${arm64_url}" \
    --arm64-sha256 "${arm64_sum}" \
    --output "formula-out/${formula}.rb"
  ruby -c "formula-out/${formula}.rb"
SH
TAP_PR_RUN = <<~'SH'
  set -euo pipefail
  tap=abigotado/homebrew-tap
  printf '%s' "${FORMULA}" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'
  printf '%s' "${VERSION}" | grep -Eq '^0\.[0-9]+\.[0-9]+$'
  test "$(cd formula && printf '%s\n' *)" = "${FORMULA}.rb"
  file="formula/${FORMULA}.rb"
  test -f "${file}"
  test ! -L "${file}"
  test "$(wc -c < "${file}" | tr -d ' ')" -le 65536
  test "$(grep -Ec '^ +url "https://github.com/abigotado/agent-clis/releases/download/[A-Za-z0-9._%/-]+"$' "${file}")" = 2
  test "$(grep -Ec '^ +url ' "${file}")" = 3
  test "$(gh api user --jq .login)" = abigotado
  test "$(gh api "repos/${tap}" --jq .default_branch)" = main
  branch="${FORMULA}-${VERSION}"
  refs="$(gh api "repos/${tap}/git/matching-refs/heads/${branch}")"
  test "$(jq --arg ref "refs/heads/${branch}" '[.[] | select(.ref == $ref)] | length' <<<"${refs}")" = 0
  test "$(gh pr list --repo "${tap}" --state open --head "${branch}" --json number --jq length)" = 0
  base="$(gh api "repos/${tap}/git/ref/heads/main" --jq .object.sha)"
  printf '%s' "${base}" | grep -Eq '^[0-9a-f]{40}$'
  blob="$(gh api "repos/${tap}/contents/Formula/${FORMULA}.rb?ref=${base}" --jq .sha)"
  printf '%s' "${blob}" | grep -Eq '^[0-9a-f]{40}$'
  gh api -X POST "repos/${tap}/git/refs" -f "ref=refs/heads/${branch}" -f "sha=${base}" > /dev/null
  gh api -X PUT "repos/${tap}/contents/Formula/${FORMULA}.rb" \
    -f "message=${FORMULA} ${VERSION}" \
    -f "content=$(base64 < "${file}" | tr -d '\n')" \
    -f "sha=${blob}" \
    -f "branch=${branch}" > /dev/null
  body="${RUNNER_TEMP}/body.md"
  {
    echo "Binary formula update for ${FORMULA} ${VERSION}."
    echo
    echo "The tap workflow of abigotado/agent-clis rendered it after it verified the Developer ID signature of both darwin binaries and the release workflow attestation of their Mach-O streams."
    echo
    echo "Release: https://github.com/abigotado/agent-clis/releases/tag/${FORMULA}/v${VERSION}"
    echo
    echo "Merge only when the tap CI, including its signature step, is green."
  } > "${body}"
  gh pr create --repo "${tap}" --base main --head "${branch}" --assignee abigotado --title "${FORMULA} ${VERSION}" --body-file "${body}"
SH
TAP_CHECKOUT_STEP = {
  "name" => "Git checkout",
  "uses" => "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
  "with" => { "persist-credentials" => false },
}.freeze
# The tap publisher is the only workflow that holds a secret and an Environment.
# The secret is reachable from one run step of the `pr` job alone, which runs no
# repository code: it only handles the formula `verify` rendered.
EXPECTED_TAP_WORKFLOW = {
  "name" => "tap-youtrack-agent-cli",
  true => { "release" => { "types" => ["published"] } },
  "permissions" => { "contents" => "read" },
  "concurrency" => { "group" => "tap-${{ github.event.release.tag_name }}", "cancel-in-progress" => false },
  "jobs" => {
    "verify" => {
      "name" => "Verify the signed darwin release and render the formula",
      "if" => "startsWith(github.event.release.tag_name, 'youtrack-agent-cli/v')",
      "runs-on" => "macos-15", "timeout-minutes" => 30,
      "permissions" => { "contents" => "read", "attestations" => "read" },
      "env" => {
        "GH_TOKEN" => "${{ github.token }}",
        "RELEASE_ID" => "${{ github.event.release.id }}",
        "RELEASE_TAG" => "${{ github.event.release.tag_name }}",
      },
      "outputs" => {
        "formula" => "${{ steps.release.outputs.formula }}",
        "version" => "${{ steps.release.outputs.version }}",
      },
      "steps" => [
        TAP_CHECKOUT_STEP,
        {
          "name" => "Set up Go",
          "uses" => "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5",
          "with" => { "go-version-file" => "tools/sign-release/go.mod", "cache" => false },
        },
        { "name" => "Check the tag and select the release", "id" => "release", "run" => TAP_SELECT_RUN },
        { "name" => "Download the darwin assets by ID", "run" => TAP_DOWNLOAD_RUN },
        { "name" => "Verify the checksums and extract the binaries", "run" => TAP_EXTRACT_RUN },
        { "name" => "Verify the Developer ID signatures", "run" => TAP_SIGNATURE_RUN },
        {
          "name" => "Verify the Mach-O stream attestations", "working-directory" => "tools/sign-release",
          "env" => { "GOTOOLCHAIN" => "local", "GOWORK" => "off" }, "run" => TAP_ATTEST_RUN,
        },
        { "name" => "Render the formula", "run" => TAP_RENDER_RUN },
        {
          "name" => "Upload the formula",
          "uses" => "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
          "with" => { "name" => "tap-formula", "path" => "formula-out/", "if-no-files-found" => "error", "retention-days" => 7 },
        },
      ],
    },
    "pr" => {
      "name" => "Open the tap pull request", "needs" => "verify", "runs-on" => "ubuntu-latest",
      "timeout-minutes" => 15, "environment" => "tap", "permissions" => { "contents" => "read" },
      "env" => {
        "FORMULA" => "${{ needs.verify.outputs.formula }}",
        "VERSION" => "${{ needs.verify.outputs.version }}",
      },
      "steps" => [
        {
          "name" => "Download the formula",
          "uses" => "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
          "with" => { "name" => "tap-formula", "path" => "formula" },
        },
        {
          "name" => "Open the pull request in the tap",
          "env" => { "GH_TOKEN" => "${{ secrets.TAP_TOKEN }}" },
          "run" => TAP_PR_RUN,
        },
      ],
    },
  },
}.freeze
# Workflows allowed to publish, each pinned to its approved content.
PUBLISHERS = {
  ".github/workflows/release.yaml" => EXPECTED_RELEASE_WORKFLOW,
  ".github/workflows/tap.yaml" => EXPECTED_TAP_WORKFLOW,
}.freeze
# The tap publisher is .github/workflows/tap.yaml; the .yml spelling stays
# reserved so a second, unpinned copy cannot appear next to it.
RESERVED = %w[.github/workflows/tap.yml].freeze
# Files outside the publishing workflows that the content scan skips, by exact
# path (never by directory or pattern, so a new file is scanned until it is
# listed here). The guard and its test quote the patterns they search for. A
# file under tools/ that drives `gh` or `codesign` is added here only in a
# change that records it as a deliberate guard change.
SCAN_EXEMPT = %w[
  .github/scripts/verify-portable-release-policy.rb
  .github/scripts/verify-portable-release-policy_test.rb
  .github/scripts/verify-confluence-cli-release-config_test.rb
  .github/scripts/verify-trello-cli-release-config_test.rb
].freeze
# Files under tools/sign-release that drive `gh` to upload and publish, by exact
# path, exempt from the `gh api|release` alternative of the publication-action
# scan only (goreleaser release, action-gh-release and upload-artifact@ still
# apply to them): every other scan still
# applies to them. They are the tool's own publisher (it signs on the operator's
# Mac and publishes the draft that release.yaml made), its runbook, and the
# tests and comments that name its `gh` commands. A deliberate guard change
# (plan 4.5), made in the change that adds sign-release; another file under
# tools/ that names such a command is refused until it is listed here in a
# change that records it the same way.
PUBLICATION_EXEMPT = %w[
  tools/sign-release/README.md
  tools/sign-release/internal/release/finish.go
  tools/sign-release/internal/release/finish_helpers_test.go
  tools/sign-release/internal/release/finish_test.go
  tools/sign-release/internal/release/publish.go
  tools/sign-release/internal/release/resolve.go
].freeze
# The one file in the scan surface that may hold formula text (a Homebrew
# `class X < Formula` definition): the template tap.yaml renders. Any other file
# that defines a formula is refused, so a second formula source cannot appear.
FORMULA_TEMPLATE = "youtrack-agent-cli/packaging/homebrew/youtrack-agent-cli.rb.tmpl"
FORMULA_TEXT = /^[ \t]*class[ \t]+\w+[ \t]*<[ \t]*Formula\b/
CI_WORKFLOW = ".github/workflows/ci.yaml"
CI_GATE = "ci-ok"
CHECKOUT_INPUTS = %w[persist-credentials fetch-depth].freeze
# The only lines outside the publishing workflows that may mention GoReleaser,
# compared after stripping surrounding whitespace.
GORELEASER_LINES = [
  "ruby .github/scripts/verify-portable-release-policy.rb youtrack-agent-cli/.goreleaser.yaml .",
  "- name: goreleaser check and portable build rehearsal",
  "go install github.com/goreleaser/goreleaser/v2@v2.17.1",
  "goreleaser check --config .goreleaser.yaml",
  "goreleaser build --config .goreleaser.yaml --snapshot --clean --id portable-readonly",
].freeze
# The approved lines only count inside these exact ci.yaml steps, and the
# rehearsal only inside a job pinned to the CLI's module directory: an approved
# line run from another working directory would load an unchecked config.
CI_GORELEASER_JOB = "youtrack"
CI_GORELEASER_JOB_DEFAULTS = { "run" => { "working-directory" => "youtrack-agent-cli" } }.freeze
CI_GORELEASER_STEPS = {
  "repo" => {
    "name" => "Release policy and change selection",
    "run" => <<~'SH',
      set -euo pipefail
      ruby .github/scripts/verify-portable-release-policy_test.rb
      ruby .github/scripts/verify-portable-release-policy.rb youtrack-agent-cli/.goreleaser.yaml .
      ruby .github/scripts/ci-changes_test.rb
      ruby .github/scripts/render-tap-formula_test.rb
      bash .github/scripts/pre-push_test.sh
    SH
  },
  CI_GORELEASER_JOB => {
    "name" => "goreleaser check and portable build rehearsal",
    "if" => "runner.os == 'Linux'",
    "env" => { "GOTOOLCHAIN" => "auto", "CLI_VERSION" => "0.0.0" },
    "run" => <<~'SH',
      set -euo pipefail
      go install github.com/goreleaser/goreleaser/v2@v2.17.1
      goreleaser check --config .goreleaser.yaml
      goreleaser build --config .goreleaser.yaml --snapshot --clean --id portable-readonly
      binary="$(ls -d dist/portable-readonly_linux_amd64*/)youtrack-agent-cli"
      test "$("${binary}" version -o json | jq -r '.data.version')" = "${CLI_VERSION}"
    SH
  },
}.freeze

unless ARGV.length == 2
  warn "usage: verify-portable-release-policy.rb GORELEASER_CONFIG REPOSITORY_ROOT"
  exit 2
end
path = ARGV.fetch(0)
root = File.expand_path(ARGV.fetch(1))

begin
  config = YAML.safe_load(File.read(path), permitted_classes: [], aliases: false)
rescue Errno::ENOENT, Psych::Exception => error
  warn "portable read-only release policy: cannot read config: #{error.message}"
  exit 1
end

relative_to_root = ->(candidate) { Pathname.new(candidate).relative_path_from(Pathname.new(root)).to_s }

errors = []
unless config.is_a?(Hash) && config["version"] == 2 && config["project_name"] == "youtrack-agent-cli"
  errors << "release config must identify the v2 youtrack-agent-cli project"
end
errors << "release config contains an unapproved top-level section" unless (config.keys - %w[version project_name builds archives checksum snapshot release]).empty?

builds = config.fetch("builds", [])
unless builds.length == 1
  errors << "release config must contain exactly one portable read-only build"
else
  build = builds.first
  expected = {
    "id" => "portable-readonly", "main" => "./cmd/youtrack-agent-cli", "binary" => "youtrack-agent-cli",
    "tags" => [READONLY_TAG], "env" => ["CGO_ENABLED=0"], "flags" => ["-trimpath"],
    "goos" => ["linux"], "goarch" => %w[amd64 arm64],
  }
  expected.each { |key, value| errors << "portable build has invalid #{key}" unless build[key] == value }
  errors << "portable build contains an unapproved setting" unless (build.keys - (expected.keys + ["ldflags"])).empty?
  expected_ldflags = [
    "-s -w",
    "-X #{MODULE_PREFIX}/internal/readonlycli.releaseVersion={{ .Version }}",
    "-X #{MODULE_PREFIX}/internal/readonlycli.releaseCommit={{ .FullCommit }}",
    "-X #{MODULE_PREFIX}/internal/readonlycli.releaseCommitTime={{ .CommitDate }}",
  ]
  errors << "portable build has invalid provenance ldflags" unless build["ldflags"] == expected_ldflags
end

archives = config.fetch("archives", [])
expected_archive = {
  "id" => "portable-readonly", "ids" => ["portable-readonly"], "formats" => ["tar.gz"],
  "name_template" => "{{ .ProjectName }}_{{ .Version }}_{{ .Os }}_{{ .Arch }}",
  "files" => ["LICENSE", "README.md"],
}
unless archives == [expected_archive]
  errors << "release config must publish only portable read-only tar.gz archives"
end
errors << "release config must publish only the approved checksum" unless config["checksum"] == { "name_template" => "checksums.txt" }
errors << "release config must take its version from CLI_VERSION" unless config["snapshot"] == { "version_template" => "{{ .Env.CLI_VERSION }}" }
errors << "release config must leave publication to the release workflow" unless config["release"] == { "disable" => true }
%w[homebrew homebrew_casks nfpms docks brews blobs uploads universal_binaries].each do |key|
  errors << "portable release config must not define #{key}" if config.key?(key)
end

Dir.glob(File.join(root, "{,*/}{Formula,Cask,Casks}/**/*.rb")).each do |candidate|
  errors << "Homebrew Formula/Cask is forbidden: #{relative_to_root.call(candidate)}"
end

# The trailing /**/* matters: a trailing /** does not recurse in Ruby and would
# scan nothing. FNM_DOTMATCH makes tools/ and .github/scripts/ include dot-files
# and dot-directories (and "." entries, which File.file? drops).
surface = [
  [File.join(root, ".github/workflows/**/*"), 0],
  [File.join(root, ".github/scripts/**/*"), File::FNM_DOTMATCH],
  [File.join(root, "tools/**/*"), File::FNM_DOTMATCH],
  [File.join(root, "{,*/}{packaging,scripts}/**/*"), 0],
].flat_map { |glob, flags| Dir.glob(glob, flags) }.uniq
surface.each do |candidate|
  next unless File.file?(candidate)
  relative = relative_to_root.call(candidate)
  next if PUBLISHERS.key?(relative)
  next if SCAN_EXEMPT.include?(relative)
  content = File.binread(candidate).force_encoding(Encoding::UTF_8).scrub
  errors << "#{relative} contains a Homebrew or quarantine bypass" if content.match?(/(?:\bbrew\s+(?:tap|tap-new|create|bump)|\bxattr\b|com\.apple\.quarantine|spctl\s+--master-disable)/i)
  publication = PUBLICATION_EXEMPT.include?(relative) ? /(?:\bgoreleaser\s+release\b|action-gh-release|\/upload-artifact@)/i : /(?:\bgoreleaser\s+release\b|\bgh\s+(?:api|release)\b|action-gh-release|\/upload-artifact@)/i
  errors << "#{relative} contains a publication action" if content.match?(publication)
  errors << "#{relative} contains formula text outside #{FORMULA_TEMPLATE}" if relative != FORMULA_TEMPLATE && content.match?(FORMULA_TEXT)
  # Every line that mentions GoReleaser must be an approved line. A pattern for
  # "has --config" can be dodged by continuations, prefixes or comments; without
  # --config, GoReleaser prefers .config/goreleaser.y*ml or .goreleaser.yml.
  # Outside ci.yaml nothing may mention it at all; inside, the steps are pinned below.
  content.each_line.with_index(1) do |line, number|
    next unless line.match?(/goreleaser/i)
    next if relative == CI_WORKFLOW && GORELEASER_LINES.include?(line.strip)
    errors << "#{relative}:#{number} mentions GoReleaser outside the approved lines: #{line.strip}"
  end
end

workflows = Dir.glob(File.join(root, ".github/workflows/*.{yaml,yml}"))
errors << "no workflows found under .github/workflows" if workflows.empty?
present = workflows.map { |candidate| relative_to_root.call(candidate) }
PUBLISHERS.each_key { |publisher| errors << "missing publishing workflow #{publisher}" unless present.include?(publisher) }
(RESERVED & present).each { |reserved| errors << "#{reserved} is reserved for a publisher that is not approved yet" }
errors << "missing #{CI_WORKFLOW}" unless present.include?(CI_WORKFLOW)

workflows.each do |candidate|
  relative = relative_to_root.call(candidate)
  begin
    workflow = YAML.safe_load(File.read(candidate), permitted_classes: [], aliases: false)
  rescue Psych::Exception => error
    errors << "#{relative} is invalid YAML: #{error.message}"
    next
  end
  unless workflow.is_a?(Hash)
    errors << "#{relative} must be a mapping"
    next
  end
  checkouts = lambda do |value|
    case value
    when Hash
      value.each do |key, item|
        if key.to_s == "uses" && item.to_s.start_with?("actions/checkout@")
          step_with = value["with"]
          unless step_with.is_a?(Hash) && step_with["persist-credentials"] == false
            errors << "#{relative} has an actions/checkout step without persist-credentials: false"
          end
          # repository, ref, path and the like would check out other code than
          # the commit the policy validated.
          extra = step_with.is_a?(Hash) ? step_with.keys.map(&:to_s) - CHECKOUT_INPUTS : []
          errors << "#{relative} has an actions/checkout step with unapproved inputs: #{extra.join(', ')}" unless extra.empty?
        end
        checkouts.call(item)
      end
    when Array then value.each { |item| checkouts.call(item) }
    end
  end
  checkouts.call(workflow)
  if PUBLISHERS.key?(relative)
    errors << "#{relative} must equal the approved publisher" unless workflow == PUBLISHERS.fetch(relative)
    next
  end
  errors << "#{relative} must set read-only permissions" unless workflow["permissions"] == { "contents" => "read" }
  if relative == CI_WORKFLOW
    jobs = workflow["jobs"].is_a?(Hash) ? workflow["jobs"] : {}
    gate = jobs[CI_GATE]
    if gate.is_a?(Hash)
      errors << "#{CI_GATE} must keep its job id as its name" unless gate["name"] == CI_GATE
      errors << "#{CI_GATE} must need every other job" unless Array(gate["needs"]).sort == (jobs.keys - [CI_GATE]).sort
      errors << "#{CI_GATE} must run with if: always()" unless gate["if"] == "always()"
      gate_envs = Array(gate["steps"]).map { |step| step.is_a?(Hash) ? step["env"] : nil }
      unless gate_envs.any? { |env| env.is_a?(Hash) && env["NEEDS"] == "${{ toJSON(needs) }}" }
        errors << "#{CI_GATE} must pass NEEDS: ${{ toJSON(needs) }} to its verification step"
      end
    else
      errors << "#{relative} has no #{CI_GATE} job"
    end
    forgiving = lambda do |value|
      case value
      when Hash then value.any? { |key, item| key.to_s == "continue-on-error" || forgiving.call(item) }
      when Array then value.any? { |item| forgiving.call(item) }
      else false
      end
    end
    errors << "#{relative} must not use continue-on-error" if forgiving.call(jobs)
    jobs.each do |job_id, job|
      next unless job.is_a?(Hash)
      if YAML.dump(job.reject { |key, _| key == "steps" }).match?(/goreleaser/i)
        errors << "#{relative} job #{job_id} mentions GoReleaser outside its steps"
      end
      Array(job["steps"]).each do |step|
        next unless YAML.dump(step).match?(/goreleaser/i)
        next if CI_GORELEASER_STEPS[job_id] == step
        errors << "#{relative} job #{job_id} has a GoReleaser step that is not the pinned step: #{step.is_a?(Hash) ? step["name"] : step}"
      end
    end
    rehearsal = jobs[CI_GORELEASER_JOB]
    if rehearsal.is_a?(Hash) && Array(rehearsal["steps"]).include?(CI_GORELEASER_STEPS[CI_GORELEASER_JOB])
      unless rehearsal["defaults"] == CI_GORELEASER_JOB_DEFAULTS
        errors << "#{relative} job #{CI_GORELEASER_JOB} must keep defaults.run.working-directory: youtrack-agent-cli"
      end
    end
  end
  walk = lambda do |value, nested_permissions = false|
    case value
    when Hash
      value.each do |key, item|
        if key.to_s == "permissions" && nested_permissions
          errors << "#{relative} has nested workflow permissions"
        end
        # Deployment environments (and their secrets) exist only in the pinned tap publisher.
        errors << "#{relative} uses a deployment environment" if key.to_s == "environment" && nested_permissions
        if key.to_s == "uses"
          action, revision = item.to_s.split("@", 2)
          errors << "#{relative} uses unapproved action #{action.inspect}" unless ALLOWED_ACTIONS.include?(action)
          errors << "#{relative} uses an unpinned action" unless revision&.match?(/\A[0-9a-f]{40}\z/)
        end
        walk.call(item, nested_permissions || key.to_s == "jobs")
      end
    when Array
      value.each { |item| walk.call(item, nested_permissions) }
    when String
      errors << "#{relative} references forbidden secrets context" if value.match?(/\$\{\{.*\bsecrets\b/im)
    end
  end
  walk.call(workflow)
end

if errors.empty?
  puts "portable read-only release policy ok"
  exit 0
end
errors.each { |error| warn "portable read-only release policy: #{error}" }
exit 1
