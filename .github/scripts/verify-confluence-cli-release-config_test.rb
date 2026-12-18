#!/usr/bin/env ruby

require "minitest/autorun"
require "open3"
require "tempfile"
require "yaml"

class VerifyConfluenceCliReleaseConfigTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  VERIFIER = File.join(__dir__, "verify-confluence-cli-release-config.rb")
  CONFIG = YAML.safe_load(File.read(File.join(ROOT, "confluence-cli/.goreleaser.yaml")), permitted_classes: [], aliases: false)
  CI_WORKFLOW_CONFIG = YAML.safe_load(File.read(File.join(ROOT, ".github/workflows/ci.yaml")), permitted_classes: [], aliases: false)
  GIT_ATTRIBUTES_PATH = File.join(ROOT, "confluence-cli/.gitattributes")
  RELEASE_PREFIX = "github.com/abigotado/agent-clis/confluence-cli/internal/cli.release"
  EXPECTED_RELEASE_LDFLAGS = [
    "-X #{RELEASE_PREFIX}Version=v{{ .Version }}",
    "-X #{RELEASE_PREFIX}Commit={{ .FullCommit }}",
    "-X #{RELEASE_PREFIX}CommitTime={{ .CommitDate }}",
  ].freeze
  JOB_SELECTION = "needs.changes.outputs.confluence == 'true' || needs.changes.outputs.all == 'true'"
  JOB_DEFAULTS = { "run" => { "shell" => "bash", "working-directory" => "confluence-cli" } }.freeze

  def verify(config)
    Tempfile.create(["goreleaser", ".yaml"]) do |file|
      file.write(YAML.dump(config))
      file.flush
      _stdout, stderr, status = Open3.capture3("ruby", VERIFIER, file.path)
      return [status.success?, stderr]
    end
  end

  def mutate
    config = Marshal.load(Marshal.dump(CONFIG))
    yield config
    config
  end

  def test_current_configuration_passes
    success, stderr = verify(CONFIG)

    assert success, stderr
  end

  def test_linux_provenance_step_asserts_exact_canonical_provenance
    script = step_named("confluence", "Release provenance ldflags take effect").fetch("run")

    assert_includes script, "set -euo pipefail"
    assert_includes script, "expected_commit=$(git rev-parse HEAD)"
    assert_includes script, "commit_epoch=$(git show -s --format=%ct HEAD)"
    assert_includes script, %(expected_commit_time=$(date --utc --date="@${commit_epoch}" '+%Y-%m-%dT%H:%M:%SZ'))
    # Without -buildvcs=false the VCS fallback reports the expected commit and
    # time even when the -X flags set nothing.
    assert_includes script, "go build -trimpath -buildvcs=false"

    assignments = script.scan(/-X\s+(#{Regexp.escape(RELEASE_PREFIX)}[A-Za-z0-9_]*)=([^\s"\\]*)/)
    assert_equal [
      ["#{RELEASE_PREFIX}Commit", "${expected_commit}"],
      ["#{RELEASE_PREFIX}CommitTime", "${expected_commit_time}"],
      ["#{RELEASE_PREFIX}Version", "v0.0.0-ci"],
    ], assignments.sort
    assert_equal 3, script.scan(/(?<![\w-])-X\b/).length
    assert_equal %w[releaseCommit releaseCommitTime releaseVersion], script.scan(/\brelease[A-Z][A-Za-z0-9_]*/).sort

    assert_includes script, "--fields version,commit,commit_time"
    assert_includes script, "got=$(jq -r '.data.version' <<<\"${response}\")"
    assert_includes script, "commit=$(jq -r '.data.commit' <<<\"${response}\")"
    assert_includes script, "commit_time=$(jq -r '.data.commit_time' <<<\"${response}\")"
    refute_includes script, ".data.commitTime"
    [
      '[ "${got}" != "v0.0.0-ci" ]',
      '[ "${commit}" != "${expected_commit}" ]',
      '[ "${commit_time}" != "${expected_commit_time}" ]',
    ].each do |comparison|
      assert_match(/^if #{Regexp.escape(comparison)}; then\n[^\n]*\n\s*exit 1\nfi$/, script)
    end
  end

  def test_confluence_job_is_selected_by_its_paths_or_everything
    %w[confluence confluence-windows].each do |name|
      job = ci_job(name)

      assert_equal "changes", job.fetch("needs"), name
      assert_equal JOB_SELECTION, job.fetch("if"), name
      assert_equal JOB_DEFAULTS, job.fetch("defaults"), name
    end
  end

  def test_go_matrix_covers_linux_macos_and_windows
    job = ci_job("confluence")
    strategy = job.fetch("strategy")

    assert_equal %w[macos-latest ubuntu-latest windows-latest], strategy.fetch("matrix").fetch("os").sort
    assert_equal false, strategy.fetch("fail-fast")
    assert_equal "${{ matrix.os }}", job.fetch("runs-on")
  end

  def test_repository_enforces_lf_line_endings
    assert_path_exists GIT_ATTRIBUTES_PATH
    assert_equal "* text=auto eol=lf\n", File.read(GIT_ATTRIBUTES_PATH)
  end

  def test_confluence_job_keeps_its_steps_in_order
    assert_equal [
      "Git Checkout",
      "Set up Go",
      "Go toolchain matches go.mod",
      "gofmt",
      "go vet",
      "Verify module checksums",
      "Vulnerability scan",
      "go build",
      "Darwin credential backend build modes",
      "Darwin CGO-disabled tests",
      "go test",
      "go test (Windows)",
      "Release provenance ldflags take effect",
      "Generated contract is current",
    ], ci_job("confluence").fetch("steps").map { |step| step["name"] }
  end

  def test_go_matrix_uses_platform_appropriate_test_commands
    steps = ci_job("confluence").fetch("steps")
    test_steps = steps.select { |step| step.fetch("name", "").start_with?("go test") || step["name"] == "Darwin CGO-disabled tests" }

    assert_equal [
      { "name" => "Darwin CGO-disabled tests", "if" => "runner.os == 'macOS'", "env" => { "CGO_ENABLED" => 0 }, "run" => "go test ./..." },
      { "name" => "go test", "if" => "runner.os != 'Windows'", "run" => "go test -race ./..." },
      { "name" => "go test (Windows)", "if" => "runner.os == 'Windows'", "run" => "go test -count=1 ./..." },
    ], test_steps
  end

  # The whole map, so a condition added to an unconditional step also fails.
  def test_only_platform_specific_steps_are_conditional
    conditions = ci_job("confluence").fetch("steps").select { |step| step.key?("if") }.to_h { |step| [step["name"], step["if"]] }

    assert_equal({
      "Vulnerability scan" => "runner.os == 'Linux'",
      "Darwin credential backend build modes" => "runner.os == 'macOS'",
      "Darwin CGO-disabled tests" => "runner.os == 'macOS'",
      "go test" => "runner.os != 'Windows'",
      "go test (Windows)" => "runner.os == 'Windows'",
      "Release provenance ldflags take effect" => "runner.os == 'Linux'",
    }, conditions)
  end

  def test_windows_safety_keeps_fail_closed_checks
    job = ci_job("confluence-windows")
    steps = job.fetch("steps")

    assert_equal "windows-latest", job.fetch("runs-on")
    assert_equal [
      "Git Checkout",
      "Set up Go",
      "Go toolchain matches go.mod",
      "Skill mutation fails closed",
      "Build unsupported credential backend",
    ], steps.map { |step| step["name"] }
    assert_empty steps.select { |step| step.key?("if") }
    assert_equal "go test -race -run '^TestWindowsSkillMutationFailsClosed$' ./internal/skills",
                 step_named("confluence-windows", "Skill mutation fails closed").fetch("run")
    assert_equal "go build ./cmd/confluence-cli",
                 step_named("confluence-windows", "Build unsupported credential backend").fetch("run")
  end

  def test_required_check_aggregates_matrix_and_windows_safety
    job = ci_job("ci-ok")

    assert_equal "ci-ok", job.fetch("name")
    assert_equal "always()", job.fetch("if")
    assert_includes job.fetch("needs"), "confluence"
    assert_includes job.fetch("needs"), "confluence-windows"
  end

  def test_repo_job_runs_this_test_unconditionally
    step = step_named("repo", "confluence-cli release configuration")

    assert_equal "ruby .github/scripts/verify-confluence-cli-release-config_test.rb", step.fetch("run")
    refute step.key?("if")
  end

  PORTABLE = "confluence-cli"
  DARWIN = "confluence-cli-darwin"
  BUILD_IDS = [PORTABLE, DARWIN].freeze
  BUILDS_REQUIRED = "exactly the builds #{PORTABLE} and #{DARWIN} are required"
  ARCHIVE_BUILDS = "archive must contain exactly the builds #{PORTABLE} and #{DARWIN}"
  DRAFT_REQUIRED = "release must stay a draft"
  LDFLAGS_REQUIRED = "ldflags must be exactly #{["-s -w", *EXPECTED_RELEASE_LDFLAGS].join(" | ")}"

  def self.build_of(config, id)
    config.fetch("builds").find { |build| build["id"] == id } || raise("no build #{id}")
  end

  # Each row: name => [mutation, every error the verifier must report].
  REJECTIONS = {
    "a_third_build" => [
      ->(c) {
        c["builds"] << Marshal.load(Marshal.dump(build_of(c, DARWIN))).merge("id" => "confluence-cli-extra")
      },
      [BUILDS_REQUIRED]
    ],
    "a_missing_darwin_build" => [->(c) { c["builds"].pop }, [BUILDS_REQUIRED]],
    "a_duplicate_build_id" => [->(c) { build_of(c, DARWIN)["id"] = PORTABLE }, [BUILDS_REQUIRED]],
    "a_non_mapping_build" => [->(c) { c["builds"][1] = DARWIN }, [BUILDS_REQUIRED]],
    "darwin_in_the_portable_build" => [
      ->(c) { build_of(c, PORTABLE)["goos"] << "darwin" },
      ["build #{PORTABLE}: must target only linux and windows"]
    ],
    "linux_in_the_darwin_build" => [
      ->(c) { build_of(c, DARWIN)["goos"] << "linux" }, ["build #{DARWIN}: must target only darwin"]
    ],
    "cgo_on_in_the_portable_build" => [
      ->(c) { build_of(c, PORTABLE)["env"] = ["CGO_ENABLED=1"] },
      ["build #{PORTABLE}: env must be exactly CGO_ENABLED=0"]
    ],
    "cgo_off_in_the_darwin_build" => [
      ->(c) { build_of(c, DARWIN)["env"] = ["CGO_ENABLED=0"] },
      ["build #{DARWIN}: env must be exactly CGO_ENABLED=1"]
    ],
    "extra_env_in_the_darwin_build" => [
      ->(c) { build_of(c, DARWIN)["env"] << "CC=/tmp/cc" }, ["build #{DARWIN}: env must be exactly CGO_ENABLED=1"]
    ],
    "an_archive_without_the_darwin_build" => [
      ->(c) { c["archives"][0]["ids"] = [PORTABLE] }, [ARCHIVE_BUILDS]
    ],
    "an_archive_without_the_portable_build" => [
      ->(c) { c["archives"][0]["ids"] = [DARWIN] }, [ARCHIVE_BUILDS]
    ],
    "an_archive_with_an_unknown_build" => [
      ->(c) { c["archives"][0]["ids"] << "confluence-cli-extra" }, [ARCHIVE_BUILDS]
    ],
    "an_archive_repeating_a_build" => [->(c) { c["archives"][0]["ids"] << DARWIN }, [ARCHIVE_BUILDS]],
    "a_second_archive" => [
      ->(c) { c["archives"] << { "id" => "extra", "ids" => BUILD_IDS.dup } },
      ["exactly one confluence-cli archive definition is required"]
    ],
    "no_archive" => [->(c) { c.delete("archives") }, ["exactly one confluence-cli archive definition is required"]],
    "an_unsupported_archive_key" => [
      ->(c) { c["archives"][0]["hooks"] = { "before" => "make sign" } },
      ["unsupported archive key hooks is not permitted"]
    ],
    "an_extra_archive_file" => [
      ->(c) { c["archives"][0]["files"] << "dist/*" },
      ["archive files must contain only the documented release files"]
    ],
    "a_missing_archive_file" => [
      ->(c) { c["archives"][0]["files"].delete("LICENSE") },
      ["archive files must contain only the documented release files"]
    ],
    "a_release_that_is_not_a_mapping" => [
      ->(c) { c["release"] = "draft" }, ["release configuration must be a mapping"]
    ],
    "a_published_release" => [->(c) { c["release"]["draft"] = false }, [DRAFT_REQUIRED]],
    "a_release_without_draft" => [->(c) { c["release"].delete("draft") }, [DRAFT_REQUIRED]],
    "release_extra_files" => [
      ->(c) { c["release"]["extra_files"] = [{ "glob" => "confluence-cli_darwin_arm64.tar.gz" }] },
      ["unsupported release key extra_files is not permitted"]
    ],
    "an_alternate_upload_channel" => [
      ->(c) { c["uploads"] = [{ "name" => "darwin-upload" }] },
      ["unsupported top-level section uploads is not permitted"]
    ],
  }.merge(BUILD_IDS.flat_map do |id|
    label = "build #{id}"
    on = id.tr("-", "_")
    build_row = lambda do |name, mutation, *messages|
      ["#{name}_on_#{on}", [->(c) { mutation.call(build_of(c, id)) }, messages.map { |m| "#{label}: #{m}" }]]
    end
    ldflags_row = lambda do |name, mutation|
      build_row.call(name, ->(b) { mutation.call(b["ldflags"]) }, LDFLAGS_REQUIRED)
    end
    [
      build_row.call("targets", ->(b) { b["targets"] = ["darwin_arm64"] },
                     "unsupported build key targets is not permitted",
                     "must not override the platform matrix with targets"),
      build_row.call("build_hooks", ->(b) { b["hooks"] = { "post" => "make upload" } },
                     "unsupported build key hooks is not permitted"),
      build_row.call("another_main", ->(b) { b["main"] = "./cmd/other" }, "main must be ./cmd/confluence-cli"),
      build_row.call("another_binary", ->(b) { b["binary"] = "other" }, "binary must be confluence-cli"),
      build_row.call("an_extra_flag", ->(b) { b["flags"] << "-tags=insecure" }, "flags must be exactly -trimpath"),
      build_row.call("no_trimpath", ->(b) { b.delete("flags") }, "flags must be exactly -trimpath"),
      build_row.call("another_mod_timestamp", ->(b) { b["mod_timestamp"] = "{{ .Timestamp }}" },
                     "mod_timestamp must be {{ .CommitTimestamp }}"),
      build_row.call("a_missing_arch", ->(b) { b["goarch"] = ["arm64"] }, "must target amd64 and arm64"),
      ldflags_row.call("a_missing_provenance_assignment", ->(f) { f.delete(EXPECTED_RELEASE_LDFLAGS[1]) }),
      ldflags_row.call("a_duplicate_provenance_assignment", ->(f) { f << EXPECTED_RELEASE_LDFLAGS[0] }),
      ldflags_row.call("a_conflicting_provenance_assignment",
                       ->(f) { f[f.index(EXPECTED_RELEASE_LDFLAGS[2])] = "-X #{RELEASE_PREFIX}CommitTime={{ .Date }}" }),
      ldflags_row.call("an_unexpected_release_assignment",
                       ->(f) { f << "-X #{RELEASE_PREFIX}Branch={{ .Branch }}" }),
      ldflags_row.call("an_external_linker", ->(f) { f << "-linkmode external -extld /tmp/linker" }),
      ldflags_row.call("an_extra_x_assignment", ->(f) { f << "-X main.extra=1" }),
      ldflags_row.call("dropped_strip_flags", ->(f) { f.delete("-s -w") || raise("no -s -w") }),
    ]
  end.to_h).freeze

  REJECTIONS.each do |name, (mutation, messages)|
    define_method("test_rejects_#{name}") do
      success, stderr = verify(mutate { |config| mutation.call(config) })

      refute success
      assert_equal messages.map { |message| "portable release policy: #{message}" }.sort,
                   stderr.lines(chomp: true).sort
    end
  end

  def test_accepts_builds_and_archive_ids_in_either_order
    config = mutate do |value|
      value["builds"].reverse!
      value["archives"][0]["ids"].reverse!
    end

    success, stderr = verify(config)

    assert success, stderr
  end

  def test_rejects_a_homebrew_cask
    config = mutate do |value|
      value["homebrew_casks"] = [{ "name" => "confluence-cli" }]
    end

    success, stderr = verify(config)

    refute success
    assert_includes stderr, "unsupported top-level section homebrew_casks is not permitted"
  end

  def test_rejects_universal_binaries
    config = mutate do |value|
      value["universal_binaries"] = [{ "id" => "confluence-cli-universal" }]
    end

    success, stderr = verify(config)

    refute success
    assert_includes stderr, "unsupported top-level section universal_binaries is not permitted"
  end

  def test_rejects_an_additional_before_hook
    config = mutate do |value|
      value["before"]["hooks"] << "make darwin-archive"
    end

    success, stderr = verify(config)

    refute success
    assert_includes stderr, "before hooks must contain only go mod download"
  end

  def test_rejects_a_quarantine_bypass
    config = mutate do |value|
      value["hooks"] = { "post" => "/usr/bin/xattr -dr com.apple.quarantine confluence-cli" }
    end

    success, stderr = verify(config)

    refute success
    assert_includes stderr, "configuration contains a Gatekeeper quarantine bypass"
  end

  private

  def ci_job(name)
    CI_WORKFLOW_CONFIG.fetch("jobs").fetch(name)
  end

  def step_named(job, name)
    matches = ci_job(job).fetch("steps").select { |step| step["name"] == name }
    assert_equal 1, matches.length, "#{job}: #{name}"
    matches.first
  end
end
