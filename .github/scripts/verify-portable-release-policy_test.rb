#!/usr/bin/env ruby

require "fileutils"
require "minitest/autorun"
require "open3"
require "tmpdir"
require "yaml"

class VerifyPortableReadOnlyReleasePolicyTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  VERIFIER = File.join(__dir__, "verify-portable-release-policy.rb")
  CONFIG_PATH = "youtrack-agent-cli/.goreleaser.yaml"
  CONFIG = YAML.safe_load(File.read(File.join(ROOT, CONFIG_PATH)), permitted_classes: [], aliases: false)
  RELEASE = File.read(File.join(ROOT, ".github/workflows/release.yaml"))
  TAP = File.read(File.join(ROOT, ".github/workflows/tap.yaml"))
  MINIMAL_CI = <<~YAML
    name: ci
    on: pull_request
    permissions:
      contents: read
    jobs:
      changes:
        runs-on: ubuntu-latest
        steps:
          - run: "true"
      ci-ok:
        name: ci-ok
        if: always()
        needs: [changes]
        runs-on: ubuntu-latest
        steps:
          - env:
              NEEDS: ${{ toJSON(needs) }}
            run: "true"
  YAML

  def verify(config = CONFIG, files = {}, release: RELEASE, ci: MINIMAL_CI, tap: TAP)
    Dir.mktmpdir("portable-release-policy") do |root|
      config_path = File.join(root, CONFIG_PATH)
      FileUtils.mkdir_p(File.dirname(config_path))
      File.write(config_path, YAML.dump(config))
      if ci
        FileUtils.mkdir_p(File.join(root, ".github/workflows"))
        File.write(File.join(root, ".github/workflows/ci.yaml"), ci)
      end
      files.each do |relative, content|
        target = File.join(root, relative)
        FileUtils.mkdir_p(File.dirname(target))
        File.write(target, content)
      end
      FileUtils.mkdir_p(File.join(root, ".github/workflows"))
      File.write(File.join(root, ".github/workflows/release.yaml"), release) if release
      File.write(File.join(root, ".github/workflows/tap.yaml"), tap) if tap
      _stdout, stderr, status = Open3.capture3("ruby", VERIFIER, config_path, root)
      [status.success?, stderr]
    end
  end

  def workflow_using(step)
    <<~YAML
      name: other
      on: pull_request
      permissions:
        contents: read
      jobs:
        check:
          runs-on: ubuntu-latest
          steps:
            - #{step}
    YAML
  end

  def test_current_configuration_passes
    success, stderr = verify
    assert success, stderr
  end

  def test_requires_the_repository_root_argument
    _stdout, stderr, status = Open3.capture3("ruby", VERIFIER, File.join(ROOT, CONFIG_PATH))
    assert_equal 2, status.exitstatus
    assert_includes stderr, "usage:"
  end

  def test_rejects_an_empty_workflows_directory
    success, stderr = verify(CONFIG, {}, release: nil, ci: nil, tap: nil)
    refute success
    assert_includes stderr, "no workflows found"
  end

  def test_rejects_a_missing_release_workflow
    success, stderr = verify(CONFIG, { ".github/workflows/other.yaml" => workflow_using("run: true") }, release: nil)
    refute success
    assert_includes stderr, "missing publishing workflow .github/workflows/release.yaml"
  end

  def test_rejects_a_missing_ci_workflow
    success, stderr = verify(CONFIG, {}, ci: nil)
    refute success
    assert_includes stderr, "missing .github/workflows/ci.yaml"
  end

  def test_rejects_a_ci_workflow_without_the_gate
    success, stderr = verify(CONFIG, {}, ci: MINIMAL_CI.sub("  ci-ok:\n", "  other:\n"))
    refute success
    assert_includes stderr, "has no ci-ok job"
  end

  def test_rejects_a_gate_that_misses_a_job
    extra_job = "  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"true\"\n"
    success, stderr = verify(CONFIG, {}, ci: MINIMAL_CI + extra_job)
    refute success
    assert_includes stderr, "must need every other job"
  end

  def test_rejects_a_gate_that_does_not_always_run
    success, stderr = verify(CONFIG, {}, ci: MINIMAL_CI.sub("if: always()", "if: success()"))
    refute success
    assert_includes stderr, "if: always()"
  end

  def test_rejects_a_gate_without_the_needs_context
    changed = MINIMAL_CI.sub("NEEDS: ${{ toJSON(needs) }}", "NEEDS: ${{ needs.changes.result }}")
    refute_equal MINIMAL_CI, changed
    success, stderr = verify(CONFIG, {}, ci: changed)
    refute success
    assert_includes stderr, "must pass NEEDS"
  end

  def test_rejects_a_release_workflow_without_the_goreleaser_config_flag
    changed = RELEASE.gsub(" --config .goreleaser.yaml", "")
    refute_equal RELEASE, changed
    success, stderr = verify(CONFIG, {}, release: changed)
    refute success
    assert_includes stderr, "must equal the approved publisher"
  end

  def with_run_block(*lines)
    block = lines.map { |line| "          #{line}\n" }.join
    changed = MINIMAL_CI.sub("- run: \"true\"\n", "- run: \"true\"\n      - run: |\n#{block}")
    refute_equal MINIMAL_CI, changed
    changed
  end

  def test_rejects_goreleaser_outside_the_approved_lines
    [
      ["goreleaser check"],
      ["(cd x && goreleaser build --snapshot --clean)"],
      ["goreleaser \\", "  build --snapshot --clean"],
      ["command goreleaser build --config .goreleaser.yaml --snapshot --clean --id portable-readonly"],
      ["if goreleaser check --config .goreleaser.yaml; then true; fi"],
      ["goreleaser build # --config .goreleaser.yaml"],
      ["goreleaser check --config .goreleaser.yaml; goreleaser build --snapshot"],
      ["goreleaser build --config=.goreleaser.yaml --snapshot --clean --id portable-readonly"],
    ].each do |lines|
      success, stderr = verify(CONFIG, {}, ci: with_run_block(*lines))
      refute success, lines.join(" / ")
      assert_includes stderr, "outside the approved lines"
    end
  end

  REAL_CI = File.read(File.join(ROOT, ".github/workflows/ci.yaml"), encoding: "UTF-8")
  REHEARSAL_NAME = "      - name: goreleaser check and portable build rehearsal\n"

  def test_accepts_the_real_ci_workflow
    success, stderr = verify(CONFIG, {}, ci: REAL_CI)
    assert success, stderr
  end

  def test_rejects_approved_lines_outside_the_pinned_steps
    success, stderr = verify(CONFIG, {}, ci: with_run_block(
      "go install github.com/goreleaser/goreleaser/v2@v2.17.1",
      "goreleaser check --config .goreleaser.yaml",
    ))
    refute success
    assert_includes stderr, "not the pinned step"
  end

  def test_rejects_a_repo_step_that_drops_or_reorders_the_renderer_test
    line = "          ruby .github/scripts/render-tap-formula_test.rb\n"
    assert_includes REAL_CI, line
    dropped = REAL_CI.sub(line, "")
    after_pre_push = REAL_CI.sub(line, "").sub("          bash .github/scripts/pre-push_test.sh\n", "          bash .github/scripts/pre-push_test.sh\n#{line}")
    [dropped, after_pre_push].each do |ci|
      refute_equal REAL_CI, ci
      success, stderr = verify(CONFIG, {}, ci: ci)
      refute success
      assert_includes stderr, "job repo has a GoReleaser step that is not the pinned step: Release policy and change selection"
    end
  end

  def test_rejects_the_rehearsal_in_another_working_directory
    step_level = REAL_CI.sub(REHEARSAL_NAME, "#{REHEARSAL_NAME}        working-directory: alternate\n")
    job_level = REAL_CI.sub("        working-directory: youtrack-agent-cli\n", "        working-directory: alternate\n")
    [step_level, job_level].each do |ci|
      refute_equal REAL_CI, ci
      success, stderr = verify(CONFIG, {}, ci: ci)
      refute success
      assert_match(/not the pinned step|must keep defaults/, stderr)
    end
  end

  def test_rejects_the_rehearsal_copied_into_another_job
    rehearsal = REAL_CI[/#{Regexp.escape(REHEARSAL_NAME)}.*?\n\n/m]
    refute_nil rehearsal
    extra_job = "  other:\n    runs-on: ubuntu-latest\n    defaults:\n      run:\n        working-directory: alternate\n    steps:\n#{rehearsal}"
    ci = REAL_CI.sub("  ci-ok:\n", "#{extra_job}  ci-ok:\n").sub("needs: [changes, repo, youtrack, youtrack-windows]", "needs: [changes, repo, youtrack, youtrack-windows, other]")
    success, stderr = verify(CONFIG, {}, ci: ci)
    refute success
    assert_includes stderr, "job other has a GoReleaser step that is not the pinned step"
  end

  def test_rejects_goreleaser_outside_ci_yaml
    success, stderr = verify(CONFIG, { "youtrack-agent-cli/packaging/build.sh" => "goreleaser check --config .goreleaser.yaml\n" })
    refute success
    assert_includes stderr, "packaging/build.sh:1 mentions GoReleaser outside the approved lines"
  end

  def test_every_approved_goreleaser_line_is_used
    real_ci = File.read(File.join(ROOT, ".github/workflows/ci.yaml"), encoding: "UTF-8").lines.map(&:strip)
    source = File.read(VERIFIER, encoding: "UTF-8")
    approved = source[/GORELEASER_LINES = \[\n(.*?)\n\]\.freeze/m, 1]
    refute_nil approved
    approved.scan(/^\s+"(.*)",$/).flatten.each do |line|
      assert_includes real_ci, line.gsub('\\"', '"')
    end
  end

  def test_scans_tools_and_workflow_scripts_for_publication_actions
    [
      "tools/sign-release/internal/other/other.go",
      "tools/sign-release/main.go",
      "tools/sign-release/sign.sh",
      "tools/other/publish.sh",
      ".github/scripts/publish.sh",
    ].each do |script|
      success, stderr = verify(CONFIG, { script => "gh release create v1\n" })
      refute success, script
      assert_includes stderr, "#{script} contains a publication action"
    end
  end

  def test_scans_dot_files_and_dot_directories_under_tools_and_workflow_scripts
    [
      "tools/sign-release/.publish.sh",
      "tools/sign-release/.hidden/run.sh",
      "tools/.hidden/run.sh",
      ".github/scripts/.publish.sh",
      ".github/scripts/.hidden/run.sh",
    ].each do |script|
      success, stderr = verify(CONFIG, { script => "gh release create v1\n" })
      refute success, script
      assert_includes stderr, "#{script} contains a publication action"
    end
  end

  def test_exempts_only_the_listed_files
    listed = ".github/scripts/verify-portable-release-policy_test.rb"
    success, stderr = verify(CONFIG, { listed => "gh release create v1\n" })
    assert success, stderr

    success, stderr = verify(CONFIG, { ".github/scripts/verify-portable-release-policy_test2.rb" => "gh release create v1\n" })
    refute success
    assert_includes stderr, "verify-portable-release-policy_test2.rb contains a publication action"
  end

  def test_every_scan_exemption_is_needed_and_exact
    source = File.read(VERIFIER, encoding: "UTF-8")
    exempt = source[/SCAN_EXEMPT = %w\[\n(.*?)\n\]\.freeze/m, 1]
    refute_nil exempt
    paths = exempt.split
    refute_empty paths
    paths.each do |path|
      refute path.include?("*"), "#{path} must be an exact path"
      assert File.file?(File.join(ROOT, path)), "#{path} is exempt but does not exist"
      # Without its entry the scan must reject the file, or the entry is stale.
      Dir.mktmpdir("portable-release-policy-exempt") do |root|
        FileUtils.mkdir_p(File.join(root, ".github/workflows"))
        File.write(File.join(root, ".github/workflows/ci.yaml"), MINIMAL_CI)
        File.write(File.join(root, ".github/workflows/release.yaml"), RELEASE)
        File.write(File.join(root, ".github/workflows/tap.yaml"), TAP)
        config_path = File.join(root, CONFIG_PATH)
        FileUtils.mkdir_p(File.dirname(config_path))
        File.write(config_path, YAML.dump(CONFIG))
        target = File.join(root, path)
        FileUtils.mkdir_p(File.dirname(target))
        FileUtils.cp(File.join(ROOT, path), target)
        stripped = File.join(root, "verifier.rb")
        File.write(stripped, source.sub("  #{path}\n", ""))
        _stdout, stderr, status = Open3.capture3("ruby", stripped, config_path, root)
        refute status.success?, "#{path} would pass the scan without its exemption"
        assert_includes stderr, path
      end
    end
  end

  def publication_exempt_paths
    source = File.read(VERIFIER, encoding: "UTF-8")
    listed = source[/PUBLICATION_EXEMPT = %w\[\n(.*?)\n\]\.freeze/m, 1]
    refute_nil listed
    listed.split
  end

  # The real repository, with its real config, passes the real checker. CI runs
  # the same command; this keeps the failure in the unit test run.
  def test_the_real_repository_passes
    stdout, stderr, status = Open3.capture3("ruby", VERIFIER, File.join(ROOT, CONFIG_PATH), ROOT)
    assert status.success?, "#{stdout}#{stderr}"
  end

  def test_every_publication_exemption_is_exact_needed_and_publication_only
    source = File.read(VERIFIER, encoding: "UTF-8")
    paths = publication_exempt_paths
    refute_empty paths
    assert_equal paths.uniq, paths
    paths.each do |path|
      refute path.include?("*"), "#{path} must be an exact path"
      assert path.start_with?("tools/sign-release/"), "#{path} is outside tools/sign-release"
      assert File.file?(File.join(ROOT, path)), "#{path} is exempt but does not exist"
      Dir.mktmpdir("portable-release-policy-publication") do |root|
        FileUtils.mkdir_p(File.join(root, ".github/workflows"))
        File.write(File.join(root, ".github/workflows/ci.yaml"), MINIMAL_CI)
        File.write(File.join(root, ".github/workflows/release.yaml"), RELEASE)
        File.write(File.join(root, ".github/workflows/tap.yaml"), TAP)
        config_path = File.join(root, CONFIG_PATH)
        FileUtils.mkdir_p(File.dirname(config_path))
        File.write(config_path, YAML.dump(CONFIG))
        target = File.join(root, path)
        FileUtils.mkdir_p(File.dirname(target))
        FileUtils.cp(File.join(ROOT, path), target)
        # Listed: the real file passes.
        _stdout, stderr, status = Open3.capture3("ruby", VERIFIER, config_path, root)
        assert status.success?, "#{path}: #{stderr}"
        # Not listed: the same file is refused for its publication action, so an
        # entry that is not needed fails here as stale.
        stripped = File.join(root, "verifier.rb")
        File.write(stripped, source.sub("  #{path}\n", ""))
        _stdout, stderr, status = Open3.capture3("ruby", stripped, config_path, root)
        refute status.success?, "#{path} would pass the scan without its exemption"
        assert_includes stderr, "#{path} contains a publication action"
      end
    end
  end

  def test_a_publication_exemption_does_not_lift_the_other_scans
    path = publication_exempt_paths.first
    {
      "brew tap someone/else\n" => "contains a Homebrew or quarantine bypass",
      "xattr -d com.apple.quarantine f\n" => "contains a Homebrew or quarantine bypass",
      "goreleaser check --config .goreleaser.yaml\n" => "mentions GoReleaser outside the approved lines",
    }.each do |content, message|
      success, stderr = verify(CONFIG, { path => "gh release upload v1\n#{content}" })
      refute success, content
      assert_includes stderr, message
      refute_includes stderr, "#{path} contains a publication action"
    end
  end

  def test_a_publication_exemption_covers_only_gh_api_and_release
    path = publication_exempt_paths.first
    [
      "goreleaser release --clean\n",
      "uses: softprops/action-gh-release@v2\n",
      "uses: actions/upload-artifact@v4\n",
    ].each do |content|
      success, stderr = verify(CONFIG, { path => "gh release upload v1\n#{content}" })
      refute success, content
      assert_includes stderr, "#{path} contains a publication action"
    end
  end

  def test_an_unlisted_file_under_sign_release_naming_gh_release_is_still_refused
    paths = publication_exempt_paths
    [
      "tools/sign-release/internal/release/new.go",
      "tools/sign-release/internal/release/finish.go.orig",
      "tools/sign-release/internal/release/sub/finish.go",
      "tools/sign-release/internal/app/app.go",
      "tools/sign-release/main.go",
      "tools/sign-release/RUNBOOK.md",
    ].each do |script|
      refute_includes paths, script
      ["gh release upload v1\n", "gh api -X PATCH repos/o/r/releases/1\n"].each do |content|
        success, stderr = verify(CONFIG, { script => content })
        refute success, script
        assert_includes stderr, "#{script} contains a publication action"
      end
    end
  end

  def test_rejects_a_release_workflow_that_restores_the_go_cache
    changed = RELEASE.gsub("cache: false", "cache: true")
    refute_equal RELEASE, changed
    success, stderr = verify(CONFIG, {}, release: changed)
    refute success
    assert_includes stderr, "must equal the approved publisher"
  end

  def test_rejects_a_release_draft_that_does_not_recheck_the_tag
    changed = RELEASE.sub("no longer resolves to", "still resolves to")
    refute_equal RELEASE, changed
    success, stderr = verify(CONFIG, {}, release: changed)
    refute success
    assert_includes stderr, "must equal the approved publisher"
  end

  def test_rejects_a_checkout_that_persists_credentials_in_any_workflow
    bare = "uses: actions/checkout@#{'a' * 40}"
    kept = "uses: actions/checkout@#{'a' * 40}\n        with:\n          persist-credentials: true"
    [bare, kept].each do |step|
      success, stderr = verify(CONFIG, { ".github/workflows/other.yaml" => workflow_using(step) })
      refute success, step
      assert_includes stderr, "without persist-credentials: false"
    end
    success, stderr = verify(CONFIG, {}, release: RELEASE.sub("persist-credentials: false", "persist-credentials: true"))
    refute success
    assert_includes stderr, "without persist-credentials: false"
  end

  def test_rejects_a_checkout_of_other_code_in_any_workflow
    checkout = "        with:\n          persist-credentials: false\n"
    youtrack_checkout = REAL_CI.index(checkout, REAL_CI.index("  youtrack:\n"))
    refute_nil youtrack_checkout
    %w[repository path ref].each do |input|
      line = "          #{input}: alternate\n"
      ci = REAL_CI.dup.insert(youtrack_checkout + checkout.length, line)
      success, stderr = verify(CONFIG, {}, ci: ci)
      refute success, input
      assert_includes stderr, "ci.yaml has an actions/checkout step with unapproved inputs: #{input}"
      success, stderr = verify(CONFIG, {}, release: RELEASE.sub("          persist-credentials: false\n", "          persist-credentials: false\n#{line}"))
      refute success, input
      assert_includes stderr, "release.yaml has an actions/checkout step with unapproved inputs: #{input}"
    end
  end

  def test_rejects_continue_on_error_at_any_depth
    job_level = MINIMAL_CI.sub("  changes:\n", "  changes:\n    continue-on-error: true\n")
    step_level = MINIMAL_CI.sub('- run: "true"', "- run: \"true\"\n        continue-on-error: true")
    [job_level, step_level].each do |ci|
      refute_equal MINIMAL_CI, ci
      success, stderr = verify(CONFIG, {}, ci: ci)
      refute success
      assert_includes stderr, "must not use continue-on-error"
    end
  end

  def test_rejects_a_workflow_at_the_reserved_tap_yml_path
    success, stderr = verify(CONFIG, { ".github/workflows/tap.yml" => workflow_using("run: true") })
    refute success
    assert_includes stderr, ".github/workflows/tap.yml is reserved"
  end

  def test_rejects_a_missing_tap_workflow
    success, stderr = verify(CONFIG, {}, tap: nil)
    refute success
    assert_includes stderr, "missing publishing workflow .github/workflows/tap.yaml"
  end

  def test_rejects_a_tap_workflow_that_differs_from_the_pinned_shape
    success, stderr = verify(CONFIG, {}, tap: TAP.sub("    environment: tap\n", ""))
    refute success
    assert_includes stderr, ".github/workflows/tap.yaml must equal the approved publisher"
  end

  def refuses_tap_change(label, from, to)
    assert_includes TAP, from, label
    changed = TAP.sub(from, to)
    refute_equal TAP, changed, label
    success, stderr = verify(CONFIG, {}, tap: changed)
    refute success, label
    assert_includes stderr, ".github/workflows/tap.yaml must equal the approved publisher", label
  end

  def test_rejects_a_tap_tag_check_that_accepts_the_core_module
    refuses_tap_change("job if", "startsWith(github.event.release.tag_name, 'youtrack-agent-cli/v')",
                       "startsWith(github.event.release.tag_name, 'youtrack-agent-cli/v') || startsWith(github.event.release.tag_name, 'core/v')")
    refuses_tap_change("job if replaced", "startsWith(github.event.release.tag_name, 'youtrack-agent-cli/v')",
                       "startsWith(github.event.release.tag_name, 'core/v')")
    refuses_tap_change("tag regex", %q(grep -Eq "^${prefix}0\.[0-9]+\.[0-9]+\$"),
                       %q(grep -Eq "^(core/v|${prefix})0\.[0-9]+\.[0-9]+\$"))
    refuses_tap_change("prefix source", %q(prefix="$(jq -er --arg cli "${cli}" '.clis[$cli].tag_prefix' "${config}")"),
                       %q(prefix="core/v"))
  end

  def test_rejects_the_tap_secret_or_environment_in_the_verify_job
    refuses_tap_change("secret in verify env", "      GH_TOKEN: ${{ github.token }}
",
                       "      GH_TOKEN: ${{ github.token }}
      TAP_TOKEN: ${{ secrets.TAP_TOKEN }}
")
    refuses_tap_change("secret replaces the verify token", "      GH_TOKEN: ${{ github.token }}
",
                       "      GH_TOKEN: ${{ secrets.TAP_TOKEN }}
")
    refuses_tap_change("environment in verify", "    runs-on: macos-15\n", "    runs-on: macos-15\n    environment: tap\n")
    refuses_tap_change("secret in a verify step", "          set -euo pipefail\n          config=tools/sign-release/config.json\n          cli=youtrack-agent-cli\n          repository=",
                       "          set -euo pipefail\n          export T=${{ secrets.TAP_TOKEN }}\n          config=tools/sign-release/config.json\n          cli=youtrack-agent-cli\n          repository=")
  end

  def test_rejects_the_tap_secret_in_the_pr_job_env_instead_of_one_step
    refuses_tap_change("secret in the pr job env", "      FORMULA: ${{ needs.verify.outputs.formula }}\n",
                       "      GH_TOKEN: ${{ secrets.TAP_TOKEN }}\n      FORMULA: ${{ needs.verify.outputs.formula }}\n")
    refuses_tap_change("secret in the download step", "          name: tap-formula\n          path: formula\n",
                       "          name: tap-formula\n          path: formula\n          token: ${{ secrets.TAP_TOKEN }}\n")
  end

  def test_rejects_a_weakened_release_or_signature_check_in_the_tap_workflow
    refuses_tap_change("release not required to be immutable", "          test \"$(jq -r '.immutable' <<<\"${release}\")\" = true\n", "")
    refuses_tap_change("bare codesign", "/usr/bin/codesign -dvv", "codesign -dvv")
    refuses_tap_change("bare codesign verify", "/usr/bin/codesign --verify", "codesign --verify")
    refuses_tap_change("blank timestamp accepted", "'^Timestamp=[^[:space:]]'", "'^Timestamp=.'")
    refuses_tap_change("formula blob read from a moving ref", "?ref=${base}", "?ref=main")
  end

  def test_rejects_id_token_or_attestation_permissions_anywhere_in_the_tap_workflow
    top = "permissions:\n  contents: read\n\nconcurrency:"
    verify_job = "    timeout-minutes: 30\n    permissions:\n      contents: read\n      attestations: read\n"
    pr_job = "    environment: tap\n    permissions:\n      contents: read\n"
    { top => "top", verify_job => "verify", pr_job => "pr" }.each do |from, where|
      %w[id-token attestations].each do |permission|
        next if where == "verify" && permission == "attestations"

        refuses_tap_change("#{permission} on #{where}", from, from.sub("contents: read\n", "contents: read\n#{'  ' * (from.start_with?('permissions') ? 1 : 3)}#{permission}: write\n"))
      end
    end
    # verify may only read attestations: gh attestation verify needs it, and writing them stays refused.
    refuses_tap_change("attestations write on verify", verify_job,
                       verify_job.sub("attestations: read\n", "attestations: write\n"))
    refuses_tap_change("attestations read dropped on verify", verify_job,
                       verify_job.sub("      attestations: read\n", ""))
    refuses_tap_change("attestation action", "      - name: Upload the formula\n",
                       "      - name: Attest\n        uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8\n        with:\n          subject-path: formula-out/\n\n      - name: Upload the formula\n")
  end

  def test_rejects_an_unpinned_or_unapproved_action_in_the_tap_workflow
    checkout = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
    refuses_tap_change("tag instead of sha", checkout, "actions/checkout@v7")
    refuses_tap_change("branch instead of sha", checkout, "actions/checkout@main")
    refuses_tap_change("no revision", checkout, "actions/checkout")
    refuses_tap_change("short sha", checkout, "actions/checkout@3d3c42e")
    refuses_tap_change("other sha", checkout, "actions/checkout@#{'c' * 40}")
    refuses_tap_change("unapproved action", checkout, "actions/cache@#{'c' * 40}")
    refuses_tap_change("upload-artifact unpinned", "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", "actions/upload-artifact@v7")
    refuses_tap_change("download-artifact unpinned", "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", "actions/download-artifact@v8")
  end

  def test_rejects_a_checkout_that_persists_credentials_in_the_tap_workflow
    success, stderr = verify(CONFIG, {}, tap: TAP.sub("persist-credentials: false", "persist-credentials: true"))
    refute success
    assert_includes stderr, "tap.yaml has an actions/checkout step without persist-credentials: false"
  end

  def test_rejects_a_deployment_environment_outside_the_tap_publisher
    changed = MINIMAL_CI.sub("  ci-ok:\n", "  deploy:\n    environment: tap\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"true\"\n  ci-ok:\n").sub("needs: [changes]", "needs: [changes, deploy]")
    refute_equal MINIMAL_CI, changed
    success, stderr = verify(CONFIG, {}, ci: changed)
    refute success
    assert_includes stderr, "uses a deployment environment"
  end

  def test_refuses_formula_text_outside_the_template
    formula = "class YoutrackAgentCli < Formula\nend\n"
    template = "youtrack-agent-cli/packaging/homebrew/youtrack-agent-cli.rb.tmpl"
    success, stderr = verify(CONFIG, { template => formula })
    assert success, stderr
    ["youtrack-agent-cli/packaging/homebrew/other.rb.tmpl", ".github/scripts/formula.rb"].each do |path|
      success, stderr = verify(CONFIG, { path => formula })
      refute success, path
      assert_includes stderr, "#{path} contains formula text outside #{template}"
    end
  end

  def test_refuses_a_cask_or_formula_directory_file_of_any_content
    ["Casks/youtrack-agent-cli.rb", "Cask/youtrack-agent-cli.rb", "youtrack-agent-cli/Casks/x.rb", "Formula/x.rb"].each do |path|
      success, stderr = verify(CONFIG, { path => "# not a class\n" })
      refute success, path
      assert_includes stderr, "Homebrew Formula/Cask is forbidden: #{path}"
    end
  end

  def test_refuses_formula_text_in_a_second_copy_anywhere_in_the_scan_surface
    formula = "module X\n  class YoutrackAgentCli < Formula\n  end\nend\n"
    template = "youtrack-agent-cli/packaging/homebrew/youtrack-agent-cli.rb.tmpl"
    [
      "youtrack-agent-cli/packaging/homebrew/youtrack-agent-cli.rb",
      "youtrack-agent-cli/packaging/homebrew/sub/youtrack-agent-cli.rb.tmpl",
      "tools/sign-release/formula.rb.tmpl",
      "packaging/formula.rb",
      ".github/workflows/formula.txt",
    ].each do |path|
      success, stderr = verify(CONFIG, { path => formula })
      refute success, path
      assert_includes stderr, "#{path} contains formula text outside #{template}"
    end
  end

  def test_release_config_selects_only_portable_readonly_build
    build = CONFIG.fetch("builds").fetch(0)
    assert_equal ["portable_readonly"], build.fetch("tags")
    assert_equal ["CGO_ENABLED=0"], build.fetch("env")
    assert_equal ["linux"], build.fetch("goos")
    assert_equal %w[amd64 arm64], build.fetch("goarch")
    assert_equal ["tar.gz"], CONFIG.fetch("archives").fetch(0).fetch("formats")
    refute CONFIG.key?("homebrew")
    refute CONFIG.key?("homebrew_casks")
  end

  def test_rejects_a_nonportable_build_tag
    changed = Marshal.load(Marshal.dump(CONFIG))
    changed.fetch("builds").fetch(0)["tags"] = ["ordinary"]
    success, stderr = verify(changed)
    refute success
    assert_includes stderr, "invalid tags"
  end

  def test_rejects_cgo_or_windows_portable_build
    changed = Marshal.load(Marshal.dump(CONFIG))
    changed.fetch("builds").fetch(0)["env"] = ["CGO_ENABLED=1"]
    changed.fetch("builds").fetch(0)["goos"] << "windows"
    success, stderr = verify(changed)
    refute success
    assert_includes stderr, "invalid env"
    assert_includes stderr, "invalid goos"
  end

  def test_rejects_the_old_ldflags_prefix
    changed = Marshal.load(Marshal.dump(CONFIG))
    changed.fetch("builds").fetch(0)["ldflags"] = changed.fetch("builds").fetch(0).fetch("ldflags").map { |flag| flag.sub("agent-clis/", "") }
    success, stderr = verify(changed)
    refute success
    assert_includes stderr, "invalid provenance ldflags"
  end

  def test_rejects_release_config_hooks_or_extra_archive_files
    changed = Marshal.load(Marshal.dump(CONFIG))
    changed["before"] = { "hooks" => ["curl https://example.invalid"] }
    changed.fetch("archives").fetch(0)["files"] = ["private/*"]
    success, stderr = verify(changed)
    refute success
    assert_includes stderr, "unapproved top-level section"
    assert_includes stderr, "must publish only portable read-only tar.gz archives"
  end

  def test_rejects_an_archive_that_falls_back_to_default_files
    changed = Marshal.load(Marshal.dump(CONFIG))
    changed.fetch("archives").fetch(0).delete("files")
    success, stderr = verify(changed)
    refute success
    assert_includes stderr, "must publish only portable read-only tar.gz archives"
  end

  def test_rejects_enabled_release_or_checksum_settings
    changed = Marshal.load(Marshal.dump(CONFIG))
    changed["release"] = { "github" => { "owner" => "abigotado", "name" => "agent-clis" } }
    changed.fetch("checksum")["algorithm"] = "sha512"
    success, stderr = verify(changed)
    refute success
    assert_includes stderr, "leave publication to the release workflow"
    assert_includes stderr, "only the approved checksum"
  end

  def test_rejects_a_changed_snapshot_version
    changed = Marshal.load(Marshal.dump(CONFIG))
    changed["snapshot"] = { "version_template" => "{{ .Tag }}" }
    success, stderr = verify(changed)
    refute success
    assert_includes stderr, "version from CLI_VERSION"
  end

  def test_rejects_homebrew_and_quarantine_workarounds
    ["Formula/youtrack-agent-cli.rb", "youtrack-agent-cli/Formula/youtrack-agent-cli.rb"].each do |formula|
      success, stderr = verify(CONFIG, { formula => "class YoutrackAgentCli < Formula; end\n" })
      refute success, formula
      assert_includes stderr, "Homebrew Formula/Cask"
    end

    ["packaging/install.sh", "youtrack-agent-cli/packaging/homebrew/x.sh", "youtrack-agent-cli/scripts/deep/x.sh"].each do |script|
      success, stderr = verify(CONFIG, { script => "xattr -dr com.apple.quarantine binary\n" })
      refute success, script
      assert_includes stderr, "quarantine bypass"
    end
  end

  def test_rejects_unrelated_publisher
    workflow = <<~YAML
      name: upload
      on:
        push:
          tags: ["v*"]
      permissions:
        contents: write
      jobs:
        publish:
          runs-on: ubuntu-latest
          steps:
            - run: gh release create v0.1.0
    YAML
    success, stderr = verify(CONFIG, { ".github/workflows/other.yaml" => workflow })
    refute success
    assert_includes stderr, "must set read-only permissions"
    assert_includes stderr, "publication action"
  end

  def test_rejects_unpinned_or_unapproved_actions
    success, stderr = verify(CONFIG, { ".github/workflows/other.yaml" => workflow_using("uses: actions/checkout@v7") })
    refute success
    assert_includes stderr, "unpinned action"

    success, stderr = verify(CONFIG, { ".github/workflows/other.yaml" => workflow_using("uses: actions/upload-artifact@#{'a' * 40}") })
    refute success
    assert_includes stderr, "unapproved action"
  end

  def test_rejects_secrets_outside_the_publisher
    success, stderr = verify(CONFIG, { ".github/workflows/ci.yaml" => workflow_using("run: echo ${{ secrets.TOKEN }}") })
    refute success
    assert_includes stderr, "forbidden secrets context"
  end

  def test_release_workflow_is_prefixed_tag_only_and_scoped
    workflow = YAML.safe_load(RELEASE, permitted_classes: [], aliases: false)
    assert_equal({ "contents" => "read" }, workflow.fetch("permissions"))
    assert_equal({ "push" => { "tags" => ["youtrack-agent-cli/v0.*"] } }, workflow.fetch(true))
    assert_equal "verify", workflow.fetch("jobs").fetch("build").fetch("needs")
    assert_equal %w[verify build build-darwin attest], workflow.fetch("jobs").fetch("draft").fetch("needs")
    assert_equal({ "contents" => "write" }, workflow.fetch("jobs").fetch("draft").fetch("permissions"))
    refute workflow.fetch("jobs").fetch("build").key?("permissions")
    assert_equal 3, RELEASE.scan("persist-credentials: false").length
    refute_match(/homebrew|xattr|secrets\./i, RELEASE)
    assert_includes RELEASE, "-tags portable_readonly"
    assert_includes RELEASE, "--draft --verify-tag"
  end

  def test_rejects_a_root_tag_trigger
    changed = RELEASE.sub('"youtrack-agent-cli/v0.*"', '"v0.*"')
    refute_equal RELEASE, changed
    success, stderr = verify(CONFIG, {}, release: changed)
    refute success
    assert_includes stderr, "must equal the approved publisher"
  end

  def test_rejects_a_second_upload_path_in_release_workflow
    changed = "#{RELEASE}      - run: curl -T artifact https://example.invalid\n"
    success, stderr = verify(CONFIG, {}, release: changed)
    refute success
    assert_includes stderr, "must equal the approved publisher"
  end

  def test_rejects_publishing_the_draft
    changed = RELEASE.sub("--draft --verify-tag", "--verify-tag")
    refute_equal RELEASE, changed
    success, stderr = verify(CONFIG, {}, release: changed)
    refute success
    assert_includes stderr, "must equal the approved publisher"
  end

  def test_rejects_removing_operator_write_dependency_guard
    changed = RELEASE.sub("approval|auth|application|intent|journal|mutation|oauth|oauthrecovery|operatorwrite|writepolicy|youtrack", "auth|application|journal|mutation|oauth|oauthrecovery|youtrack")
    refute_equal RELEASE, changed
    success, stderr = verify(CONFIG, {}, release: changed)
    refute success
    assert_includes stderr, "must equal the approved publisher"
  end

  def test_rejects_weakening_the_portable_boundary_check
    [
      ["^net/http(/|$)|", ""],
      ["youtrack)(/|$)|", "youtrack)$|"],
      ["|^github\\.com/abigotado/agent-clis/core(/|$)", ""],
      ["|^github\\.com/godbus/", ""],
    ].each do |from, to|
      changed = RELEASE.sub(from, to)
      refute_equal RELEASE, changed, from
      success, stderr = verify(CONFIG, {}, release: changed)
      refute success, from
      assert_includes stderr, "must equal the approved publisher"
    end
  end

  def test_boundary_pattern_catches_subpackages_and_net_http
    pattern = RELEASE[/grep -E '([^']+)'/, 1]
    refute_nil pattern
    regexp = Regexp.new(pattern)
    %w[
      net/http net/http/httputil net/http/internal/ascii
      github.com/abigotado/agent-clis/youtrack-agent-cli/internal/youtrack
      github.com/abigotado/agent-clis/youtrack-agent-cli/internal/youtrack/sub
      github.com/abigotado/agent-clis/youtrack-agent-cli/internal/oauth
      github.com/abigotado/agent-clis/core github.com/abigotado/agent-clis/core/secretstore
      github.com/godbus/dbus/v5
    ].each { |package| assert_match regexp, package }
    %w[net net/url github.com/abigotado/agent-clis/youtrack-agent-cli/internal/profile
       github.com/abigotado/agent-clis/youtrack-agent-cli/internal/youtrackish
       github.com/abigotado/agent-clis/coreish].each { |package| refute_match regexp, package }
  end

  def test_rejects_a_goreleaser_mention_in_job_level_keys
    [
      ["    name: youtrack-agent-cli (${{ matrix.os }})\n", "    name: youtrack-agent-cli (${{ matrix.os }})\n    env:\n      TOOL: goreleaser\n"],
      ["    runs-on: ${{ matrix.os }}\n    defaults:\n", "    runs-on: ${{ matrix.os }}\n    container: goreleaser/goreleaser\n    defaults:\n"],
    ].each do |from, to|
      changed = REAL_CI.sub(from, to)
      refute_equal REAL_CI, changed
      success, stderr = verify(CONFIG, {}, ci: changed)
      refute success
      assert_includes stderr, "job youtrack mentions GoReleaser outside its steps"
    end
  end

  def test_rejects_the_rehearsal_directory_split_between_defaults_and_step
    split = REAL_CI.sub("    defaults:\n      run:\n        working-directory: youtrack-agent-cli\n", "")
      .sub(REHEARSAL_NAME, "#{REHEARSAL_NAME}        working-directory: youtrack-agent-cli\n")
    refute_equal REAL_CI, split
    success, stderr = verify(CONFIG, {}, ci: split)
    refute success
    assert_match(/not the pinned step|must keep defaults/, stderr)
  end

  def refuses_release_change(from, to)
    changed = RELEASE.sub(from, to)
    refute_equal RELEASE, changed
    success, stderr = verify(CONFIG, {}, release: changed)
    refute success
    assert_includes stderr, "must equal the approved publisher"
  end

  def test_rejects_id_token_write_on_the_unsigned_darwin_build_job
    refuses_release_change("    runs-on: macos-15\n    timeout-minutes: 45\n    permissions:\n      contents: read\n",
                           "    runs-on: macos-15\n    timeout-minutes: 45\n    permissions:\n      contents: read\n      id-token: write\n")
  end

  def test_rejects_a_floating_macos_runner_for_the_darwin_build
    refuses_release_change("runs-on: macos-15", "runs-on: macos-latest")
  end

  def test_rejects_an_attest_step_that_is_not_the_pinned_revision
    pinned = "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"
    ["actions/attest-build-provenance@v4", "actions/attest-build-provenance@#{'b' * 40}"].each do |replacement|
      refuses_release_change(pinned, replacement)
    end
  end

  def test_rejects_widening_the_attest_job_permissions
    refuses_release_change("      contents: read\n      id-token: write\n", "      contents: write\n      id-token: write\n")
    refuses_release_change("      attestations: write\n", "      attestations: write\n      actions: write\n")
  end

  def test_rejects_mach_o_streams_in_the_public_draft
    refuses_release_change("            artifacts/checksums-darwin.txt \\\n",
                           "            artifacts/checksums-darwin.txt \\\n            \"artifacts/youtrack-agent-cli_${CLI_VERSION}_darwin_amd64.machostream\" \\\n")
    refuses_release_change("      - name: Verify the exact files and checksums\n        working-directory: artifacts\n",
                           "      - name: Download the Mach-O streams\n        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n        with:\n          name: darwin-machostreams\n          path: artifacts\n\n      - name: Verify the exact files and checksums\n        working-directory: artifacts\n")
  end

  def test_rejects_oidc_permissions_and_secrets_in_ci_jobs
    [
      ["    runs-on: ubuntu-latest\n    steps:\n      - name: Git Checkout\n",
       "    runs-on: ubuntu-latest\n    permissions:\n      id-token: write\n    steps:\n      - name: Git Checkout\n",
       "has nested workflow permissions"],
      ["    name: Repository layout, workflows, and harness\n",
       "    name: Repository layout, workflows, and harness\n    env:\n      TOKEN: ${{ secrets.SIGNING_KEY }}\n",
       "forbidden secrets context"],
    ].each do |from, to, message|
      changed = REAL_CI.sub(from, to)
      refute_equal REAL_CI, changed
      success, stderr = verify(CONFIG, {}, ci: changed)
      refute success, message
      assert_includes stderr, message
    end
  end

  def test_rejects_id_token_at_the_top_level_of_ci
    changed = REAL_CI.sub("permissions:\n  contents: read\n", "permissions:\n  contents: read\n  id-token: write\n")
    refute_equal REAL_CI, changed
    success, stderr = verify(CONFIG, {}, ci: changed)
    refute success
    assert_includes stderr, "must set read-only permissions"
  end
end
