#!/usr/bin/env ruby

require "fileutils"
require "minitest/autorun"
require "open3"
require "tmpdir"

class CiChangesTest < Minitest::Test
  SCRIPT = File.join(__dir__, "ci-changes.sh")
  CLIS = '["confluence-cli","trello-cli","youtrack-agent-cli"]'.freeze
  OUTPUT_KEYS = %w[youtrack confluence trello core tools clis all].freeze
  ALL = { "youtrack" => "false", "confluence" => "false", "trello" => "false", "core" => "false", "tools" => "false", "clis" => CLIS, "all" => "true" }.freeze
  YOUTRACK_ONLY = { "youtrack" => "true", "confluence" => "false", "trello" => "false", "core" => "false", "tools" => "false", "clis" => CLIS, "all" => "false" }.freeze
  CONFLUENCE_ONLY = { "youtrack" => "false", "confluence" => "true", "trello" => "false", "core" => "false", "tools" => "false", "clis" => CLIS, "all" => "false" }.freeze
  YOUTRACK_AND_CONFLUENCE = { "youtrack" => "true", "confluence" => "true", "trello" => "false", "core" => "false", "tools" => "false", "clis" => CLIS, "all" => "false" }.freeze
  TRELLO_ONLY = { "youtrack" => "false", "confluence" => "false", "trello" => "true", "core" => "false", "tools" => "false", "clis" => CLIS, "all" => "false" }.freeze
  YOUTRACK_AND_TRELLO = { "youtrack" => "true", "confluence" => "false", "trello" => "true", "core" => "false", "tools" => "false", "clis" => CLIS, "all" => "false" }.freeze
  CORE_ONLY = { "youtrack" => "false", "confluence" => "false", "trello" => "false", "core" => "true", "tools" => "false", "clis" => CLIS, "all" => "false" }.freeze
  CORE_AND_YOUTRACK = { "youtrack" => "true", "confluence" => "false", "trello" => "false", "core" => "true", "tools" => "false", "clis" => CLIS, "all" => "false" }.freeze
  TOOLS_ONLY = { "youtrack" => "false", "confluence" => "false", "trello" => "false", "core" => "false", "tools" => "true", "clis" => CLIS, "all" => "false" }.freeze
  TOOLS_AND_YOUTRACK = { "youtrack" => "true", "confluence" => "false", "trello" => "false", "core" => "false", "tools" => "true", "clis" => CLIS, "all" => "false" }.freeze

  def git(repo, *args)
    stdout, stderr, status = Open3.capture3("git", "-C", repo, *args)
    assert status.success?, "git #{args.join(' ')}: #{stderr}"
    stdout.strip
  end

  def write(repo, relative, content = "content\n")
    target = File.join(repo, relative)
    FileUtils.mkdir_p(File.dirname(target))
    File.write(target, content)
  end

  # Builds a repository with a base commit, applies the change, commits it, and
  # runs the script against that range.
  def select(event: "pull_request", base: :base, head: :head)
    Dir.mktmpdir("ci-changes") do |dir|
      repo = File.join(dir, "repo")
      FileUtils.mkdir_p(repo)
      git(repo, "init", "-q", "-b", "main")
      git(repo, "config", "user.email", "test@example.invalid")
      git(repo, "config", "user.name", "test")
      write(repo, "confluence-cli/go.mod", "module example\n")
      write(repo, "core/go.mod", "module example\n")
      write(repo, "tools/sign-release/go.mod", "module example\n")
      write(repo, "trello-cli/go.mod", "module example\n")
      write(repo, "youtrack-agent-cli/go.mod", "module example\n")
      write(repo, "top.txt")
      git(repo, "add", "-A")
      git(repo, "commit", "-q", "-m", "base")
      base_sha = git(repo, "rev-parse", "HEAD")
      yield repo
      git(repo, "add", "-A")
      git(repo, "commit", "-q", "--allow-empty", "-m", "head")
      head_sha = git(repo, "rev-parse", "HEAD")

      output = File.join(dir, "output")
      env = {
        "EVENT_NAME" => event,
        "BASE_SHA" => base == :base ? base_sha : (base.respond_to?(:call) ? base.call : base),
        "HEAD_SHA" => head == :head ? head_sha : head,
        "GITHUB_OUTPUT" => output,
      }
      combined, status = Open3.capture2e(env, SCRIPT, chdir: repo)
      lines = File.exist?(output) ? File.readlines(output, chomp: true) : nil
      if lines
        keys = lines.map { |line| line.split("=", 2).first }
        raise "output keys not written exactly once, in order: #{keys.inspect}" unless keys == OUTPUT_KEYS
      end
      pairs = lines&.to_h { |line| line.split("=", 2) }
      [status.success?, pairs, combined]
    end
  end

  def test_only_cli_paths_select_only_that_cli
    success, pairs, stderr = select { |repo| write(repo, "youtrack-agent-cli/internal/a.go") }
    assert success, stderr
    assert_equal YOUTRACK_ONLY, pairs
  end

  def test_only_confluence_paths_select_only_confluence
    success, pairs, stderr = select { |repo| write(repo, "confluence-cli/internal/a.go") }
    assert success, stderr
    assert_equal CONFLUENCE_ONLY, pairs
  end

  def test_confluence_and_youtrack_paths_select_both_without_everything
    success, pairs, stderr = select do |repo|
      write(repo, "confluence-cli/internal/a.go")
      write(repo, "youtrack-agent-cli/internal/a.go")
    end
    assert success, stderr
    assert_equal YOUTRACK_AND_CONFLUENCE, pairs
  end

  # The shared path sorts after confluence-cli/, so the flag is already set when
  # everything is selected and has to be reset.
  def test_a_confluence_path_followed_by_a_shared_path_selects_everything
    success, pairs, stderr = select do |repo|
      write(repo, "confluence-cli/internal/a.go")
      write(repo, "tools/x")
    end
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_a_rename_into_the_confluence_directory_selects_everything
    success, pairs, stderr = select { |repo| git(repo, "mv", "top.txt", "confluence-cli/top.txt") }
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_only_trello_paths_select_only_trello
    success, pairs, stderr = select { |repo| write(repo, "trello-cli/internal/a.go") }
    assert success, stderr
    assert_equal TRELLO_ONLY, pairs
  end

  def test_trello_and_youtrack_paths_select_both_without_everything
    success, pairs, stderr = select do |repo|
      write(repo, "trello-cli/internal/a.go")
      write(repo, "youtrack-agent-cli/internal/a.go")
    end
    assert success, stderr
    assert_equal YOUTRACK_AND_TRELLO, pairs
  end

  # The shared path sorts after trello-cli/, so the flag is already set when
  # everything is selected and has to be reset.
  def test_a_trello_path_followed_by_a_shared_path_selects_everything
    success, pairs, stderr = select do |repo|
      write(repo, "trello-cli/internal/a.go")
      write(repo, "unknown/x")
    end
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_a_rename_into_the_trello_directory_selects_everything
    success, pairs, stderr = select { |repo| git(repo, "mv", "top.txt", "trello-cli/top.txt") }
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_only_core_paths_select_only_core
    success, pairs, stderr = select { |repo| write(repo, "core/secretstore/a.go") }
    assert success, stderr
    assert_equal CORE_ONLY, pairs
  end

  def test_only_sign_release_paths_select_only_the_tools_job
    success, pairs, stderr = select { |repo| write(repo, "tools/sign-release/internal/a.go") }
    assert success, stderr
    assert_equal TOOLS_ONLY, pairs
  end

  def test_sign_release_and_cli_paths_select_both_without_everything
    success, pairs, stderr = select do |repo|
      write(repo, "tools/sign-release/main.go")
      write(repo, "youtrack-agent-cli/internal/a.go")
    end
    assert success, stderr
    assert_equal TOOLS_AND_YOUTRACK, pairs
  end

  def test_the_tools_module_never_joins_the_cli_list
    success, pairs, stderr = select { |repo| write(repo, "tools/sign-release/main.go") }
    assert success, stderr
    assert_equal CLIS, pairs.fetch("clis")
  end

  def test_a_rename_into_the_tools_directory_selects_everything
    success, pairs, stderr = select { |repo| git(repo, "mv", "top.txt", "tools/sign-release/top.txt") }
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_core_and_cli_paths_select_both_without_everything
    success, pairs, stderr = select do |repo|
      write(repo, "core/secretstore/a.go")
      write(repo, "youtrack-agent-cli/internal/a.go")
    end
    assert success, stderr
    assert_equal CORE_AND_YOUTRACK, pairs
  end

  def test_a_core_path_with_a_shared_path_selects_everything
    success, pairs, stderr = select do |repo|
      write(repo, "core/secretstore/a.go")
      write(repo, ".github/workflows/x.yaml")
    end
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_a_rename_into_the_core_directory_selects_everything
    success, pairs, stderr = select { |repo| git(repo, "mv", "top.txt", "core/top.txt") }
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_output_is_written_once_with_every_key_in_order
    Dir.mktmpdir("ci-changes-keys") do |dir|
      repo = File.join(dir, "repo")
      FileUtils.mkdir_p(repo)
      git(repo, "init", "-q", "-b", "main")
      git(repo, "config", "user.email", "test@example.invalid")
      git(repo, "config", "user.name", "test")
      write(repo, "confluence-cli/go.mod", "module example\n")
      write(repo, "core/go.mod", "module example\n")
      write(repo, "tools/sign-release/go.mod", "module example\n")
      write(repo, "trello-cli/go.mod", "module example\n")
      write(repo, "youtrack-agent-cli/go.mod", "module example\n")
      git(repo, "add", "-A")
      git(repo, "commit", "-q", "-m", "base")
      output = File.join(dir, "output")
      _, status = Open3.capture2e({ "EVENT_NAME" => "push", "GITHUB_OUTPUT" => output }, SCRIPT, chdir: repo)
      assert status.success?
      assert_equal OUTPUT_KEYS, File.readlines(output, chomp: true).map { |line| line.split("=", 2).first }
    end
  end

  def test_shared_paths_select_everything
    [".agents/rules/x.md", ".github/workflows/x.yaml", ".githooks/pre-push", "tools/x", "tools/other/main.go", "README.md", "unknown/x"].each do |path|
      success, pairs, stderr = select { |repo| write(repo, path) }
      assert success, stderr
      assert_equal ALL, pairs, path
    end
  end

  def test_a_cli_path_with_a_shared_path_selects_everything
    success, pairs, stderr = select do |repo|
      write(repo, "youtrack-agent-cli/internal/a.go")
      write(repo, ".agents/rules/x.md")
    end
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_a_rename_into_the_cli_directory_selects_everything
    success, pairs, stderr = select { |repo| git(repo, "mv", "top.txt", "youtrack-agent-cli/top.txt") }
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_a_push_selects_everything
    success, pairs, stderr = select(event: "push") { |repo| write(repo, "youtrack-agent-cli/internal/a.go") }
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_an_unusable_base_selects_everything
    ["", "0" * 40, "1" * 40].each do |base|
      success, pairs, stderr = select(base: base) { |repo| write(repo, "youtrack-agent-cli/internal/a.go") }
      assert success, stderr
      assert_equal ALL, pairs, base
    end
  end

  def test_an_unusable_head_selects_everything
    ["", "0" * 40, "1" * 40].each do |head|
      success, pairs, stderr = select(head: head) { |repo| write(repo, "youtrack-agent-cli/internal/a.go") }
      assert success, stderr
      assert_equal ALL, pairs, head
    end
  end

  def test_a_base_from_unrelated_history_selects_everything
    orphan = nil
    success, pairs, stderr = select(base: -> { orphan }) do |repo|
      write(repo, "youtrack-agent-cli/internal/a.go")
      git(repo, "add", "-A")
      git(repo, "commit", "-q", "-m", "change")
      git(repo, "checkout", "-q", "--orphan", "unrelated")
      git(repo, "rm", "-rq", "--cached", ".")
      write(repo, "other.txt")
      git(repo, "add", "other.txt")
      git(repo, "commit", "-q", "-m", "orphan")
      orphan = git(repo, "rev-parse", "HEAD")
      git(repo, "checkout", "-q", "-f", "main")
    end
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_an_empty_diff_selects_everything
    success, pairs, stderr = select { |_repo| nil }
    assert success, stderr
    assert_equal ALL, pairs
  end

  def test_an_unregistered_module_fails
    ["go.mod", "foo/go.mod"].each do |path|
      success, pairs, stderr = select { |repo| write(repo, path, "module example\n") }
      refute success, path
      assert_nil pairs
      assert_includes stderr, "registered list"
    end
  end
end
