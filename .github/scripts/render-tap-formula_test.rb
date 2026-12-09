#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "json"
require "minitest/autorun"
require "open3"
require "stringio"
require "tmpdir"
require_relative "render-tap-formula"

class RenderTapFormulaTest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)
  SCRIPT = File.join(__dir__, "render-tap-formula.rb")
  CONFIG_PATH = File.join(ROOT, "tools/sign-release/config.json")
  TEMPLATE_PATH = File.join(ROOT, "youtrack-agent-cli/packaging/homebrew/youtrack-agent-cli.rb.tmpl")
  CONFIG_TEXT = File.read(CONFIG_PATH)
  CONFIG = JSON.parse(CONFIG_TEXT)
  TEMPLATE = File.read(TEMPLATE_PATH)
  CLI = "youtrack-agent-cli"
  ENTRY = CONFIG.fetch("clis").fetch(CLI)

  VERSION = "0.13.0"
  COMMIT = "0123456789abcdef0123456789abcdef01234567"
  COMMIT_TIME = "2026-12-09T10:11:12Z"
  ARM_SHA = "a" * 63 + "1"
  AMD_SHA = "b" * 63 + "2"
  BASE = "https://github.com/abigotado/agent-clis/releases/download/youtrack-agent-cli/v#{VERSION}/"
  ARM_ASSET = "youtrack-agent-cli_#{VERSION}_darwin_arm64.tar.gz"
  AMD_ASSET = "youtrack-agent-cli_#{VERSION}_darwin_amd64.tar.gz"
  ARM_URL = "#{BASE}#{ARM_ASSET}"
  AMD_URL = "#{BASE}#{AMD_ASSET}"
  ALL_TOKENS = TapFormula::TOKENS

  def identity(config = CONFIG)
    TapFormula.identity(JSON.generate(config), CLI)
  end

  def config_with(&block)
    copy = JSON.parse(CONFIG_TEXT)
    block.call(copy.fetch("clis").fetch(CLI), copy)
    copy
  end

  def default_assets
    { "arm64" => { url: ARM_URL, sha256: ARM_SHA }, "amd64" => { url: AMD_URL, sha256: AMD_SHA } }
  end

  def render(template: TEMPLATE, **overrides)
    args = { template: template, identity: identity, version: VERSION, commit: COMMIT,
             commit_time: COMMIT_TIME, assets: default_assets }.merge(overrides)
    TapFormula.render(**args)
  end

  def refuse(message_part, **overrides)
    error = assert_raises(TapFormula::Error) { render(**overrides) }
    assert_includes error.message, message_part
    error
  end

  # A template made only of tokens: every behavior of the substitution that does
  # not depend on the shipped template.
  def token_template(skip: [])
    (ALL_TOKENS - skip).map { |token| "#{token.downcase}=@@#{token}@@" }.join("\n") + "\n"
  end

  def rendered_lines
    @rendered_lines ||= render.lines.map(&:chomp)
  end

  def line_index(lines, text)
    matches = lines.each_index.select { |index| lines[index] == text }
    assert_equal 1, matches.length, "expected exactly one line #{text.inspect}"
    matches.first
  end

  # --- output for realistic inputs ---

  def test_every_token_is_substituted
    output = render
    refute_match(/@@/, output)
    refute_match(TapFormula::TOKEN, output)
  end

  def test_only_token_lines_differ_from_the_template
    template_lines = TEMPLATE.lines.map(&:chomp)
    assert_equal template_lines.length, rendered_lines.length
    changed = template_lines.each_index.select { |index| template_lines[index] != rendered_lines[index] }
    assert_equal changed.sort, template_lines.each_index.select { |index| template_lines[index].match?(TapFormula::TOKEN) }
  end

  def test_each_architecture_lands_in_its_own_block
    lines = rendered_lines
    arm = line_index(lines, "    on_arm do")
    intel = line_index(lines, "    on_intel do")
    arm_url = line_index(lines, %(      url "#{ARM_URL}"))
    arm_sum = line_index(lines, %(      sha256 "#{ARM_SHA}"))
    amd_url = line_index(lines, %(      url "#{AMD_URL}"))
    amd_sum = line_index(lines, %(      sha256 "#{AMD_SHA}"))

    assert_operator arm, :<, arm_url
    assert_equal arm_url + 1, arm_sum
    assert_operator arm_sum, :<, intel
    assert_operator intel, :<, amd_url
    assert_equal amd_url + 1, amd_sum
  end

  def test_the_template_has_no_other_release_url_lines
    release_urls = rendered_lines.grep(%r{\A\s+url "https://github.com/abigotado/agent-clis/releases/download/})
    assert_equal [%(      url "#{ARM_URL}"), %(      url "#{AMD_URL}")], release_urls
  end

  def test_commit_and_commit_time_are_rendered_into_the_version_assertions
    assert_includes rendered_lines, %(    assert_equal "#{COMMIT}", version_response.dig("data", "commit"))
    assert_includes rendered_lines, %(    assert_equal "#{COMMIT_TIME}", version_response.dig("data", "commit_time"))
  end

  def test_identity_comes_from_the_sign_release_config
    identifier = ENTRY.fetch("identifier")
    team = ENTRY.fetch("team")
    cert = ENTRY.fetch("cert_sha1").downcase
    refute_empty cert
    lines = rendered_lines

    assert_includes lines, %(    assert_includes details, "Identifier=#{identifier}")
    assert_includes lines, %(    assert_includes details, "TeamIdentifier=#{team}")
    assert_includes lines, %(      'identifier "#{identifier}"',)
    assert_includes lines, %(      'and certificate leaf = H"#{cert}"',)
    refute_includes lines.join("\n"), ENTRY.fetch("cert_sha1") if ENTRY.fetch("cert_sha1") != cert
  end

  def test_rendered_output_is_valid_ruby
    Dir.mktmpdir("render-tap") do |dir|
      path = File.join(dir, "rendered.rb")
      File.write(path, render)
      stdout, stderr, status = Open3.capture3("ruby", "-c", path)
      assert status.success?, "#{stdout}#{stderr}"
    end
  end

  def test_rendering_is_deterministic
    assert_equal render, render
  end

  def test_a_percent_encoded_tag_slash_is_accepted
    arm = "https://github.com/abigotado/agent-clis/releases/download/youtrack-agent-cli%2Fv#{VERSION}/#{ARM_ASSET}"
    output = render(assets: default_assets.merge("arm64" => { url: arm, sha256: ARM_SHA }))
    assert_includes output.lines.map(&:chomp), %(      url "#{arm}")
  end

  def test_the_token_template_substitutes_every_value
    output = render(template: token_template)
    values = output.lines.map { |line| line.chomp.split("=", 2) }.to_h
    assert_equal ALL_TOKENS.map(&:downcase).sort, values.keys.sort
    assert_equal ARM_URL, values.fetch("arm64_url")
    assert_equal AMD_URL, values.fetch("amd64_url")
    assert_equal ARM_SHA, values.fetch("arm64_sha256")
    assert_equal AMD_SHA, values.fetch("amd64_sha256")
    assert_equal COMMIT, values.fetch("commit")
    assert_equal COMMIT_TIME, values.fetch("commit_time")
    assert_equal ENTRY.fetch("identifier"), values.fetch("identifier")
    assert_equal ENTRY.fetch("team"), values.fetch("team")
    assert_equal ENTRY.fetch("cert_sha1").downcase, values.fetch("cert_sha1")
  end

  # --- input validation ---

  def test_refuses_bad_versions
    ["", "v0.13.0", "0.13", "0.13.0.1", "0.13.0-rc1", "0.13.0+meta", "01.2.3", "0.13.0\n", " 0.13.0", "0.13.x", nil].each do |version|
      refuse("version is invalid", version: version)
    end
  end

  def test_refuses_bad_sha256_values
    bad = ["", "a" * 63, "a" * 65, "A" * 64, "a" * 63 + "G", "a" * 64 + "\n", "sha256:#{'a' * 64}", nil]
    bad.each do |sum|
      refuse("arm64 sha256 is invalid", assets: default_assets.merge("arm64" => { url: ARM_URL, sha256: sum }))
      refuse("amd64 sha256 is invalid", assets: default_assets.merge("amd64" => { url: AMD_URL, sha256: sum }))
    end
  end

  def test_refuses_bad_commits
    ["", COMMIT[0, 39], COMMIT + "0", COMMIT.upcase, "g" + COMMIT[1..-1], COMMIT + "\n", nil].each do |commit|
      refuse("commit is invalid", commit: commit)
    end
  end

  def test_refuses_invalid_commit_times
    [
      "2026-02-31T00:00:00Z", "2026-13-01T00:00:00Z", "2026-00-10T00:00:00Z", "2026-02-28T24:00:00Z",
      "2026-02-28T00:60:00Z", "2026-02-28 00:00:00Z", "2026-02-28T00:00:00", "2026-02-28T00:00:00+00:00",
      "2026-02-28T00:00:00z", "2026-02-28T00:00:00Z\n", "", nil
    ].each do |time|
      refuse("commit time is invalid", commit_time: time)
    end
  end

  def test_accepts_a_leap_day
    assert_includes render(commit_time: "2028-02-29T23:59:59Z"), "2028-02-29T23:59:59Z"
  end

  def test_refuses_urls_outside_the_release_of_this_tag
    wrong = {
      "foreign host" => "https://example.invalid/abigotado/agent-clis/releases/download/youtrack-agent-cli/v#{VERSION}/#{ARM_ASSET}",
      "userinfo host" => "https://github.com@example.invalid/abigotado/agent-clis/releases/download/youtrack-agent-cli/v#{VERSION}/#{ARM_ASSET}",
      "plain http" => ARM_URL.sub("https", "http"),
      "other repository" => ARM_URL.sub("abigotado/agent-clis", "abigotado/other"),
      "other path" => ARM_URL.sub("/releases/download/", "/archive/"),
      "core tag" => "https://github.com/abigotado/agent-clis/releases/download/core/v0.1.0/#{ARM_ASSET}",
      "other cli tag" => ARM_URL.sub("youtrack-agent-cli/v", "confluence-cli/v"),
      "other version" => ARM_URL.sub("v#{VERSION}", "v0.12.0"),
      "other asset" => "#{BASE}youtrack-agent-cli_#{VERSION}_linux_arm64.tar.gz",
      "other arch asset" => AMD_URL,
      "query string" => "#{ARM_URL}?token=1",
      "fragment" => "#{ARM_URL}#x",
      "trailing slash" => "#{ARM_URL}/",
      "extra segment" => "#{BASE}x/#{ARM_ASSET}",
      "dot segments" => "#{BASE}../#{ARM_ASSET}",
      "whitespace" => "#{ARM_URL} ",
      "newline" => "#{ARM_URL}\n",
      "empty" => "",
      "nil" => nil,
    }
    wrong.each do |name, url|
      error = assert_raises(TapFormula::Error, name) do
        render(assets: default_assets.merge("arm64" => { url: url, sha256: ARM_SHA }))
      end
      assert_includes error.message, "url", name
    end
  end

  def test_the_amd64_url_is_checked_too
    error = assert_raises(TapFormula::Error) do
      render(assets: default_assets.merge("amd64" => { url: "#{AMD_URL}?x=1", sha256: AMD_SHA }))
    end
    assert_includes error.message, AMD_ASSET
  end

  def test_refuses_assets_that_do_not_name_exactly_both_architectures
    refuse("assets must name exactly", assets: { "arm64" => default_assets.fetch("arm64") })
    refuse("assets must name exactly", assets: default_assets.merge("linux" => default_assets.fetch("arm64")))
    refuse("assets must name exactly", assets: nil)
    refuse("asset must be a url and a sha256", assets: default_assets.merge("arm64" => { url: ARM_URL }))
    refuse("asset must be a url and a sha256", assets: default_assets.merge("arm64" => { url: ARM_URL, sha256: ARM_SHA, extra: "x" }))
  end

  def test_refuses_a_non_string_template
    refuse("template must be a string", template: nil)
  end

  # --- config validation ---

  def test_refuses_an_empty_cert_sha1
    config = config_with { |entry| entry["cert_sha1"] = "" }
    error = assert_raises(TapFormula::Error) { identity(config) }
    assert_includes error.message, "cert_sha1 is empty"
  end

  def test_refuses_malformed_identity_values
    {
      "cert_sha1" => ["7B35", "Z" * 40, "7B35C31607418A25A53010E73CB997C119F0A85"],
      "team" => ["5xcs9ffw5z", "5XCS9FFW5", "5XCS9FFW5Z0"],
      "identifier" => ["Dev.Abigotado.x", "noDot", "dev..x", "dev.x\n"],
      "formula" => ["Upper", "-x", "x y"],
      "tag_prefix" => ["youtrack-agent-cli", "v", "../v"],
    }.each do |key, values|
      values.each do |value|
        config = config_with { |entry| entry[key] = value }
        assert_raises(TapFormula::Error, "#{key}=#{value.inspect}") { identity(config) }
      end
    end
  end

  def test_refuses_a_config_that_cannot_describe_the_cli
    assert_raises(TapFormula::Error) { TapFormula.identity("{", CLI) }
    assert_raises(TapFormula::Error) { TapFormula.identity("[]", CLI) }
    assert_raises(TapFormula::Error) { TapFormula.identity(CONFIG_TEXT, "confluence-cli") }
    assert_raises(TapFormula::Error) { identity(config_with { |_, config| config["repository"] = "abigotado/other" }) }
    assert_raises(TapFormula::Error) { identity(config_with { |entry| entry["assets"]["darwin_archives"].delete("arm64") }) }
    assert_raises(TapFormula::Error) { identity(config_with { |entry| entry["assets"]["darwin_archives"]["arm64"] = "fixed.tar.gz" }) }
    assert_raises(TapFormula::Error) { identity(config_with { |entry| entry["assets"]["darwin_archives"]["arm64"] = "{version}/{version}.tar.gz" }) }
    assert_raises(TapFormula::Error) { identity(config_with { |entry| entry["assets"]["darwin_archives"]["arm64"] = "../{version}.tar.gz" }) }
  end

  # --- template validation ---

  def test_refuses_an_unknown_token
    refuse("unknown tokens: SURPRISE", template: token_template + "@@SURPRISE@@\n")
  end

  def test_refuses_a_template_that_leaves_a_token_unused
    ALL_TOKENS.each do |token|
      refuse("does not use the tokens: #{token}", template: token_template(skip: [token]))
    end
  end

  def test_refuses_a_stray_double_at_in_the_template
    ["@@lower@@", "@@UNTERMINATED", "@@", "@@ARM64_URL@@@@"].each do |stray|
      error = assert_raises(TapFormula::Error, stray) { render(template: token_template + "#{stray}\n") }
      assert_includes error.message, "@@", stray
    end
  end

  def test_a_token_may_repeat
    output = render(template: token_template + "again=@@COMMIT@@\n")
    assert_equal 2, output.scan(COMMIT).length
  end

  # --- command line ---

  def cli_args(dir, **overrides)
    values = {
      config: CONFIG_PATH, template: TEMPLATE_PATH, cli: CLI, version: VERSION, commit: COMMIT,
      commit_time: COMMIT_TIME, amd64_url: AMD_URL, amd64_sha256: AMD_SHA, arm64_url: ARM_URL,
      arm64_sha256: ARM_SHA, output: File.join(dir, "out.rb")
    }.merge(overrides)
    values.flat_map { |key, value| ["--#{key.to_s.tr('_', '-')}", value.to_s] }
  end

  def run_main(args)
    stdout = StringIO.new
    stderr = StringIO.new
    status = TapFormula.main(args, stdout: stdout, stderr: stderr)
    [status, stdout.string, stderr.string]
  end

  def test_main_writes_the_formula_and_exits_zero
    Dir.mktmpdir("render-tap") do |dir|
      args = cli_args(dir)
      status, stdout, stderr = run_main(args)
      assert_equal 0, status, stderr
      assert_equal "rendered #{File.join(dir, 'out.rb')}\n", stdout
      assert_empty stderr
      assert_equal render, File.read(File.join(dir, "out.rb"))
    end
  end

  def test_main_does_not_modify_its_arguments
    Dir.mktmpdir("render-tap") do |dir|
      args = cli_args(dir).freeze
      status, = run_main(args)
      assert_equal 0, status
    end
  end

  def test_main_refuses_to_overwrite_an_existing_output
    Dir.mktmpdir("render-tap") do |dir|
      output = File.join(dir, "out.rb")
      File.write(output, "keep me\n")
      status, stdout, stderr = run_main(cli_args(dir))
      assert_equal 1, status
      assert_empty stdout
      assert_match(/render-tap-formula: .*exist/i, stderr)
      assert_equal "keep me\n", File.read(output)
    end
  end

  def test_main_refuses_to_write_through_a_symlink
    Dir.mktmpdir("render-tap") do |dir|
      victim = File.join(dir, "victim")
      File.write(victim, "keep me\n")
      File.symlink(victim, File.join(dir, "out.rb"))
      status, = run_main(cli_args(dir))
      assert_equal 1, status
      assert_equal "keep me\n", File.read(victim)
    end
  end

  def test_main_exits_one_and_writes_nothing_on_a_refusal
    refusals = {
      "bad version" => { version: "v0.13.0" },
      "bad commit time" => { commit_time: "2026-02-31T00:00:00Z" },
      "short sha256" => { arm64_sha256: "a" * 63 },
      "core tag url" => { arm64_url: "https://github.com/abigotado/agent-clis/releases/download/core/v0.1.0/#{ARM_ASSET}" },
      "unknown cli" => { cli: "no-such-cli" },
      "missing config file" => { config: "/nonexistent/config.json" },
      "missing template file" => { template: "/nonexistent/template.tmpl" },
    }
    refusals.each do |name, override|
      Dir.mktmpdir("render-tap") do |dir|
        status, stdout, stderr = run_main(cli_args(dir, **override))
        assert_equal 1, status, name
        assert_empty stdout, name
        assert_match(/\Arender-tap-formula: /, stderr, name)
        refute File.exist?(File.join(dir, "out.rb")), name
      end
    end
  end

  def test_main_refuses_an_empty_cert_sha1_in_the_config
    Dir.mktmpdir("render-tap") do |dir|
      config = File.join(dir, "config.json")
      File.write(config, JSON.generate(config_with { |entry| entry["cert_sha1"] = "" }))
      status, _, stderr = run_main(cli_args(dir, config: config))
      assert_equal 1, status
      assert_includes stderr, "cert_sha1 is empty"
      refute File.exist?(File.join(dir, "out.rb"))
    end
  end

  def test_main_exits_two_on_a_usage_error
    Dir.mktmpdir("render-tap") do |dir|
      full = cli_args(dir)
      cases = {
        "no arguments" => [],
        "unknown flag" => full + ["--bogus", "x"],
        "positional argument" => full + ["extra"],
        "flag without value" => full[0...-1],
      }
      %w[config template cli version commit commit-time amd64-url amd64-sha256 arm64-url arm64-sha256 output].each do |flag|
        index = full.index("--#{flag}")
        cases["missing --#{flag}"] = full[0...index] + full[(index + 2)..-1]
      end
      cases.each do |name, args|
        status, stdout, stderr = run_main(args)
        assert_equal 2, status, name
        assert_empty stdout, name
        assert_match(/\Arender-tap-formula: /, stderr, name)
        refute File.exist?(File.join(dir, "out.rb")), name
      end
    end
  end

  def test_the_script_exits_with_the_status_of_main
    Dir.mktmpdir("render-tap") do |dir|
      _, stderr, status = Open3.capture3("ruby", SCRIPT, *cli_args(dir))
      assert_equal 0, status.exitstatus, stderr
      assert File.file?(File.join(dir, "out.rb"))

      _, _, status = Open3.capture3("ruby", SCRIPT, *cli_args(dir))
      assert_equal 1, status.exitstatus

      _, _, status = Open3.capture3("ruby", SCRIPT)
      assert_equal 2, status.exitstatus
    end
  end
end
