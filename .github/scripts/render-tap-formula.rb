#!/usr/bin/env ruby
# frozen_string_literal: true

# Renders the binary Homebrew formula of a CLI from its template.
#
# tap.yaml runs this after it has verified a release. The template carries
# @@NAME@@ tokens and nothing else is substituted: every value is validated
# first, a token the template does not use or a token the renderer does not know
# is an error, and the output is written only to a file that does not exist yet.
# The signing identity (identifier, team, certificate SHA-1) comes from
# tools/sign-release/config.json, the same file sign-release signs with, so the
# formula cannot name another one.
#
# TapFormula.render is a pure function; the command line at the bottom only
# reads files and writes the result.

require "json"
require "optparse"

module TapFormula
  class Error < StandardError; end

  URL_PREFIX = "https://github.com/abigotado/agent-clis/releases/download/"
  ARCHES = %w[amd64 arm64].freeze
  TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

  VERSION = /\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\z/.freeze
  SHA256 = /\A[0-9a-f]{64}\z/.freeze
  COMMIT = /\A[0-9a-f]{40}\z/.freeze
  COMMIT_TIME = /\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z/.freeze
  # The same patterns as tools/sign-release/internal/config.
  IDENTIFIER = /\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\z/.freeze
  TEAM = /\A[A-Z0-9]{10}\z/.freeze
  CERT_SHA1 = /\A[0-9a-fA-F]{40}\z/.freeze
  NAME = /\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/.freeze
  REPOSITORY = /\A[A-Za-z0-9][A-Za-z0-9-]*\/[A-Za-z0-9._-]+\z/.freeze
  TAG_PREFIX = /\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\/v\z/.freeze
  ASSET_NAME = /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/.freeze
  TOKEN = /@@([A-Z0-9_]+)@@/.freeze

  # The tokens a template may use. Each must appear at least once.
  TOKENS = %w[
    AMD64_SHA256 AMD64_URL ARM64_SHA256 ARM64_URL CERT_SHA1 COMMIT COMMIT_TIME
    IDENTIFIER TEAM VERSION
  ].freeze

  # Validated identity of one CLI, read from config.json.
  Identity = Struct.new(:repository, :name, :identifier, :team, :cert_sha1, :tag_prefix, :archives)

  def self.fetch_string(object, key, context)
    value = object[key]
    raise Error, "#{context}: #{key} must be a string" unless value.is_a?(String)

    value
  end

  def self.match!(value, pattern, label)
    raise Error, "#{label} is invalid: #{value.inspect}" unless value.is_a?(String) && value.match?(pattern)

    value
  end

  # Reads the identity of +cli+ from the text of config.json. A certificate hash
  # that is still empty is refused: a formula must never carry a pin that
  # matches nothing.
  def self.identity(config_text, cli)
    config = begin
      JSON.parse(config_text)
    rescue JSON::ParserError => e
      raise Error, "config is not valid JSON: #{e.message}"
    end
    raise Error, "config must be a JSON object" unless config.is_a?(Hash)

    repository = match!(fetch_string(config, "repository", "config"), REPOSITORY, "config repository")
    raise Error, "config repository must be abigotado/agent-clis, got #{repository}" unless URL_PREFIX == "https://github.com/#{repository}/releases/download/"

    clis = config["clis"]
    raise Error, "config has no clis object" unless clis.is_a?(Hash)

    entry = clis[cli]
    raise Error, "config has no CLI #{cli.inspect}" unless entry.is_a?(Hash)

    assets = entry["assets"]
    raise Error, "config #{cli} has no assets object" unless assets.is_a?(Hash)

    templates = assets["darwin_archives"]
    raise Error, "config #{cli} has no darwin_archives object" unless templates.is_a?(Hash)

    archives = ARCHES.each_with_object({}) do |arch, result|
      template = fetch_string(templates, arch, "config #{cli} darwin_archives")
      raise Error, "config #{cli} darwin_archives.#{arch} must carry {version} exactly once" unless template.scan("{version}").length == 1

      match!(template.sub("{version}", "0"), ASSET_NAME, "config #{cli} darwin_archives.#{arch}")
      result[arch] = template
    end

    cert_sha1 = fetch_string(entry, "cert_sha1", "config #{cli}")
    raise Error, "config #{cli} cert_sha1 is empty; the formula would pin no certificate" if cert_sha1.empty?

    Identity.new(
      repository,
      match!(fetch_string(entry, "formula", "config #{cli}"), NAME, "config #{cli} formula"),
      match!(fetch_string(entry, "identifier", "config #{cli}"), IDENTIFIER, "config #{cli} identifier"),
      match!(fetch_string(entry, "team", "config #{cli}"), TEAM, "config #{cli} team"),
      match!(cert_sha1, CERT_SHA1, "config #{cli} cert_sha1").downcase,
      tag_prefix(fetch_string(entry, "tag_prefix", "config #{cli}"), cli),
      archives
    )
  end

  # The prefix is fixed by the CLI name, as in tools/sign-release/internal/config,
  # so a config entry cannot admit the release URLs of another CLI.
  def self.tag_prefix(value, cli)
    match!(value, TAG_PREFIX, "config #{cli} tag_prefix")
    raise Error, "config #{cli} tag_prefix is #{value.inspect}, want #{"#{cli}/v".inspect}" unless value == "#{cli}/v"

    value
  end

  def self.valid_time?(text)
    return false unless text.match?(COMMIT_TIME)

    Time.utc(text[0, 4].to_i, text[5, 2].to_i, text[8, 2].to_i, text[11, 2].to_i, text[14, 2].to_i, text[17, 2].to_i)
        .strftime(TIME_FORMAT) == text
  rescue ArgumentError
    false
  end

  # An asset URL must sit under the release download prefix, name the release of
  # this tag (raw or with the slash percent-encoded) and end in the exact asset
  # name. The tag segment is the one place GitHub chooses the spelling.
  def self.check_url(url, identity, version, asset)
    label = "#{asset} url"
    raise Error, "#{label} is invalid: #{url.inspect}" unless url.is_a?(String) && url.start_with?(URL_PREFIX)

    rest = url[URL_PREFIX.length..-1]
    raise Error, "#{label} has characters outside the allowed set: #{url.inspect}" unless rest.match?(/\A[A-Za-z0-9._~%\/-]+\z/)

    tag = "#{identity.tag_prefix}#{version}"
    allowed = [tag, tag.sub("/", "%2F")].map { |segment| "#{segment}/#{asset}" }
    raise Error, "#{label} must end in #{allowed.join(' or ')}, got #{rest.inspect}" unless allowed.include?(rest)

    url
  end

  # Returns the formula text. +assets+ maps "amd64" and "arm64" to
  # {url:, sha256:}. Raises TapFormula::Error on any invalid input, before any
  # output exists.
  def self.render(template:, identity:, version:, commit:, commit_time:, assets:)
    match!(version, VERSION, "version")
    match!(commit, COMMIT, "commit")
    raise Error, "commit time is invalid: #{commit_time.inspect}" unless commit_time.is_a?(String) && valid_time?(commit_time)
    raise Error, "assets must name exactly #{ARCHES.join(' and ')}" unless assets.is_a?(Hash) && assets.keys.sort == ARCHES

    values = {
      "VERSION" => version,
      "COMMIT" => commit,
      "COMMIT_TIME" => commit_time,
      "IDENTIFIER" => identity.identifier,
      "TEAM" => identity.team,
      "CERT_SHA1" => identity.cert_sha1,
    }
    ARCHES.each do |arch|
      asset = identity.archives.fetch(arch).sub("{version}", version)
      entry = assets.fetch(arch)
      raise Error, "#{arch} asset must be a url and a sha256" unless entry.is_a?(Hash) && entry.keys.sort == %i[sha256 url]

      values["#{arch.upcase}_URL"] = check_url(entry[:url], identity, version, asset)
      values["#{arch.upcase}_SHA256"] = match!(entry[:sha256], SHA256, "#{arch} sha256")
    end

    raise Error, "template must be a string" unless template.is_a?(String)

    used = template.scan(TOKEN).flatten
    unknown = used.uniq - TOKENS
    raise Error, "template uses unknown tokens: #{unknown.join(', ')}" unless unknown.empty?

    missing = TOKENS - used
    raise Error, "template does not use the tokens: #{missing.join(', ')}" unless missing.empty?

    rendered = template.gsub(TOKEN) { values.fetch(Regexp.last_match(1)) }
    raise Error, "rendered formula still holds @@" if rendered.include?("@@")

    rendered
  end

  def self.parse_options(argv)
    options = {}
    parser = OptionParser.new do |o|
      o.banner = "usage: render-tap-formula.rb --config FILE --template FILE --cli NAME --version V " \
                 "--commit SHA --commit-time TIME --amd64-url URL --amd64-sha256 HEX " \
                 "--arm64-url URL --arm64-sha256 HEX --output FILE"
      %w[config template cli version commit commit-time amd64-url amd64-sha256 arm64-url arm64-sha256 output].each do |name|
        o.on("--#{name} VALUE") { |value| options[name.tr("-", "_").to_sym] = value }
      end
    end
    parser.parse!(argv)
    raise OptionParser::InvalidOption, "unexpected arguments: #{argv.join(' ')}" unless argv.empty?

    missing = %i[config template cli version commit commit_time amd64_url amd64_sha256 arm64_url arm64_sha256 output] - options.keys
    raise OptionParser::MissingArgument, "missing --#{missing.first.to_s.tr('_', '-')}" unless missing.empty?

    [options, parser]
  end

  def self.main(argv, stdout: $stdout, stderr: $stderr)
    begin
      options, = parse_options(argv.dup)
    rescue OptionParser::ParseError => e
      stderr.puts "render-tap-formula: #{e.message}"
      return 2
    end

    begin
      identity = identity(File.read(options[:config]), options[:cli])
      formula = render(
        template: File.read(options[:template]),
        identity: identity,
        version: options[:version],
        commit: options[:commit],
        commit_time: options[:commit_time],
        assets: {
          "amd64" => { url: options[:amd64_url], sha256: options[:amd64_sha256] },
          "arm64" => { url: options[:arm64_url], sha256: options[:arm64_sha256] },
        }
      )
      File.write(options[:output], formula, mode: "wx", perm: 0o644)
    rescue Error, SystemCallError => e
      stderr.puts "render-tap-formula: #{e.message}"
      return 1
    end
    stdout.puts "rendered #{options[:output]}"
    0
  end
end

exit TapFormula.main(ARGV) if $PROGRAM_NAME == __FILE__
