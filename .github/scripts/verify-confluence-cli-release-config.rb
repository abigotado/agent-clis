#!/usr/bin/env ruby

require "yaml"

path = ARGV.fetch(0) do
  warn "usage: verify-confluence-cli-release-config.rb PATH"
  exit 2
end

begin
  config = YAML.safe_load(File.read(path), permitted_classes: [], aliases: false)
rescue Errno::ENOENT, Psych::Exception => error
  warn "portable release policy: cannot read #{path}: #{error.message}"
  exit 1
end

unless config.is_a?(Hash)
  warn "portable release policy: #{path} is not a mapping"
  exit 1
end

errors = []

allowed_top_level = %w[version project_name before builds archives checksum snapshot changelog release]
(config.keys - allowed_top_level).sort.each do |section|
  errors << "unsupported top-level section #{section} is not permitted"
end

unless config["before"] == { "hooks" => ["go mod download"] }
  errors << "before hooks must contain only go mod download"
end

# Exactly these builds. cgo and darwin belong to the second one only.
expected_builds = {
  "confluence-cli" => { "goos" => %w[linux windows], "env" => ["CGO_ENABLED=0"] },
  "confluence-cli-darwin" => { "goos" => %w[darwin], "env" => ["CGO_ENABLED=1"] },
}

release_prefix = "github.com/abigotado/agent-clis/confluence-cli/internal/cli.release"
expected_ldflags = [
  "-s -w",
  "-X #{release_prefix}Version=v{{ .Version }}",
  "-X #{release_prefix}Commit={{ .FullCommit }}",
  "-X #{release_prefix}CommitTime={{ .CommitDate }}",
]

builds = Array(config["builds"])
unless builds.length == expected_builds.length &&
       builds.all? { |build| build.is_a?(Hash) } &&
       builds.map { |build| build["id"].to_s }.sort == expected_builds.keys.sort
  errors << "exactly the builds #{expected_builds.keys.join(" and ")} are required"
else
  builds.each do |build|
    id = build["id"]
    expected = expected_builds.fetch(id)
    label = "build #{id}"
    allowed_build_keys = %w[id main binary env flags ldflags mod_timestamp goos goarch]
    (build.keys - allowed_build_keys).sort.each do |key|
      errors << "#{label}: unsupported build key #{key} is not permitted"
    end
    errors << "#{label}: main must be ./cmd/confluence-cli" unless build["main"] == "./cmd/confluence-cli"
    errors << "#{label}: binary must be confluence-cli" unless build["binary"] == "confluence-cli"
    unless Array(build["goos"]).sort == expected["goos"]
      errors << "#{label}: must target only #{expected["goos"].join(" and ")}"
    end
    errors << "#{label}: must target amd64 and arm64" unless Array(build["goarch"]).sort == %w[amd64 arm64]
    errors << "#{label}: env must be exactly #{expected["env"].join(" ")}" unless build["env"] == expected["env"]
    errors << "#{label}: flags must be exactly -trimpath" unless build["flags"] == ["-trimpath"]
    unless build["mod_timestamp"] == "{{ .CommitTimestamp }}"
      errors << "#{label}: mod_timestamp must be {{ .CommitTimestamp }}"
    end
    errors << "#{label}: must not override the platform matrix with targets" if build.key?("targets")

    # Compared whole: an extra linker flag (an external linker, a stray -X)
    # would run or change something on the release runner unnoticed.
    unless build["ldflags"] == expected_ldflags
      errors << "#{label}: ldflags must be exactly #{expected_ldflags.join(" | ")}"
    end
  end
end

archives = Array(config["archives"])
unless archives.length == 1
  errors << "exactly one confluence-cli archive definition is required"
else
  archive = archives.first
  allowed_archive_keys = %w[id ids formats format_overrides name_template files]
  (archive.keys - allowed_archive_keys).sort.each do |key|
    errors << "unsupported archive key #{key} is not permitted"
  end
  unless Array(archive["ids"]).map(&:to_s).sort == expected_builds.keys.sort
    errors << "archive must contain exactly the builds #{expected_builds.keys.join(" and ")}"
  end
  unless Array(archive["files"]) == ["LICENSE", "README.md", "docs/*"]
    errors << "archive files must contain only the documented release files"
  end
end

release = config["release"]
unless release.is_a?(Hash)
  errors << "release configuration must be a mapping"
else
  allowed_release_keys = %w[draft prerelease replace_existing_artifacts replace_existing_draft footer]
  (release.keys - allowed_release_keys).sort.each do |key|
    errors << "unsupported release key #{key} is not permitted"
  end
  # darwin artifacts are signed by hand while the release is still a draft.
  errors << "release must stay a draft" unless release["draft"] == true
end

strings = lambda do |value|
  case value
  when Hash
    value.each_value.flat_map { |item| strings.call(item) }
  when Array
    value.flat_map { |item| strings.call(item) }
  when String
    [value]
  else
    []
  end
end

if strings.call(config).any? { |value| value.match?(/(?:\bxattr\b|com\.apple\.quarantine)/i) }
  errors << "configuration contains a Gatekeeper quarantine bypass"
end

if errors.empty?
  puts "portable release policy ok"
  exit 0
end

errors.each { |error| warn "portable release policy: #{error}" }
exit 1
