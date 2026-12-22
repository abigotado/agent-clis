// Package app is the composition of sign-release: it parses the embedded
// configuration, builds the expectation, finds gh, builds the runner and runs
// the release steps. It holds everything the darwin-only main package would
// otherwise carry, so Linux CI tests it. Every seam to the machine (the
// environment, PATH lookup, symbolic links, the runner, the work directory, the
// terminal) is injected through Deps.
package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/abigotado/agent-clis/tools/sign-release/internal/codesign"
	"github.com/abigotado/agent-clis/tools/sign-release/internal/config"
	"github.com/abigotado/agent-clis/tools/sign-release/internal/release"
	"github.com/abigotado/agent-clis/tools/sign-release/internal/runner"
	"github.com/abigotado/agent-clis/tools/sign-release/internal/usage"
)

// Exit codes of Main.
const (
	ExitOK      = 0
	ExitFailure = 1
	ExitUsage   = 2
)

// Deps are the machine seams Main uses.
type Deps struct {
	// ConfigJSON is the embedded config.json.
	ConfigJSON []byte
	// Args are the command-line arguments after the program name.
	Args []string
	// Environ returns the parent environment. Main passes it through
	// runner.MinimalEnv and never hands it to a program as it is.
	Environ func() []string
	// HomeDir returns the account's home directory from the account database.
	// It becomes HOME for gh; the parent's HOME is never used.
	HomeDir func() (string, error)
	// Lock takes the whole-run lock for a repository and tag and returns the
	// function that gives it up. It fails at once when another run holds it.
	Lock func(repo, tag string) (release func() error, err error)
	// LookPath finds a program on PATH.
	LookPath func(file string) (string, error)
	// EvalSymlinks resolves the symbolic links of a path.
	EvalSymlinks func(path string) (string, error)
	// NewRunner builds the runner that may start exactly the given programs.
	NewRunner func(maxStdout int64, env []string, programs ...string) (runner.Runner, error)
	// MkWorkDir makes the new, empty, 0700 work directory.
	MkWorkDir func() (string, error)
	// OpenTerminal opens the controlling terminal the two tag answers are read
	// from. It fails when there is none; the run then refuses and never reads
	// stdin instead.
	OpenTerminal func() (Terminal, error)
	// Stderr receives the prompts, one line per step and the summary.
	Stderr io.Writer
}

func (d Deps) validate() error {
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"ConfigJSON", len(d.ConfigJSON) > 0},
		{"Environ", d.Environ != nil},
		{"HomeDir", d.HomeDir != nil},
		{"Lock", d.Lock != nil},
		{"LookPath", d.LookPath != nil},
		{"EvalSymlinks", d.EvalSymlinks != nil},
		{"NewRunner", d.NewRunner != nil},
		{"MkWorkDir", d.MkWorkDir != nil},
		{"OpenTerminal", d.OpenTerminal != nil},
		{"Stderr", d.Stderr != nil},
	} {
		if !c.ok {
			return fmt.Errorf("dependency %s is not set", c.name)
		}
	}
	return nil
}

// Terminal is the operator's controlling terminal, closed when the run ends.
type Terminal interface {
	release.Terminal
	io.Closer
}

// Main runs sign-release and returns the process exit code. A panic is mapped
// to ExitFailure: Go would exit 2 on its own, which means usage here.
func Main(ctx context.Context, d Deps) (code int) {
	if d.Stderr == nil {
		return ExitFailure
	}
	say := func(format string, args ...any) {
		// stderr is the operator's terminal; a failed write has nowhere to be
		// reported, and the exit code still carries the outcome.
		_, _ = fmt.Fprintf(d.Stderr, format+"\n", args...)
	}
	defer func() {
		if rec := recover(); rec != nil {
			say("sign-release: internal error: %v", rec)
			code = ExitFailure
		}
	}()
	if err := d.validate(); err != nil {
		say("sign-release: %v", err)
		return ExitFailure
	}
	if len(d.Args) != 2 {
		// The usage text is the output; see say above for the write error.
		_, _ = io.WriteString(d.Stderr, usage.Text())
		return ExitUsage
	}
	if err := run(ctx, d, d.Args[0], d.Args[1], say); err != nil {
		say("sign-release: %v", err)
		return ExitFailure
	}
	return ExitOK
}

func run(ctx context.Context, d Deps, cliName, version string, say func(string, ...any)) (err error) {
	// Everything that needs no command runs first: the configuration, the CLI,
	// its readiness to sign (a certificate hash must be set), its readiness to
	// notarize (a notarytool keychain profile must be named) and the version.
	cfg, err := config.Parse(d.ConfigJSON)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	cli, err := cfg.CLI(cliName)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	exp, err := codesign.ExpectationFor(cliName, cli)
	if err != nil {
		return err
	}
	if err := cli.ReadyToNotarize(cliName); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if _, err := config.ExpandName("x-"+config.VersionPlaceholder, version); err != nil {
		return err
	}
	// One run per repository and tag, before the first gh call.
	unlock, err := d.Lock(cfg.Repository, cli.TagPrefix+version)
	if err != nil {
		return err
	}
	defer func() {
		if uerr := unlock(); uerr != nil {
			say("sign-release: release the lock: %v", uerr)
		}
	}()
	// The two typed confirmations need the terminal; refuse before anything is
	// signed or any Keychain prompt appears if there is none.
	term, err := d.OpenTerminal()
	if err != nil {
		return fmt.Errorf("the tag confirmations are read from the controlling terminal, never from stdin: %w", err)
	}
	defer func() {
		if cerr := term.Close(); cerr != nil {
			say("sign-release: close the terminal: %v", cerr)
		}
	}()
	say("config: %s %s, identifier %s, team %s, certificate %s", cliName, version, exp.Identifier, exp.Team, exp.CertSHA1)

	gh, err := resolveGH(d)
	if err != nil {
		return err
	}
	home, err := d.HomeDir()
	if err != nil {
		return fmt.Errorf("find the account's home directory: %w", err)
	}
	if !filepath.IsAbs(home) || filepath.Clean(home) != home {
		return fmt.Errorf("the account's home directory %q is not a clean absolute path", home)
	}
	environ := d.Environ()
	if ignored := ignoredConfigVars(environ); len(ignored) > 0 {
		say("ignoring %s from the environment; gh's default config under the account's home (%s) is used", strings.Join(ignored, " and "), filepath.Join(home, ".config", "gh"))
	}
	limits := release.DefaultLimits()
	minimal := runner.MinimalEnv(environ, home)
	// The release belongs to the repository owner, so every gh command runs
	// with the owner's token, whichever account gh has active. The token goes
	// only into the child environment of the commands below.
	owner := cfg.Owner()
	token, err := ownerToken(ctx, d, gh, minimal, owner)
	if err != nil {
		return err
	}
	say("gh: using the stored token of %s through the child environment; the active gh account is not read or changed", owner)
	// The stdout bound is the archive bound: gh prints a whole archive. gh gets
	// the token; codesign and xcrun, which is only ever started as `xcrun
	// notarytool`, get the minimal environment without it and read their
	// credentials from the keychain.
	ghRunner, err := d.NewRunner(limits.MaxArchive, append(slices.Clone(minimal), "GH_TOKEN="+token), gh)
	if err != nil {
		return fmt.Errorf("build the gh runner: %w", err)
	}
	toolRunner, err := d.NewRunner(limits.MaxArchive, minimal, release.CodesignPath, release.XcrunPath)
	if err != nil {
		return fmt.Errorf("build the codesign and xcrun runner: %w", err)
	}
	r := routedRunner{gh: gh, ghRunner: redactingRunner{next: ghRunner, token: token}, toolRunner: toolRunner}
	dir, err := d.MkWorkDir()
	if err != nil {
		return fmt.Errorf("create the work directory: %w", err)
	}
	say("work directory: %s (kept for inspection; it holds the release files and the signed binaries, and no secrets)", dir)

	params := release.Params{Config: cfg, CLI: cliName, Version: version, GH: gh, WorkDir: dir, Limits: limits}
	res, err := release.Run(ctx, r, params)
	if err != nil {
		return err
	}
	say("resolve, download, checksum, attest: release %d, tag %s, commit %s; both archives and both streams verified", res.ReleaseID, res.Tag, res.Commit)
	say("next: one Keychain prompt per binary; answer Allow, never Always Allow")

	pub, err := release.Finish(ctx, r, params, res, release.Console{Term: term, Out: d.Stderr})
	if err != nil {
		return err
	}
	say("done: %s published as release %d at commit %s", pub.Tag, pub.ReleaseID, pub.Commit)
	say("  notarized: Apple notary submission %s accepted", pub.NotarySubmission)
	for _, a := range pub.Assets {
		say("  %s  %s", a.SHA256, a.Name)
	}
	return nil
}

// routedRunner sends gh commands to the runner that holds the token and every
// other command to the one that does not.
type routedRunner struct {
	gh                   string
	ghRunner, toolRunner runner.Runner
}

func (r routedRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, []byte, error) {
	if len(argv) > 0 && argv[0] == r.gh {
		return r.ghRunner.Run(ctx, argv, stdin)
	}
	return r.toolRunner.Run(ctx, argv, stdin)
}

// redactingRunner discards a gh answer that carries the token and removes it from stderr,
// which refusals quote, so a diagnostic that echoes the credential cannot reach
// the operator's terminal or a log.
type redactingRunner struct {
	next  runner.Runner
	token string
}

func (r redactingRunner) Run(ctx context.Context, argv []string, stdin []byte) ([]byte, []byte, error) {
	stdout, stderr, err := r.next.Run(ctx, argv, stdin)
	if bytes.Contains(stdout, []byte(r.token)) {
		// A response that echoes the credential is never parsed, quoted or
		// written to the work directory.
		return nil, nil, errors.New("gh printed the token; the output was discarded")
	}
	return stdout, bytes.ReplaceAll(stderr, []byte(r.token), []byte("[redacted]")), err
}

// tokenPattern is the shape of every GitHub token gh prints: letters, digits,
// underscores and hyphens. Anything else is not echoed or used.
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,512}$`)

// ownerToken asks gh for the stored token of owner with `gh auth token --user`.
// The command runs without GH_TOKEN, so it can only answer from the stored
// login. Nothing it prints reaches an error message.
func ownerToken(ctx context.Context, d Deps, gh string, env []string, owner string) (string, error) {
	r, err := d.NewRunner(maxTokenOutput, env, gh)
	if err != nil {
		return "", fmt.Errorf("build the runner for the token lookup: %w", err)
	}
	stdout, _, err := r.Run(ctx, []string{gh, "auth", "token", "--hostname", "github.com", "--user", owner}, nil)
	if err != nil {
		return "", fmt.Errorf("get the stored gh token of %s (log in with `gh auth login` as %s; the active gh account does not matter): %w", owner, owner, err)
	}
	token := strings.TrimSuffix(string(stdout), "\n")
	if !tokenPattern.MatchString(token) {
		return "", fmt.Errorf("gh auth token --user %s printed something that is not a token", owner)
	}
	return token, nil
}

// maxTokenOutput bounds what the token lookup may print.
const maxTokenOutput = 4096

// ignoredConfigVars names the variables that would move gh's configuration and
// are set in the parent environment, in a fixed order.
func ignoredConfigVars(environ []string) []string {
	var out []string
	for _, name := range []string{"GH_CONFIG_DIR", "XDG_CONFIG_HOME"} {
		for _, kv := range environ {
			if got, _, ok := strings.Cut(kv, "="); ok && got == name {
				out = append(out, name)
				break
			}
		}
	}
	return out
}

// resolveGH finds gh on PATH once and resolves its symbolic links; the result
// is the one program every gh command starts.
func resolveGH(d Deps) (string, error) {
	found, err := d.LookPath("gh")
	if err != nil {
		return "", fmt.Errorf("find gh on PATH: %w", err)
	}
	if !filepath.IsAbs(found) {
		return "", fmt.Errorf("gh was found at %q, which is not an absolute path", found)
	}
	resolved, err := d.EvalSymlinks(found)
	if err != nil {
		return "", fmt.Errorf("resolve gh at %q: %w", found, err)
	}
	if !filepath.IsAbs(resolved) || filepath.Clean(resolved) != resolved {
		return "", errors.New("gh does not resolve to a clean absolute path")
	}
	return resolved, nil
}
