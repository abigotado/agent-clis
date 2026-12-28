package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abigotado/agent-clis/tools/sign-release/internal/config"
	"github.com/abigotado/agent-clis/tools/sign-release/internal/release"
	"github.com/abigotado/agent-clis/tools/sign-release/internal/runner"
)

const (
	testGH      = "/opt/test/bin/gh"
	testCertSHA = "7b35c316aa0000000000000000000000000a8531"
	sentinel    = "ghp_SENTINEL_TOKEN_VALUE"
	// testOwnerToken is what the fake `gh auth token --user abigotado` prints.
	testOwnerToken = "ghp_OWNER_TOKEN_5f1c9a"
)

// isTokenCommand reports whether argv is the owner token lookup.
func isTokenCommand(argv []string) bool {
	return len(argv) == 7 && slices.Equal(argv[1:], []string{"auth", "token", "--hostname", "github.com", "--user", "abigotado"})
}

// isLoginCommand reports whether argv is the owner login check.
func isLoginCommand(argv []string) bool {
	return slices.Equal(argv[1:], []string{"api", "--hostname", "github.com", "--jq", ".login", "user"})
}

type recorder struct {
	calls [][]string
	err   error
	// reply, when set, answers a call instead of err: it lets a test script a
	// few commands and stop the run at the first one it does not know.
	reply func(argv []string) ([]byte, error)
	// tokenOut and tokenErr answer the owner token lookup before reply.
	tokenOut []byte
	tokenErr error
}

func (r *recorder) Run(_ context.Context, argv []string, _ []byte) ([]byte, []byte, error) {
	r.calls = append(r.calls, slices.Clone(argv))
	if isTokenCommand(argv) {
		return r.tokenOut, nil, r.tokenErr
	}
	if r.reply != nil {
		stdout, err := r.reply(argv)
		return stdout, nil, err
	}
	return nil, nil, r.err
}

// harness counts every seam, so a test can show which ones a run reached.
type harness struct {
	t    *testing.T
	deps Deps
	out  *bytes.Buffer

	lookups, symlinks, runners, workdirs int
	locks, unlocks, homes                int
	terminals, termClosed                int
	termErr                              error
	lockRepo, lockTag                    string
	lockErr                              error
	home                                 string
	homeErr                              error
	gotEnv                               []string
	envs, programs                       [][]string
	gotPrograms                          []string
	gotMax                               int64
	rec                                  *recorder
	lookPath                             string
	resolved                             string
	newRunnerErr                         error
	environ                              []string
}

func shippedConfig(t *testing.T, withCert bool) []byte {
	t.Helper()
	data, err := os.ReadFile("../../config.json")
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	cert := ""
	if withCert {
		cert = testCertSHA
	}
	certLine := regexp.MustCompile(`"cert_sha1": "[0-9A-Fa-f]*"`)
	if !certLine.Match(data) {
		t.Fatal("config.json has no cert_sha1 line")
	}
	return certLine.ReplaceAll(data, []byte(`"cert_sha1": "`+cert+`"`))
}

// withNotaryProfile is the shipped configuration with notary_profile set to
// profile, failing the test if the shipped line is not there to replace.
func withNotaryProfile(t *testing.T, profile string) []byte {
	t.Helper()
	data := shippedConfig(t, true)
	line := regexp.MustCompile(`"notary_profile": "[^"]*"`)
	if !line.Match(data) {
		t.Fatal("config.json has no notary_profile line")
	}
	return line.ReplaceAll(data, []byte(`"notary_profile": "`+profile+`"`))
}

func newHarness(t *testing.T, args ...string) *harness {
	t.Helper()
	h := &harness{
		t:        t,
		out:      &bytes.Buffer{},
		rec:      &recorder{err: errors.New("stop here"), tokenOut: []byte(testOwnerToken + "\n")},
		lookPath: "/usr/local/bin/gh",
		home:     "/Users/account",
		resolved: testGH,
		environ: []string{
			"PATH=/usr/bin", "HOME=/evil/home", "LANG=en_US.UTF-8",
			"GH_TOKEN=" + sentinel, "GITHUB_TOKEN=" + sentinel, "GH_HOST=evil.example.com",
			"HTTPS_PROXY=http://proxy.invalid", "GH_REPO=evil/repo", "GH_CONFIG_DIR=/evil/gh", "XDG_CONFIG_HOME=/evil/xdg",
		},
	}
	h.deps = Deps{
		ConfigJSON: shippedConfig(t, true),
		Args:       args,
		Environ:    func() []string { return h.environ },
		HomeDir: func() (string, error) {
			h.homes++
			return h.home, h.homeErr
		},
		Lock: func(repo, tag string) (func() error, error) {
			h.locks++
			h.lockRepo, h.lockTag = repo, tag
			if h.lockErr != nil {
				return nil, h.lockErr
			}
			return func() error { h.unlocks++; return nil }, nil
		},
		LookPath: func(file string) (string, error) {
			h.lookups++
			if file != "gh" {
				t.Errorf("LookPath(%q), want gh", file)
			}
			return h.lookPath, nil
		},
		EvalSymlinks: func(path string) (string, error) {
			h.symlinks++
			if path != h.lookPath {
				t.Errorf("EvalSymlinks(%q), want the LookPath result %q", path, h.lookPath)
			}
			return h.resolved, nil
		},
		NewRunner: func(maxStdout int64, env []string, programs ...string) (runner.Runner, error) {
			h.runners++
			h.gotMax, h.gotEnv, h.gotPrograms = maxStdout, slices.Clone(env), slices.Clone(programs)
			h.envs = append(h.envs, slices.Clone(env))
			h.programs = append(h.programs, slices.Clone(programs))
			if h.newRunnerErr != nil {
				return nil, h.newRunnerErr
			}
			return h.rec, nil
		},
		MkWorkDir: func() (string, error) {
			h.workdirs++
			return os.MkdirTemp(t.TempDir(), "work") // 0700, as the real seam makes it
		},
		OpenTerminal: func() (Terminal, error) {
			h.terminals++
			if h.termErr != nil {
				return nil, h.termErr
			}
			return &fakeTerminal{h: h}, nil
		},
		Stderr: h.out,
	}
	return h
}

func (h *harness) run() int { return Main(h.t.Context(), h.deps) }

func (h *harness) wantNoMachineAccess() {
	h.t.Helper()
	if h.lookups+h.symlinks+h.runners+h.workdirs+h.locks+h.homes != 0 || len(h.rec.calls) != 0 {
		h.t.Fatalf("lookups=%d symlinks=%d runners=%d workdirs=%d locks=%d homes=%d calls=%q, want none", h.lookups, h.symlinks, h.runners, h.workdirs, h.locks, h.homes, h.rec.calls)
	}
}

// TestMainBuildsTheRunnerFromMinimalEnv shows that the environment a program
// gets is runner.MinimalEnv of the parent's with HOME from the account lookup,
// and never the parent's itself.
func TestMainBuildsTheRunnerFromMinimalEnv(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	if code := h.run(); code != ExitFailure {
		t.Fatalf("Main() = %d, want %d (the fake runner stops the run)", code, ExitFailure)
	}
	minimal := runner.MinimalEnv(h.environ, h.home)
	if !slices.Equal(h.gotEnv, minimal) {
		t.Fatalf("runner env = %q, want MinimalEnv of the parent = %q", h.gotEnv, minimal)
	}
	if !slices.Equal(h.envs[0], minimal) {
		t.Fatalf("token lookup runner env = %q, want exactly MinimalEnv = %q", h.envs[0], minimal)
	}
	// The token lookup runner and the run's gh runner differ only by the token.
	if want := append(slices.Clone(minimal), "GH_TOKEN="+testOwnerToken); !slices.Equal(h.envs[1], want) {
		t.Fatalf("gh runner env = %q, want %q", h.envs[1], want)
	}
	if !slices.Contains(h.gotEnv, "HOME=/Users/account") {
		t.Fatalf("runner env %q lacks HOME from the account lookup", h.gotEnv)
	}
	for _, kv := range h.gotEnv {
		if kv == "GH_TOKEN="+testOwnerToken {
			continue
		}
		for _, banned := range []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_HOST", "HTTPS_PROXY", "GH_REPO", "GH_CONFIG_DIR", "XDG_CONFIG_HOME", "/evil", sentinel} {
			if strings.Contains(kv, banned) {
				t.Fatalf("runner env holds %q", kv)
			}
		}
	}
	if strings.Contains(h.out.String(), sentinel) {
		t.Fatal("stderr holds a token")
	}
}

// TestMainKeepsCredentialVariablesOutOfEveryCommand sets every credential-like
// variable of gh and notarytool in the parent environment to one sentinel and
// drives the run through gh's login check and the notarytool history preflight
// (the fake runner then fails the first call after them: the release lookup).
// It shows the sentinel reaches no runner environment, no argv, stderr or file
// of the work directory, and that every xcrun command names the keychain
// profile and no other credential.
func TestMainKeepsCredentialVariablesOutOfEveryCommand(t *testing.T) {
	const leak = "SENTINEL_5f1c9a_NOT_FOR_ANY_COMMAND"
	names := []string{"GH_TOKEN", "GITHUB_TOKEN", "NOTARYTOOL_PASSWORD", "APPLE_ID_PASSWORD", "AC_PASSWORD", "APP_STORE_CONNECT_API_KEY", "DEVELOPER_DIR"}

	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	h.environ = []string{"PATH=/usr/bin", "LANG=en_US.UTF-8"}
	for _, name := range names {
		h.environ = append(h.environ, name+"="+leak)
	}
	h.rec.reply = func(argv []string) ([]byte, error) {
		switch {
		case isLoginCommand(argv):
			return []byte("abigotado\n"), nil
		case slices.Contains(argv, "notarytool") && slices.Contains(argv, "history"):
			return []byte(`{"history":[]}`), nil
		}
		return nil, errors.New("stop here")
	}
	var workDir string
	h.deps.MkWorkDir = func() (string, error) {
		h.workdirs++
		dir, err := os.MkdirTemp(t.TempDir(), "work")
		workDir = dir
		return dir, err
	}

	cfg, err := config.Parse(h.deps.ConfigJSON)
	if err != nil {
		t.Fatalf("config.Parse() error = %v", err)
	}
	cli, err := cfg.CLI("youtrack-agent-cli")
	if err != nil {
		t.Fatalf("CLI() error = %v", err)
	}
	profile := cli.NotaryProfile
	if profile == "" {
		t.Fatal("the shipped config names no notary_profile")
	}

	if code := h.run(); code != ExitFailure {
		t.Fatalf("Main() = %d, want %d (the fake runner stops the run at the release lookup)", code, ExitFailure)
	}

	// How far the run got: the token lookup, the gh login check, notarytool
	// history, then the first call of the release lookup that the fake refuses.
	if len(h.rec.calls) != 4 {
		t.Fatalf("commands = %q, want the token lookup, the gh login check, notarytool history and one release lookup", h.rec.calls)
	}
	wantHistory := []string{"/usr/bin/xcrun", "notarytool", "history", "--keychain-profile", profile, "--output-format", "json"}
	if !slices.Equal(h.rec.calls[2], wantHistory) {
		t.Fatalf("third command = %q, want %q", h.rec.calls[2], wantHistory)
	}

	for _, kv := range h.gotEnv {
		if kv == "GH_TOKEN="+testOwnerToken {
			continue // the owner's own token, never the parent's
		}
		for _, name := range names {
			if strings.HasPrefix(kv, name+"=") {
				t.Errorf("runner env holds %s", name)
			}
		}
		if strings.Contains(kv, leak) {
			t.Errorf("runner env holds the sentinel: %q", kv)
		}
	}
	for _, argv := range h.rec.calls {
		for _, arg := range argv {
			if strings.Contains(arg, leak) {
				t.Errorf("argv %q holds the sentinel", argv)
			}
		}
	}
	if strings.Contains(h.out.String(), leak) {
		t.Errorf("stderr holds the sentinel: %q", h.out.String())
	}
	err = filepath.WalkDir(workDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.Contains(path, leak) {
			t.Errorf("work directory path %q holds the sentinel", path)
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(leak)) {
			t.Errorf("work directory file %q holds the sentinel", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the work directory %q: %v", workDir, err)
	}

	// Credential flags notarytool offers besides the keychain profile.
	banned := []string{"--key", "--key-id", "--issuer", "--apple-id", "--password", "--team-id", "--keychain"}
	xcrunCalls := 0
	for _, argv := range h.rec.calls {
		if argv[0] != release.XcrunPath {
			continue
		}
		xcrunCalls++
		if argv[1] != "notarytool" {
			t.Errorf("xcrun command %q does not start notarytool", argv)
		}
		var profiles []string
		for i, arg := range argv {
			if arg == "--keychain-profile" && i+1 < len(argv) {
				profiles = append(profiles, argv[i+1])
			}
			for _, flag := range banned {
				if arg == flag || strings.HasPrefix(arg, flag+"=") {
					t.Errorf("xcrun command %q carries %s", argv, flag)
				}
			}
		}
		if !slices.Equal(profiles, []string{profile}) {
			t.Errorf("xcrun command %q names the keychain profiles %q, want exactly %q", argv, profiles, profile)
		}
	}
	if xcrunCalls == 0 {
		t.Fatal("no xcrun command ran, so the credential flags were not checked")
	}
}

func TestMainSaysWhichConfigVariablesAreIgnored(t *testing.T) {
	tests := []struct {
		name    string
		environ []string
		want    string // empty means no such line
	}{
		{"both set", []string{"GH_CONFIG_DIR=/a", "XDG_CONFIG_HOME=/b"}, "ignoring GH_CONFIG_DIR and XDG_CONFIG_HOME from the environment; gh's default config under the account's home (/Users/account/.config/gh) is used"},
		{"one set", []string{"XDG_CONFIG_HOME=/b"}, "ignoring XDG_CONFIG_HOME from the environment;"},
		{"set but empty", []string{"GH_CONFIG_DIR="}, "ignoring GH_CONFIG_DIR from the environment;"},
		{"neither", []string{"PATH=/usr/bin", "XDG_CONFIG_HOMEX=/b"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, "youtrack-agent-cli", "0.13.0")
			h.environ = tt.environ
			h.run()
			got := h.out.String()
			if tt.want == "" {
				if strings.Contains(got, "ignoring") {
					t.Fatalf("stderr = %q, want no ignored-variables line", got)
				}
				return
			}
			if strings.Count(got, "ignoring") != 1 || !strings.Contains(got, tt.want) {
				t.Fatalf("stderr = %q, want exactly one line containing %q", got, tt.want)
			}
		})
	}
}

func TestMainRefusesAnUnusableHome(t *testing.T) {
	tests := []struct {
		name string
		home string
		err  error
	}{
		{"lookup fails", "", errors.New("no such user")},
		{"empty", "", nil},
		{"relative", "home/u", nil},
		{"unclean", "/Users/../etc", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, "youtrack-agent-cli", "0.13.0")
			h.home, h.homeErr = tt.home, tt.err
			if code := h.run(); code != ExitFailure {
				t.Fatalf("Main() = %d, want %d", code, ExitFailure)
			}
			if h.runners != 0 || h.workdirs != 0 || len(h.rec.calls) != 0 {
				t.Fatalf("runners=%d workdirs=%d calls=%q, want none", h.runners, h.workdirs, h.rec.calls)
			}
		})
	}
}

// TestMainLocksBeforeAnyGHCall shows the whole-run lock is taken for the
// repository and tag before gh is even located, that a held lock stops the run
// at once, and that the lock is given up when the run ends.
func TestMainLocksBeforeAnyGHCall(t *testing.T) {
	t.Run("held by another run", func(t *testing.T) {
		h := newHarness(t, "youtrack-agent-cli", "0.13.0")
		h.lockErr = errors.New("another sign-release run holds the lock")
		if code := h.run(); code != ExitFailure {
			t.Fatalf("Main() = %d, want %d", code, ExitFailure)
		}
		if h.lookups+h.symlinks+h.homes+h.runners+h.workdirs != 0 || len(h.rec.calls) != 0 {
			t.Fatalf("lookups=%d homes=%d runners=%d workdirs=%d calls=%q, want none after a refused lock", h.lookups, h.homes, h.runners, h.workdirs, h.rec.calls)
		}
		if !strings.Contains(h.out.String(), "another sign-release run holds the lock") {
			t.Fatalf("stderr = %q, want the lock message", h.out.String())
		}
	})
	t.Run("taken for the release and released at the end", func(t *testing.T) {
		h := newHarness(t, "youtrack-agent-cli", "0.13.0")
		h.run()
		if h.locks != 1 || h.lockRepo != "abigotado/agent-clis" || h.lockTag != "youtrack-agent-cli/v0.13.0" {
			t.Fatalf("locks=%d repo=%q tag=%q, want one lock for the repository and tag", h.locks, h.lockRepo, h.lockTag)
		}
		if h.unlocks != 1 {
			t.Fatalf("%d unlocks, want 1", h.unlocks)
		}
	})
}

func TestMainBuildsTheRunnerForGHCodesignAndXcrunOnly(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	h.run()
	if want := [][]string{{testGH}, {testGH}, {"/usr/bin/codesign", "/usr/bin/xcrun"}}; !slices.EqualFunc(h.programs, want, slices.Equal[[]string]) {
		t.Fatalf("programs per runner = %q, want %q", h.programs, want)
	}
	if h.gotMax < release.DefaultLimits().MaxArchive {
		t.Fatalf("stdout bound %d is under the archive bound %d", h.gotMax, release.DefaultLimits().MaxArchive)
	}
	if h.lookups != 1 || h.symlinks != 1 || h.runners != 3 || h.workdirs != 1 {
		t.Fatalf("lookups=%d symlinks=%d runners=%d workdirs=%d, want one each and three runners (token lookup, gh, codesign and xcrun)", h.lookups, h.symlinks, h.runners, h.workdirs)
	}
}

func TestMainStartsWithTheOwnerTokenThenTheLoginCheck(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	h.run()
	if len(h.rec.calls) != 2 || !isTokenCommand(h.rec.calls[0]) || !isLoginCommand(h.rec.calls[1]) {
		t.Fatalf("commands = %q, want the owner token lookup and then the login check", h.rec.calls)
	}
}

// TestMainRefusesBeforeAnyCommand shows that nothing that finds gh, builds a
// runner, makes a directory or starts a program happens until the
// configuration parses and the expectation builds.
func TestMainRefusesBeforeAnyCommand(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		config func(t *testing.T) []byte
		want   string
	}{
		{"certificate hash empty", []string{"youtrack-agent-cli", "0.13.0"}, func(t *testing.T) []byte { return shippedConfig(t, false) }, "cert_sha1"},
		{"certificate hash malformed", []string{"youtrack-agent-cli", "0.13.0"}, func(t *testing.T) []byte {
			return bytes.Replace(shippedConfig(t, false), []byte(`"cert_sha1": ""`), []byte(`"cert_sha1": "xyz"`), 1)
		}, "cert_sha1"},
		{"notary profile empty", []string{"youtrack-agent-cli", "0.13.0"}, func(t *testing.T) []byte { return withNotaryProfile(t, "") }, "xcrun notarytool store-credentials"},
		{"notary profile malformed: leading hyphen", []string{"youtrack-agent-cli", "0.13.0"}, func(t *testing.T) []byte { return withNotaryProfile(t, "-x") }, "notary_profile"},
		{"notary profile malformed: space", []string{"youtrack-agent-cli", "0.13.0"}, func(t *testing.T) []byte { return withNotaryProfile(t, "my profile") }, "notary_profile"},
		{"notary profile removed from the file", []string{"youtrack-agent-cli", "0.13.0"}, func(t *testing.T) []byte {
			return bytes.Replace(shippedConfig(t, true), []byte(`"notary_profile": "agent-clis-notary",`), nil, 1)
		}, "xcrun notarytool store-credentials"},
		{"unknown CLI", []string{"other-cli", "0.13.0"}, func(t *testing.T) []byte { return shippedConfig(t, true) }, "no CLI named"},
		{"config is not JSON", []string{"youtrack-agent-cli", "0.13.0"}, func(*testing.T) []byte { return []byte("{") }, "config"},
		{"config has an unknown field", []string{"youtrack-agent-cli", "0.13.0"}, func(t *testing.T) []byte {
			return bytes.Replace(shippedConfig(t, true), []byte(`"repository"`), []byte(`"extra": 1, "repository"`), 1)
		}, "config"},
		{"version with a leading v", []string{"youtrack-agent-cli", "v0.13.0"}, func(t *testing.T) []byte { return shippedConfig(t, true) }, "semantic version"},
		{"version not semantic", []string{"youtrack-agent-cli", "latest"}, func(t *testing.T) []byte { return shippedConfig(t, true) }, "semantic version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, tt.args...)
			h.deps.ConfigJSON = tt.config(t)
			if code := h.run(); code != ExitFailure {
				t.Fatalf("Main() = %d, want %d", code, ExitFailure)
			}
			h.wantNoMachineAccess()
			if !strings.Contains(h.out.String(), tt.want) {
				t.Fatalf("stderr = %q, want it to contain %q", h.out.String(), tt.want)
			}
		})
	}
}

func TestMainUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"youtrack-agent-cli"}, {"youtrack-agent-cli", "0.13.0", "extra"}} {
		h := newHarness(t, args...)
		if code := h.run(); code != ExitUsage {
			t.Fatalf("Main(%q) = %d, want %d", args, code, ExitUsage)
		}
		if !strings.Contains(h.out.String(), "usage: sign-release <cli> <version>") {
			t.Fatalf("stderr = %q, want the usage text", h.out.String())
		}
		h.wantNoMachineAccess()
	}
}

func TestMainRefusesAnUnsafeGH(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(h *harness)
		want   string
	}{
		{"relative LookPath result", func(h *harness) { h.lookPath = "./gh" }, "not an absolute path"},
		{"relative resolved path", func(h *harness) { h.resolved = "bin/gh" }, "clean absolute path"},
		{"unclean resolved path", func(h *harness) { h.resolved = "/opt/test/../bin/gh" }, "clean absolute path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, "youtrack-agent-cli", "0.13.0")
			tt.mutate(h)
			if code := h.run(); code != ExitFailure {
				t.Fatalf("Main() = %d, want %d", code, ExitFailure)
			}
			if h.runners != 0 || h.workdirs != 0 || len(h.rec.calls) != 0 {
				t.Fatalf("runners=%d workdirs=%d calls=%q, want none", h.runners, h.workdirs, h.rec.calls)
			}
			if !strings.Contains(h.out.String(), tt.want) {
				t.Fatalf("stderr = %q, want it to contain %q", h.out.String(), tt.want)
			}
		})
	}
}

func TestMainReportsRunnerFailureBeforeTheWorkDirectory(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	h.newRunnerErr = errors.New("program not executable")
	if code := h.run(); code != ExitFailure {
		t.Fatalf("Main() = %d, want %d", code, ExitFailure)
	}
	if h.workdirs != 0 {
		t.Fatalf("a work directory was made after the runner failed")
	}
}

func TestMainMapsAPanicToTheFailureExit(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	h.deps.NewRunner = func(int64, []string, ...string) (runner.Runner, error) { panic("boom") }
	if code := h.run(); code != ExitFailure {
		t.Fatalf("Main() = %d, want %d, not the exit 2 of a Go panic", code, ExitFailure)
	}
}

func TestMainRequiresEveryDependency(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	h.deps.Environ = nil
	if code := h.run(); code != ExitFailure {
		t.Fatalf("Main() = %d, want %d", code, ExitFailure)
	}
	h.wantNoMachineAccess()
}

// fakeTerminal is a terminal the run opens and must close.
type fakeTerminal struct{ h *harness }

func (f *fakeTerminal) Read([]byte) (int, error) { return 0, io.EOF }
func (f *fakeTerminal) Flush() error             { return nil }
func (f *fakeTerminal) Close() error             { f.h.termClosed++; return nil }
