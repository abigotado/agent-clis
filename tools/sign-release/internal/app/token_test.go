package app

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abigotado/agent-clis/tools/sign-release/internal/runner"
)

// TestMainKeepsTheOwnerTokenInTheChildEnvironmentOnly seeds the token the fake
// `gh auth token` prints and drives the run through the login check and the
// notarytool preflight. The token must reach exactly one child environment, as
// GH_TOKEN of the run's runner, and no argv, no stderr, no file of the work
// directory and no error message.
func TestMainKeepsTheOwnerTokenInTheChildEnvironmentOnly(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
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
		dir, err := os.MkdirTemp(t.TempDir(), "work")
		workDir = dir
		return dir, err
	}
	if code := h.run(); code != ExitFailure {
		t.Fatalf("Main() = %d, want %d (the fake stops the run at the release lookup)", code, ExitFailure)
	}

	if len(h.envs) != 3 {
		t.Fatalf("%d runners built, want the token lookup, gh and codesign with xcrun", len(h.envs))
	}
	for _, kv := range h.envs[2] {
		if strings.HasPrefix(kv, "GH_TOKEN=") || strings.Contains(kv, testOwnerToken) {
			t.Errorf("the codesign and xcrun runner holds %q", kv)
		}
	}
	for _, kv := range h.envs[0] {
		if strings.HasPrefix(kv, "GH_TOKEN=") || strings.Contains(kv, testOwnerToken) {
			t.Errorf("the token lookup runner holds %q", kv)
		}
	}
	holders := 0
	for _, kv := range h.envs[1] {
		if strings.Contains(kv, testOwnerToken) {
			holders++
			if kv != "GH_TOKEN="+testOwnerToken {
				t.Errorf("the token sits in %q, want only GH_TOKEN", kv)
			}
		}
	}
	if holders != 1 {
		t.Fatalf("%d variables of the run's runner hold the token, want exactly GH_TOKEN", holders)
	}
	if !slices.Equal(h.programs[0], []string{testGH}) || !slices.Equal(h.programs[1], []string{testGH}) {
		t.Errorf("the token lookup runner may start %q, want only gh", h.programs[0])
	}

	if !isTokenCommand(h.rec.calls[0]) {
		t.Fatalf("first command = %q, want gh auth token --user abigotado", h.rec.calls[0])
	}
	for _, argv := range h.rec.calls {
		if slices.Contains(argv, "switch") {
			t.Errorf("command %q switches the gh account", argv)
		}
		for _, arg := range argv {
			if strings.Contains(arg, testOwnerToken) {
				t.Errorf("argv %q holds the token", argv)
			}
		}
	}
	if strings.Contains(h.out.String(), testOwnerToken) {
		t.Errorf("stderr holds the token: %q", h.out.String())
	}
	err := filepath.WalkDir(workDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(path, testOwnerToken) || strings.Contains(string(data), testOwnerToken) {
			t.Errorf("work directory entry %q holds the token", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the work directory: %v", err)
	}
}

func TestMainRefusesWhenTheOwnerTokenLookupFails(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	h.rec.tokenOut = []byte(testOwnerToken + "\n") // printed even though gh fails: must not surface
	h.rec.tokenErr = &runner.ExitError{Program: testGH, Code: 1}
	if code := h.run(); code != ExitFailure {
		t.Fatalf("Main() = %d, want %d", code, ExitFailure)
	}
	if len(h.rec.calls) != 1 || h.runners != 1 || h.workdirs != 0 {
		t.Fatalf("calls=%q runners=%d workdirs=%d, want the one failed token lookup and nothing else", h.rec.calls, h.runners, h.workdirs)
	}
	msg := h.out.String()
	if !strings.Contains(msg, "gh auth login") || !strings.Contains(msg, "abigotado") {
		t.Fatalf("stderr = %q, want the account to log in as", msg)
	}
	if strings.Contains(msg, testOwnerToken) {
		t.Fatalf("stderr holds the token: %q", msg)
	}
}

func TestMainRefusesAnOutputThatIsNotAToken(t *testing.T) {
	for _, out := range []string{"", "\n", "two words\n", "tok\nen\n", "ghp_x" + strings.Repeat("a", 600) + "\n"} {
		h := newHarness(t, "youtrack-agent-cli", "0.13.0")
		h.rec.tokenOut = []byte(out)
		if code := h.run(); code != ExitFailure {
			t.Fatalf("output %q: Main() = %d, want %d", out, code, ExitFailure)
		}
		if !strings.Contains(h.out.String(), "not a token") || h.workdirs != 0 || len(h.rec.calls) != 1 {
			t.Fatalf("output %q: stderr %q calls %q workdirs %d, want a refusal after the token lookup", out, h.out.String(), h.rec.calls, h.workdirs)
		}
		if strings.Contains(h.out.String(), "two words") {
			t.Fatalf("stderr echoes the lookup output: %q", h.out.String())
		}
	}
}

func TestMainRefusesWithoutAControllingTerminal(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	h.termErr = errors.New("no tty")
	if code := h.run(); code != ExitFailure {
		t.Fatalf("Main() = %d, want %d", code, ExitFailure)
	}
	if h.lookups+h.runners+h.workdirs != 0 || len(h.rec.calls) != 0 {
		t.Fatalf("lookups=%d runners=%d workdirs=%d calls=%q, want a refusal before gh is touched", h.lookups, h.runners, h.workdirs, h.rec.calls)
	}
	if !strings.Contains(h.out.String(), "controlling terminal") || !strings.Contains(h.out.String(), "never from stdin") {
		t.Fatalf("stderr = %q, want the refusal to name the terminal", h.out.String())
	}
}

func TestMainClosesTheTerminal(t *testing.T) {
	h := newHarness(t, "youtrack-agent-cli", "0.13.0")
	h.run()
	if h.terminals != 1 || h.termClosed != 1 {
		t.Fatalf("terminals opened=%d closed=%d, want one each", h.terminals, h.termClosed)
	}
}
