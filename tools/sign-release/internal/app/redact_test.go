package app

import (
	"context"
	"strings"
	"testing"
)

type stderrRunner struct{ stdout, stderr string }

func (r stderrRunner) Run(context.Context, []string, []byte) ([]byte, []byte, error) {
	return []byte(r.stdout), []byte(r.stderr), nil
}

func TestRedactingRunnerRemovesTheTokenFromStderr(t *testing.T) {
	r := redactingRunner{next: stderrRunner{"out", "HTTP 401 for " + testOwnerToken + " and again " + testOwnerToken}, token: testOwnerToken}
	_, stderr, err := r.Run(t.Context(), []string{"gh"}, nil)
	if err != nil || strings.Contains(string(stderr), testOwnerToken) || !strings.Contains(string(stderr), "[redacted]") {
		t.Fatalf("stderr = %q, err = %v, want the token replaced", stderr, err)
	}
}

func TestRoutedRunnerSendsOnlyGHToTheTokenRunner(t *testing.T) {
	r := routedRunner{gh: testGH, ghRunner: stderrRunner{"", "gh"}, toolRunner: stderrRunner{"", "tool"}}
	for argv, want := range map[string]string{testGH: "gh", "/usr/bin/codesign": "tool", "/usr/bin/xcrun": "tool"} {
		_, stderr, _ := r.Run(context.Background(), []string{argv}, nil)
		if string(stderr) != want {
			t.Errorf("%s ran on the %s runner, want %s", argv, stderr, want)
		}
	}
}

func TestRedactingRunnerDiscardsAnAnswerThatEchoesTheToken(t *testing.T) {
	r := redactingRunner{next: stderrRunner{stdout: `{"sha":"` + testOwnerToken + `"}`}, token: testOwnerToken}
	stdout, _, err := r.Run(t.Context(), []string{"gh"}, nil)
	if err == nil || stdout != nil || strings.Contains(err.Error(), testOwnerToken) {
		t.Fatalf("stdout = %q, err = %v, want the answer discarded with a fixed error", stdout, err)
	}
}
