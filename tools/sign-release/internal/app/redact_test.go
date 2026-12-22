package app

import (
	"context"
	"strings"
	"testing"
)

type stderrRunner struct{ stderr string }

func (r stderrRunner) Run(context.Context, []string, []byte) ([]byte, []byte, error) {
	return []byte("out"), []byte(r.stderr), nil
}

func TestRedactingRunnerRemovesTheTokenFromStderr(t *testing.T) {
	r := redactingRunner{next: stderrRunner{"HTTP 401 for " + testOwnerToken + " and again " + testOwnerToken}, token: testOwnerToken}
	_, stderr, err := r.Run(t.Context(), []string{"gh"}, nil)
	if err != nil || strings.Contains(string(stderr), testOwnerToken) || !strings.Contains(string(stderr), "[redacted]") {
		t.Fatalf("stderr = %q, err = %v, want the token replaced", stderr, err)
	}
}

func TestRoutedRunnerSendsOnlyGHToTheTokenRunner(t *testing.T) {
	r := routedRunner{gh: testGH, ghRunner: stderrRunner{"gh"}, toolRunner: stderrRunner{"tool"}}
	for argv, want := range map[string]string{testGH: "gh", "/usr/bin/codesign": "tool", "/usr/bin/xcrun": "tool"} {
		_, stderr, _ := r.Run(context.Background(), []string{argv}, nil)
		if string(stderr) != want {
			t.Errorf("%s ran on the %s runner, want %s", argv, stderr, want)
		}
	}
}
