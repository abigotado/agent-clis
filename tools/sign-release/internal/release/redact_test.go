package release

import (
	"strings"
	"testing"
)

// TestLoginRefusalEchoesOnlyAPlainLogin shows an unexpected answer of the login
// check never reaches the refusal unless it looks like a login.
func TestLoginRefusalEchoesOnlyAPlainLogin(t *testing.T) {
	const secret = "ghp_SECRET_TOKEN_VALUE"
	s := newScenario(t)
	s.loginOut = secret + "\n"
	_, err := s.run()
	wantRefusal(t, err, StepPreflight, "(not a login)")
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error %q echoes the answer", err)
	}
}
