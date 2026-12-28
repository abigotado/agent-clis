package usage

import (
	"strings"
	"testing"
)

func TestTextNamesTheInvocation(t *testing.T) {
	t.Parallel()

	text := Text()
	tests := []struct {
		name string
		want string
	}{
		{name: "starts with usage", want: "usage: "},
		{name: "names the tool", want: "sign-release"},
		{name: "names the arguments", want: "<cli> <version>"},
		{name: "runs from the module directory", want: "Run it from tools/sign-release, its own module: GOWORK=off go run . <cli> <version>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !strings.Contains(text, tt.want) {
				t.Fatalf("Text() = %q, want it to contain %q", text, tt.want)
			}
		})
	}
	if strings.Contains(text, "./tools/sign-release") {
		t.Fatalf("Text() = %q names a path the repository root cannot build: it has no go.mod", text)
	}
	if !strings.HasSuffix(text, "\n") {
		t.Fatalf("Text() = %q, want a trailing newline", text)
	}
}

// TestTextStatesTheOperatorContract pins the three things the operator must
// know before running the tool.
func TestTextStatesTheOperatorContract(t *testing.T) {
	t.Parallel()

	text := Text()
	tests := []struct {
		name string
		want string
	}{
		{name: "gh uses the owner's stored login", want: "gh must hold a stored login for the repository owner"},
		{name: "the owner token is looked up for the owner", want: "gh auth token --user <owner>"},
		{name: "the owner token goes to gh as GH_TOKEN", want: "own gh commands as GH_TOKEN"},
		{name: "the token is read once per run", want: "The owner's token is read once per run"},
		{name: "an expired token publishes nothing", want: "nothing is published and the tool may report \"release state\nunknown\""},
		{name: "the no-upload promise is scoped", want: "From the start of the upload through a failed PATCH"},
		{name: "the active gh account is left alone", want: "never reads or changes the active gh account"},
		{name: "the tag is typed on the terminal", want: "read from the controlling\nterminal (/dev/tty)"},
		{name: "nothing is uploaded again", want: "nothing is uploaded again"},
		{name: "GH_TOKEN is ignored", want: "GH_TOKEN"},
		{name: "GH_HOST is ignored", want: "GH_HOST"},
		{name: "proxy variables are ignored", want: "and proxy\nvariables in your environment are ignored on purpose"},
		{name: "config location variables are ignored", want: "GH_CONFIG_DIR, XDG_CONFIG_HOME"},
		{name: "gh's config comes from the account's home", want: "the account's own home directory"},
		{name: "one Keychain prompt per binary", want: "one Keychain prompt per binary"},
		{name: "Allow", want: "choose Allow, never\nAlways Allow"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !strings.Contains(text, tt.want) {
				t.Fatalf("Text() = %q, want it to contain %q", text, tt.want)
			}
		})
	}
}
