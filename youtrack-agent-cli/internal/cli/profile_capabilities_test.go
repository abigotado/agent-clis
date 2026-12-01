package cli

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/errx"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/profile"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/writepolicy"
)

type trapTransport struct{ calls atomic.Int32 }

func (trap *trapTransport) RoundTrip(*http.Request) (*http.Response, error) {
	trap.calls.Add(1)
	return nil, http.ErrNotSupported
}

type capabilitiesFixture struct {
	app      *App
	registry *profile.Registry
	stdout   *bytes.Buffer
	stderr   *bytes.Buffer
	creds    *forbiddenCredentials
	http     *trapTransport
}

// newCapabilitiesFixture builds the "work" profile with a saved write default
// bound to it, a policy registry, and trap credentials/transport.
func newCapabilitiesFixture(t *testing.T) capabilitiesFixture {
	t.Helper()
	app, registry, stdout, stderr := defaultsCLIApp(t)
	creds, trap := &forbiddenCredentials{}, &trapTransport{}
	app.service.Credentials = creds
	app.service.RepairCredentials = creds
	app.service.HTTP = trap
	app.service.Policies = writepolicy.NewRegistry(filepath.Join(t.TempDir(), "policy", "policies.json"))
	value, err := registry.Get(t.Context(), "work")
	if err != nil {
		t.Fatal(err)
	}
	_, err = registry.UpdateDefaults(t.Context(), func(saved profile.Defaults) (profile.Defaults, error) {
		saved.Write = &profile.DefaultSlot{ProfileName: "work", ProfileIdentitySHA256: profile.SelectionIdentity(value)}
		return saved, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return capabilitiesFixture{app, registry, stdout, stderr, creds, trap}
}

func (f capabilitiesFixture) assertNoCredentialOrNetwork(t *testing.T) {
	t.Helper()
	if f.creds.calls != 0 || f.http.calls.Load() != 0 {
		t.Fatalf("credential calls=%d http calls=%d, want none", f.creds.calls, f.http.calls.Load())
	}
}

func strings0(t *testing.T, value any) []string {
	t.Helper()
	items, ok := value.([]any)
	if !ok {
		t.Fatalf("not an array: %#v", value)
	}
	result := make([]string, len(items))
	for index, item := range items {
		result[index] = item.(string)
	}
	return result
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestProfileCapabilitiesSetErrorContract(t *testing.T) {
	valid := []string{"--capability", "read", "--capability", "issue-update", "--capability", "comment-add"}
	with := func(prefix []string, rest ...string) []string {
		return append(append(slices.Clone(prefix), "profile", "capabilities", "set"), append(rest, "-o", "json")...)
	}
	tests := []struct {
		name     string
		args     []string
		wantCode errx.Code
		wantErr  string
	}{
		{"missing profile with valid saved write default is PROFILE_REQUIRED", with(nil, append(valid, "--yes")...), errx.CodeUsage, "PROFILE_REQUIRED"},
		{"empty profile is PROFILE_REQUIRED", with([]string{"--profile", ""}, append(valid, "--yes")...), errx.CodeUsage, "PROFILE_REQUIRED"},
		{"missing confirmation requires confirmation", with([]string{"--profile", "work"}, valid...), errx.CodeConfirm, "CONFIRMATION_REQUIRED"},
		{"missing read is invalid", with([]string{"--profile", "work"}, "--capability", "issue-update", "--yes"), errx.CodeUsage, "PROFILE_CAPABILITIES_INVALID"},
		{"no capabilities is invalid", with([]string{"--profile", "work"}, "--yes"), errx.CodeUsage, "PROFILE_CAPABILITIES_INVALID"},
		{"non-canonical order is invalid", with([]string{"--profile", "work"}, "--capability", "read", "--capability", "comment-add", "--capability", "issue-update", "--yes"), errx.CodeUsage, "PROFILE_CAPABILITIES_INVALID"},
		{"unknown capability is invalid", with([]string{"--profile", "work"}, "--capability", "read", "--capability", "bogus", "--yes"), errx.CodeUsage, "PROFILE_CAPABILITIES_INVALID"},
		{"duplicate capability is invalid", with([]string{"--profile", "work"}, "--capability", "read", "--capability", "read", "--yes"), errx.CodeUsage, "PROFILE_CAPABILITIES_INVALID"},
		{"unknown profile is not found", with([]string{"--profile", "missing"}, append(valid, "--yes")...), errx.CodeNotFound, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newCapabilitiesFixture(t)
			profilesBefore := readFile(t, f.registry.Path())
			defaultsBefore := readFile(t, f.registry.DefaultsPath())
			if code := runApp(f.app, test.args...); code != test.wantCode {
				t.Fatalf("code=%d want %d stdout=%s stderr=%s", code, test.wantCode, f.stdout, f.stderr)
			}
			envelope := decode(t, f.stdout)
			if envelope["ok"] != false || envelope["v"] != float64(1) {
				t.Fatalf("envelope=%s", f.stdout)
			}
			errBody, ok := envelope["error"].(map[string]any)
			if !ok {
				t.Fatalf("no error object: %s", f.stdout)
			}
			if test.wantErr != "" && errBody["code"] != test.wantErr {
				t.Fatalf("error.code=%v want %s", errBody["code"], test.wantErr)
			}
			if errBody["code"] == "" || errBody["code"] == nil {
				t.Fatalf("empty error.code: %s", f.stdout)
			}
			if !bytes.Equal(profilesBefore, readFile(t, f.registry.Path())) || !bytes.Equal(defaultsBefore, readFile(t, f.registry.DefaultsPath())) {
				t.Fatal("rejected command changed local state")
			}
			f.assertNoCredentialOrNetwork(t)
		})
	}
}

func TestProfileCapabilitiesSetSuccessContract(t *testing.T) {
	list := []string{"--capability", "read", "--capability", "issue-update", "--capability", "comment-add"}
	base := append([]string{"--profile", "work", "profile", "capabilities", "set"}, list...)
	tests := []struct {
		name      string
		extra     []string
		wantState string
		wantWrite bool
	}{
		{"dry run validates without applying", []string{"--dry-run"}, "validated_not_applied", false},
		{"yes applies the list", []string{"--yes"}, "applied", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newCapabilitiesFixture(t)
			before := readFile(t, f.registry.Path())
			args := append(append(slices.Clone(base), test.extra...), "--fields", "name,state,capabilities,previous_capabilities,changed", "-o", "json")
			if code := runApp(f.app, args...); code != errx.CodeOK {
				t.Fatalf("code=%d stdout=%s stderr=%s", code, f.stdout, f.stderr)
			}
			envelope := decode(t, f.stdout)
			if envelope["ok"] != true || envelope["v"] != float64(1) {
				t.Fatalf("envelope=%s", f.stdout)
			}
			data := envelope["data"].(map[string]any)
			if data["state"] != test.wantState || data["name"] != "work" || data["changed"] != true {
				t.Fatalf("data=%#v", data)
			}
			if got := strings0(t, data["capabilities"]); !slices.Equal(got, []string{"read", "issue-update", "comment-add"}) {
				t.Fatalf("capabilities=%v", got)
			}
			if got := strings0(t, data["previous_capabilities"]); !slices.Equal(got, []string{"read", "issue-update"}) {
				t.Fatalf("previous_capabilities=%v", got)
			}
			stored, err := f.registry.Get(t.Context(), "work")
			if err != nil {
				t.Fatal(err)
			}
			if test.wantWrite {
				if !slices.Equal(stored.Capabilities, []profile.Capability{"read", "issue-update", "comment-add"}) {
					t.Fatalf("stored=%v", stored.Capabilities)
				}
			} else if !bytes.Equal(before, readFile(t, f.registry.Path())) {
				t.Fatal("dry run changed the profiles file")
			}
			f.assertNoCredentialOrNetwork(t)
		})
	}

	t.Run("same list with yes is unchanged and writes nothing", func(t *testing.T) {
		f := newCapabilitiesFixture(t)
		before := readFile(t, f.registry.Path())
		code := runApp(f.app, "--profile", "work", "profile", "capabilities", "set", "--capability", "read", "--capability", "issue-update", "--yes", "--fields", "name,state,changed", "-o", "json")
		if code != errx.CodeOK {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, f.stdout, f.stderr)
		}
		data := decode(t, f.stdout)["data"].(map[string]any)
		if data["state"] != "unchanged" || data["changed"] != false {
			t.Fatalf("data=%#v", data)
		}
		if !bytes.Equal(before, readFile(t, f.registry.Path())) {
			t.Fatal("unchanged list rewrote the profiles file")
		}
		f.assertNoCredentialOrNetwork(t)
	})

	t.Run("apply rebinds the saved write default", func(t *testing.T) {
		f := newCapabilitiesFixture(t)
		args := append(append(slices.Clone(base), "--yes", "--fields", "state,write_default"), "-o", "json")
		if code := runApp(f.app, args...); code != errx.CodeOK {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, f.stdout, f.stderr)
		}
		if got := decode(t, f.stdout)["data"].(map[string]any)["write_default"]; got != "rebound" {
			t.Fatalf("write_default=%v stdout=%s", got, f.stdout)
		}
		stored, err := f.registry.Get(t.Context(), "work")
		if err != nil {
			t.Fatal(err)
		}
		defaults, err := f.registry.GetDefaults(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if defaults.Write == nil || defaults.Write.ProfileIdentitySHA256 != profile.SelectionIdentity(stored) {
			t.Fatalf("saved write default not rebound: %#v", defaults.Write)
		}
		f.assertNoCredentialOrNetwork(t)
	})
}

func TestProfileCapabilitiesSetFieldsAndTextOutput(t *testing.T) {
	args := []string{"--profile", "work", "profile", "capabilities", "set", "--capability", "read", "--capability", "issue-update", "--capability", "comment-add", "--dry-run"}

	t.Run("fields write_policy appears in JSON", func(t *testing.T) {
		f := newCapabilitiesFixture(t)
		if code := runApp(f.app, append(slices.Clone(args), "--fields", "name,state,write_policy", "-o", "json")...); code != errx.CodeOK {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, f.stdout, f.stderr)
		}
		data := decode(t, f.stdout)["data"].(map[string]any)
		if got, ok := data["write_policy"]; !ok || got != "absent" {
			t.Fatalf("write_policy=%v present=%t data=%#v", got, ok, data)
		}
	})

	t.Run("fields write_policy appears in text", func(t *testing.T) {
		f := newCapabilitiesFixture(t)
		if code := runApp(f.app, append(slices.Clone(args), "--fields", "name,state,write_policy", "-o", "text")...); code != errx.CodeOK {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, f.stdout, f.stderr)
		}
		if !strings.Contains(f.stdout.String(), "absent") {
			t.Fatalf("stdout=%q", f.stdout)
		}
	})

	t.Run("default text output is one line", func(t *testing.T) {
		f := newCapabilitiesFixture(t)
		if code := runApp(f.app, append(slices.Clone(args), "-o", "text")...); code != errx.CodeOK {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, f.stdout, f.stderr)
		}
		out := f.stdout.String()
		if strings.Count(strings.TrimSuffix(out, "\n"), "\n") != 0 || !strings.Contains(out, "validated_not_applied") || strings.Contains(out, "write_policy") {
			t.Fatalf("stdout=%q", out)
		}
	})

	t.Run("default JSON omits on-request fields", func(t *testing.T) {
		f := newCapabilitiesFixture(t)
		if code := runApp(f.app, append(slices.Clone(args), "-o", "json")...); code != errx.CodeOK {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, f.stdout, f.stderr)
		}
		data := decode(t, f.stdout)["data"].(map[string]any)
		if _, ok := data["write_policy"]; ok {
			t.Fatalf("on-request field present by default: %#v", data)
		}
	})
}
