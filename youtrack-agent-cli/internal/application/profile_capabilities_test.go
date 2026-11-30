package application

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/auth"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/endpoint"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/errx"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/profile"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/writepolicy"
)

var (
	capsRead   = []profile.Capability{profile.CapabilityRead}
	capsUpdate = []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate}
	capsWide   = []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate, profile.CapabilityCommentAdd}
	capsEdit   = []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate, profile.CapabilityIssueEdit}
)

// capabilityEnv is a profile "work" with trap credential and network
// boundaries. SetProfileCapabilities must never reach either of them.
type capabilityEnv struct {
	service     *Service
	configDir   string
	credentials *trapCredentials
	transport   *trapTransport
}

func capabilityProfile(t *testing.T, name string, capabilities []profile.Capability, authenticated bool) profile.Profile {
	t.Helper()
	serviceURL := "https://tracker.example.test"
	mcpURL, err := endpoint.CanonicalMCPURL(serviceURL)
	if err != nil {
		t.Fatal(err)
	}
	value := profile.Profile{
		Name: name, ServiceURL: serviceURL, RESTBaseURL: serviceURL + endpoint.RESTPath, MCPURL: mcpURL,
		OAuth: profile.OAuthConfig{
			IssuerURL: "https://hub.example.test", AuthorizationURL: "https://hub.example.test" + endpoint.OAuthAuthorizationPath,
			TokenURL: "https://hub.example.test" + endpoint.OAuthTokenPath, ClientID: "client", Scopes: []string{"YouTrack"},
			RedirectURI: "http://127.0.0.1:18987/oauth/callback",
		},
		ExpectedAccountID: "1-42", ExpectedLogin: "alice",
		Capabilities: slices.Clone(capabilities),
		Executor:     profile.ExecutorRESTBestEffort, Assurance: profile.AssuranceBestEffort,
	}
	if authenticated {
		value, err = value.WithNewCredentialGeneration()
		if err != nil {
			t.Fatal(err)
		}
	}
	return value
}

// newCapabilityEnv registers profile "work". An authenticated profile with a
// write capability also gets a two-project allowlist.
func newCapabilityEnv(t *testing.T, capabilities []profile.Capability, authenticated bool) *capabilityEnv {
	t.Helper()
	configDir := filepath.Join(t.TempDir(), "config")
	profiles := profile.NewRegistry(filepath.Join(configDir, "profiles.json"))
	policies := writepolicy.NewRegistry(filepath.Join(configDir, "write-policies.json"))
	value := capabilityProfile(t, "work", capabilities, authenticated)
	if err := profiles.Add(t.Context(), value); err != nil {
		t.Fatal(err)
	}
	if authenticated && hasWriteCapability(value) {
		if _, err := policies.Set(t.Context(), value, []writepolicy.Project{{ID: "0-1", Key: "APP"}, {ID: "0-2", Key: "WEB"}}); err != nil {
			t.Fatal(err)
		}
	}
	credentials, transport := &trapCredentials{}, &trapTransport{}
	return &capabilityEnv{
		service:   &Service{Profiles: profiles, Policies: policies, Credentials: credentials, HTTP: transport},
		configDir: configDir, credentials: credentials, transport: transport,
	}
}

func (env *capabilityEnv) addProfile(t *testing.T, name string) {
	t.Helper()
	if err := env.service.Profiles.Add(t.Context(), capabilityProfile(t, name, capsUpdate, true)); err != nil {
		t.Fatal(err)
	}
}

func (env *capabilityEnv) profile(t *testing.T) profile.Profile {
	t.Helper()
	value, err := env.service.Profiles.Get(t.Context(), "work")
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func (env *capabilityEnv) policy(t *testing.T) writepolicy.Policy {
	t.Helper()
	value, err := env.service.Policies.Get(t.Context(), "work")
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func (env *capabilityEnv) defaults(t *testing.T) profile.Defaults {
	t.Helper()
	value, err := env.service.Profiles.GetDefaults(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func (env *capabilityEnv) set(capabilities []profile.Capability, apply bool, t *testing.T) (ProfileCapabilitiesInfo, error) {
	t.Helper()
	return env.service.SetProfileCapabilities(t.Context(), "work", capabilities, apply)
}

func (env *capabilityEnv) mustSet(t *testing.T, capabilities []profile.Capability) ProfileCapabilitiesInfo {
	t.Helper()
	info, err := env.set(capabilities, true, t)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func (env *capabilityEnv) saveDefaults(t *testing.T, read, write string) {
	t.Helper()
	var readName, writeName *string
	if read != "" {
		readName = &read
	}
	if write != "" {
		writeName = &write
	}
	if _, err := env.service.ChangeProfileDefaults(t.Context(), readName, writeName, false); err != nil {
		t.Fatal(err)
	}
}

func (env *capabilityEnv) requireNoTrapCalls(t *testing.T) {
	t.Helper()
	if env.credentials.calls != 0 || env.transport.calls != 0 {
		t.Fatalf("capability change touched credentials=%d network=%d", env.credentials.calls, env.transport.calls)
	}
}

func (env *capabilityEnv) policyPath() string   { return env.service.Policies.Path() }
func (env *capabilityEnv) profilesPath() string { return env.service.Profiles.Path() }
func (env *capabilityEnv) defaultsPath() string { return env.service.Profiles.DefaultsPath() }

func (env *capabilityEnv) requireResolves(t *testing.T, role string) {
	t.Helper()
	if _, name, err := env.service.ResolveSavedProfile(t.Context(), role); err != nil || name != "work" {
		t.Fatalf("saved %s default name=%q err=%v, want it to resolve to work", role, name, err)
	}
}

func (env *capabilityEnv) requireStaleDefault(t *testing.T, role string) {
	t.Helper()
	_, _, err := env.service.ResolveSavedProfile(t.Context(), role)
	requireCapabilityError(t, err, "PROFILE_DEFAULT_STALE", errx.CodeConflict)
}

func withCapabilities(value profile.Profile, capabilities []profile.Capability) profile.Profile {
	value.Capabilities = slices.Clone(capabilities)
	return value
}

func requireCapabilityError(t *testing.T, err error, reason string, code errx.Code) *errx.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("want %s exit %d, got success", reason, code)
	}
	var typed *errx.Error
	if !errors.As(TranslateError(err, "work"), &typed) {
		t.Fatalf("untyped error: %v", err)
	}
	if typed.Reason != reason || typed.Code != code || errx.ExitCode(TranslateError(err, "work")) != code {
		t.Fatalf("error reason=%q exit=%d, want %q exit=%d (%v)", typed.Reason, typed.Code, reason, code, err)
	}
	return typed
}

type fileState struct {
	data []byte
	info os.FileInfo
}

// readFiles records every entry of dir, including lock and temporary files,
// so a test can prove that nothing was written, created, or replaced.
func readFiles(t *testing.T, dir string) map[string]fileState {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]fileState{}
	}
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]fileState, len(entries))
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		var data []byte
		if info.Mode().IsRegular() {
			if data, err = os.ReadFile(path); err != nil {
				t.Fatal(err)
			}
		}
		files[entry.Name()] = fileState{data: data, info: info}
	}
	return files
}

// requireSameFiles fails when an entry appeared, vanished, changed bytes, or
// was atomically replaced (a new inode) between the two snapshots.
func requireSameFiles(t *testing.T, before, after map[string]fileState) {
	t.Helper()
	for name, was := range before {
		now, ok := after[name]
		switch {
		case !ok:
			t.Errorf("%s was removed", name)
		case !bytes.Equal(was.data, now.data):
			t.Errorf("%s changed:\nbefore %s\nafter  %s", name, was.data, now.data)
		case !os.SameFile(was.info, now.info) || !was.info.ModTime().Equal(now.info.ModTime()):
			t.Errorf("%s was rewritten with identical bytes", name)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok {
			t.Errorf("%s was created", name)
		}
	}
}

func dataFiles(files map[string]fileState) map[string]fileState {
	result := make(map[string]fileState, len(files))
	for name, state := range files {
		if !strings.HasSuffix(name, ".lock") {
			result[name] = state
		}
	}
	return result
}

func capabilityUserTransport(t *testing.T, wantBearer string) http.RoundTripper {
	t.Helper()
	return oauthDiagnosticTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "tracker.example.test" || !strings.HasSuffix(request.URL.Path, "/users/me") {
			t.Errorf("unexpected request %s", request.URL)
			return nil, errors.New("unexpected request")
		}
		if got := request.Header.Get("Authorization"); got != wantBearer {
			t.Errorf("Authorization=%q, want the stored credential %q", got, wantBearer)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"id":"1-42","login":"alice"}`)), Header: make(http.Header)}, nil
	})
}

func TestSetProfileCapabilitiesKeepsCredentialAndTopology(t *testing.T) {
	tests := []struct {
		name          string
		authenticated bool
		from, to      []profile.Capability
	}{
		{"authenticated widen", true, capsUpdate, capsWide},
		{"authenticated narrow", true, capsWide, capsUpdate},
		{"unauthenticated widen", false, capsUpdate, capsWide},
		{"unauthenticated narrow", false, capsWide, capsUpdate},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			env := newCapabilityEnv(t, test.from, test.authenticated)
			beforeProfile := env.profile(t)
			var beforePolicy writepolicy.Policy
			if test.authenticated {
				beforePolicy = env.policy(t)
			}

			info := env.mustSet(t, test.to)

			if info.State != "applied" || !info.Changed || !slices.Equal(info.Capabilities, capabilityStrings(test.to)) || !slices.Equal(info.PreviousCapabilities, capabilityStrings(test.from)) {
				t.Fatalf("info=%#v", info)
			}
			env.requireNoTrapCalls(t)

			want := withCapabilities(beforeProfile, test.to)
			afterProfile := env.profile(t)
			if !reflect.DeepEqual(afterProfile, want) {
				t.Fatalf("profile changed beyond its capabilities:\nbefore %#v\nafter  %#v", beforeProfile, afterProfile)
			}
			if afterProfile.CredentialGeneration != beforeProfile.CredentialGeneration || (test.authenticated && afterProfile.CredentialGeneration == "") {
				t.Fatalf("credential generation %q -> %q", beforeProfile.CredentialGeneration, afterProfile.CredentialGeneration)
			}

			if !test.authenticated {
				if info.WritePolicy != "absent" {
					t.Errorf("write_policy=%q, want absent", info.WritePolicy)
				}
				if _, err := os.Lstat(env.policyPath()); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("unauthenticated change created the policy registry: %v", err)
				}
				return
			}
			afterPolicy := env.policy(t)
			if !reflect.DeepEqual(afterPolicy.Projects, beforePolicy.Projects) || afterPolicy.Revision != beforePolicy.Revision {
				t.Errorf("policy projects/revision changed: %#v -> %#v", beforePolicy, afterPolicy)
			}
			if afterPolicy.Identity != writepolicy.IdentityFor(afterProfile) || afterPolicy.Identity == beforePolicy.Identity {
				t.Errorf("policy identity=%s, want the new profile identity %s (was %s)", afterPolicy.Identity, writepolicy.IdentityFor(afterProfile), beforePolicy.Identity)
			}
			if info.WritePolicy != "rebound" {
				t.Errorf("write_policy=%q, want rebound", info.WritePolicy)
			}
		})
	}

	// The stored credential is never opened, so it must still bind the changed
	// profile: AuthStatus against YouTrack succeeds, the stored value is
	// untouched, and nothing is saved.
	for _, test := range []struct {
		name     string
		from, to []profile.Capability
	}{
		{"widen", capsUpdate, capsWide},
		{"narrow", capsWide, capsRead},
	} {
		t.Run("stored credential stays valid and unchanged after "+test.name, func(t *testing.T) {
			env := newCapabilityEnv(t, test.from, true)
			const token = "perm:CAPABILITY_CHANGE_SENTINEL"
			bound, err := auth.BindCredential(auth.Credential{Kind: auth.CredentialPermanentToken, PermanentToken: token}, env.profile(t))
			if err != nil {
				t.Fatal(err)
			}
			store := &oauthCredentialStore{value: bound, exists: true}
			env.service.Credentials = store
			env.service.HTTP = capabilityUserTransport(t, "Bearer "+token)
			stored := bound
			stored.Capabilities = slices.Clone(bound.Capabilities)

			env.mustSet(t, test.to)

			status, err := env.service.AuthStatus(t.Context(), "work", true)
			if err != nil || status.State != "valid" || !slices.Equal(status.Profile.Capabilities, test.to) {
				t.Fatalf("status=%#v err=%v", status, err)
			}
			if !reflect.DeepEqual(store.value, stored) {
				t.Fatalf("stored credential changed:\nbefore %#v\nafter  %#v", stored, store.value)
			}
			if store.saveCalls != 0 {
				t.Fatalf("credential store saved %d times", store.saveCalls)
			}
		})
	}
}

// A refresh after a capability change rewrites the credential, so it must keep
// the capability list and identity the credential was bound with: only the
// profile owns the current list.
func TestRefreshAfterCapabilityChangeKeepsTheRecordedBinding(t *testing.T) {
	fixture := newRefreshPrecheckFixture(t, time.Unix(1_700_000_000, 0).UTC(), nil)
	registryDir := filepath.Dir(fixture.service.Profiles.Path())
	fixture.service.Policies = writepolicy.NewRegistry(filepath.Join(registryDir, "write-policies.json"))
	recorder := &saveRecorder{oauthCredentialStore: fixture.store}
	fixture.service.Credentials = recorder
	original := fixture.store.value
	originalCapabilities := slices.Clone(original.Capabilities)

	widened := []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueCreate, profile.CapabilityIssueUpdate}
	if _, err := fixture.service.SetProfileCapabilities(t.Context(), "work", widened, true); err != nil {
		t.Fatal(err)
	}
	if len(recorder.saved) != 0 {
		t.Fatalf("capability change saved a credential %d times", len(recorder.saved))
	}

	status, err := fixture.service.AuthStatus(t.Context(), "work", true)
	if err != nil || status.State != "valid" {
		t.Fatalf("status=%#v err=%v", status, err)
	}
	if len(recorder.saved) != 2 || *fixture.requests != 1 {
		t.Fatalf("saves=%d token requests=%d, want a refresh with 2 and 1", len(recorder.saved), *fixture.requests)
	}
	for index, saved := range recorder.saved {
		if !slices.Equal(saved.Capabilities, originalCapabilities) || saved.ProfileIdentity != original.ProfileIdentity || saved.Generation != original.Generation {
			t.Errorf("save %d rebound the credential: capabilities=%v identity=%s", index, saved.Capabilities, saved.ProfileIdentity)
		}
	}
	current, err := fixture.service.Profiles.Get(t.Context(), "work")
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.ValidateCredentialBinding(fixture.store.value, current); err != nil || !slices.Equal(current.Capabilities, widened) {
		t.Fatalf("refreshed credential no longer binds the profile: %v capabilities=%v", err, current.Capabilities)
	}
}

func TestSetProfileCapabilitiesValidation(t *testing.T) {
	valid := capsWide
	tests := []struct {
		name    string
		profile string
		values  []profile.Capability
		reason  string
		code    errx.Code
	}{
		{"empty list", "work", nil, "PROFILE_CAPABILITIES_INVALID", errx.CodeUsage},
		{"missing read", "work", []profile.Capability{profile.CapabilityIssueUpdate}, "PROFILE_CAPABILITIES_INVALID", errx.CodeUsage},
		{"read not first", "work", []profile.Capability{profile.CapabilityIssueUpdate, profile.CapabilityRead}, "PROFILE_CAPABILITIES_INVALID", errx.CodeUsage},
		{"duplicate read", "work", []profile.Capability{profile.CapabilityRead, profile.CapabilityRead}, "PROFILE_CAPABILITIES_INVALID", errx.CodeUsage},
		{"duplicate write capability", "work", []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate, profile.CapabilityIssueUpdate}, "PROFILE_CAPABILITIES_INVALID", errx.CodeUsage},
		{"non canonical order", "work", []profile.Capability{profile.CapabilityRead, profile.CapabilityCommentAdd, profile.CapabilityIssueUpdate}, "PROFILE_CAPABILITIES_INVALID", errx.CodeUsage},
		{"unknown capability", "work", []profile.Capability{profile.CapabilityRead, "issue-delete"}, "PROFILE_CAPABILITIES_INVALID", errx.CodeUsage},
		{"unknown profile", "ghost", valid, "NOT_FOUND_PROFILE", errx.CodeNotFound},
		{"invalid profile name", "bad name", valid, "USAGE", errx.CodeUsage},
		{"empty profile name", "", valid, "PROFILE_REQUIRED", errx.CodeUsage},
	}
	for _, test := range tests {
		for _, apply := range []bool{false, true} {
			if apply && test.reason == "NOT_FOUND_PROFILE" {
				continue // covered with its own failure attribution below
			}
			mode := "dry-run"
			if apply {
				mode = "apply"
			}
			t.Run(test.name+" "+mode, func(t *testing.T) {
				env := newCapabilityEnv(t, capsUpdate, true)
				before := readFiles(t, env.configDir)

				info, err := env.service.SetProfileCapabilities(t.Context(), test.profile, test.values, apply)

				requireCapabilityError(t, err, test.reason, test.code)
				if !reflect.DeepEqual(info, ProfileCapabilitiesInfo{}) {
					t.Errorf("failed call returned info %#v", info)
				}
				requireSameFiles(t, before, readFiles(t, env.configDir))
				env.requireNoTrapCalls(t)
			})
		}
	}
}

// A mistyped --profile must leave no trace: reads already refuse to create a
// lock for an unregistered profile, and the plan requires the same here.
func TestSetProfileCapabilitiesUnknownProfileCreatesNothing(t *testing.T) {
	for _, apply := range []bool{false, true} {
		mode := map[bool]string{false: "dry-run", true: "apply"}[apply]
		t.Run("no state directory "+mode, func(t *testing.T) {
			stateDir := filepath.Join(t.TempDir(), "state")
			service := &Service{
				Profiles: profile.NewRegistry(filepath.Join(stateDir, "profiles.json")),
				Policies: writepolicy.NewRegistry(filepath.Join(stateDir, "write-policies.json")),
			}
			_, err := service.SetProfileCapabilities(t.Context(), "ghost", capsWide, apply)
			requireCapabilityError(t, err, "NOT_FOUND_PROFILE", errx.CodeNotFound)
			if _, statErr := os.Lstat(stateDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("an unknown profile created the state directory: %v", statErr)
			}
		})
		t.Run("no lock file beside an existing registry "+mode, func(t *testing.T) {
			env := newCapabilityEnv(t, capsUpdate, true)
			before := readFiles(t, env.configDir)
			_, err := env.service.SetProfileCapabilities(t.Context(), "ghost", capsWide, apply)
			requireCapabilityError(t, err, "NOT_FOUND_PROFILE", errx.CodeNotFound)
			requireSameFiles(t, before, readFiles(t, env.configDir))
		})
	}
}

func TestSetProfileCapabilitiesDryRunWritesNothing(t *testing.T) {
	tests := []struct {
		name        string
		target      []profile.Capability
		wantState   string
		wantChanged bool
		wantPolicy  string
		wantRead    string
		wantWrite   string
	}{
		{"widen", capsWide, "validated_not_applied", true, "rebound", "rebound", "rebound"},
		{"narrow to read", capsRead, "validated_not_applied", true, "rebound", "rebound", "stale"},
		{"unchanged", capsUpdate, "unchanged", false, "already_bound", "already_bound", "already_bound"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			env := newCapabilityEnv(t, capsUpdate, true)
			env.saveDefaults(t, "work", "work")
			before := readFiles(t, env.configDir)

			info, err := env.set(test.target, false, t)
			if err != nil {
				t.Fatal(err)
			}

			if info.State != test.wantState || info.Changed != test.wantChanged || info.WritePolicy != test.wantPolicy || info.ReadDefault != test.wantRead || info.WriteDefault != test.wantWrite {
				t.Fatalf("preview=%#v", info)
			}
			if !slices.Equal(info.Capabilities, capabilityStrings(test.target)) || !slices.Equal(info.PreviousCapabilities, capabilityStrings(capsUpdate)) {
				t.Fatalf("preview capabilities=%v previous=%v", info.Capabilities, info.PreviousCapabilities)
			}
			requireSameFiles(t, before, readFiles(t, env.configDir))
			env.requireNoTrapCalls(t)
		})
	}

	t.Run("no defaults file and no policy are not created", func(t *testing.T) {
		env := newCapabilityEnv(t, capsUpdate, false)
		before := readFiles(t, env.configDir)
		info, err := env.set(capsWide, false, t)
		if err != nil || info.WritePolicy != "absent" || info.ReadDefault != "not_selected" || info.WriteDefault != "not_selected" {
			t.Fatalf("preview=%#v err=%v", info, err)
		}
		requireSameFiles(t, before, readFiles(t, env.configDir))
	})
}

func TestSetProfileCapabilitiesUnchangedListWritesNothing(t *testing.T) {
	tests := []struct {
		name       string
		prepare    func(t *testing.T, env *capabilityEnv)
		wantPolicy string
		wantRead   string
		wantWrite  string
	}{
		{"bound policy and defaults", func(t *testing.T, env *capabilityEnv) { env.saveDefaults(t, "work", "work") }, "already_bound", "already_bound", "already_bound"},
		{"no defaults", func(*testing.T, *capabilityEnv) {}, "already_bound", "not_selected", "not_selected"},
		{"stale defaults stay untouched", func(t *testing.T, env *capabilityEnv) {
			stale := strings.Repeat("a", 64)
			if _, err := env.service.Profiles.UpdateDefaults(t.Context(), func(profile.Defaults) (profile.Defaults, error) {
				return profile.Defaults{Version: 1, Read: &profile.DefaultSlot{ProfileName: "work", ProfileIdentitySHA256: stale}}, nil
			}); err != nil {
				t.Fatal(err)
			}
		}, "already_bound", "stale", "not_selected"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			env := newCapabilityEnv(t, capsUpdate, true)
			test.prepare(t, env)
			before := dataFiles(readFiles(t, env.configDir))

			info, err := env.set(slices.Clone(capsUpdate), true, t)
			if err != nil {
				t.Fatal(err)
			}

			if info.State != "unchanged" || info.Changed || info.WritePolicy != test.wantPolicy || info.ReadDefault != test.wantRead || info.WriteDefault != test.wantWrite {
				t.Fatalf("info=%#v", info)
			}
			requireSameFiles(t, before, dataFiles(readFiles(t, env.configDir)))
			env.requireNoTrapCalls(t)
		})
	}
}

func TestNarrowToReadKeepsPolicyRebound(t *testing.T) {
	env := newCapabilityEnv(t, capsUpdate, true)
	policyBefore := env.policy(t)

	info := env.mustSet(t, capsRead)

	if info.WritePolicy != "rebound" {
		t.Fatalf("write_policy=%q", info.WritePolicy)
	}
	narrowed := env.profile(t)
	policy := env.policy(t)
	if policy.Identity != writepolicy.IdentityFor(narrowed) || policy.Revision != policyBefore.Revision || !reflect.DeepEqual(policy.Projects, policyBefore.Projects) {
		t.Fatalf("policy=%#v, want it rebound to the read-only profile with revision %d", policy, policyBefore.Revision)
	}

	projects := []writepolicy.Project{{ID: "0-1", Key: "APP"}}
	_, err := env.service.PreviewPolicy(t.Context(), "work", projects)
	requireCapabilityError(t, err, "WRITE_CAPABILITY_REQUIRED", errx.CodePermission)
	_, err = env.service.SetPolicy(t.Context(), "work", projects)
	requireCapabilityError(t, err, "WRITE_CAPABILITY_REQUIRED", errx.CodePermission)
	shown, err := env.service.GetPolicyInfo(t.Context(), "work")
	if err != nil || len(shown.Projects) != len(policyBefore.Projects) {
		t.Fatalf("GetPolicyInfo()=%#v err=%v, want the kept allowlist", shown, err)
	}
	if after := env.policy(t); !reflect.DeepEqual(after, policy) {
		t.Fatalf("refused SetPolicy changed the policy: %#v", after)
	}

	env.mustSet(t, capsUpdate)

	if restored := env.policy(t); restored.Identity != policyBefore.Identity || restored.Revision != policyBefore.Revision || !reflect.DeepEqual(restored.Projects, policyBefore.Projects) {
		t.Fatalf("widening back left policy %#v, want %#v with no allow-projects step", restored, policyBefore)
	}
	if _, err := env.service.GetPolicy(t.Context(), "work"); err != nil {
		t.Fatalf("policy is not bound after widening back: %v", err)
	}
	env.requireNoTrapCalls(t)
}

// A profile lock the user cannot open is a local access problem the caller
// fixes with permissions (exit 8), never an INTERNAL failure. The dry run takes
// no lock and reads only owner-checked files, so it has no denial to map here.
func TestSetProfileCapabilitiesMapsDeniedLocalStateToPermission(t *testing.T) {
	skipWithoutEnforcedModes(t)
	env := newCapabilityEnv(t, capsUpdate, true)
	if err := os.WriteFile(env.profilesPath()+".profile-work.lock", nil, 0o000); err != nil {
		t.Fatal(err)
	}

	_, err := env.set(capsWide, true, t)

	requireCapabilityError(t, err, "LOCAL_STATE_ACCESS_DENIED", errx.CodePermission)
	env.requireNoTrapCalls(t)
}
