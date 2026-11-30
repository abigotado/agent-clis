package auth

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/endpoint"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/profile"
)

func TestValidateCredentialBindingIgnoresCapabilityDrift(t *testing.T) {
	const (
		forged   = "0000000000000000000000000000000000000000000000000000000000000000"
		otherGen = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	)
	recorded := []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate}
	tests := []struct {
		name     string
		mutate   func(t *testing.T, p *profile.Profile, c *Credential)
		mismatch bool
		invalid  bool
	}{
		{name: "equal capabilities bind", mutate: func(*testing.T, *profile.Profile, *Credential) {}},
		{name: "profile widened after binding is accepted", mutate: func(_ *testing.T, p *profile.Profile, _ *Credential) {
			p.Capabilities = []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate, profile.CapabilityCommentAdd, profile.CapabilityIssueTag}
		}},
		{name: "profile narrowed after binding is accepted", mutate: func(_ *testing.T, p *profile.Profile, _ *Credential) {
			p.Capabilities = []profile.Capability{profile.CapabilityRead}
		}},
		{name: "generation differs is a mismatch", mismatch: true, mutate: func(_ *testing.T, p *profile.Profile, _ *Credential) {
			p.CredentialGeneration = otherGen
		}},
		{name: "account id differs is a mismatch", mismatch: true, mutate: func(_ *testing.T, p *profile.Profile, _ *Credential) {
			p.ExpectedAccountID = "1-43"
		}},
		{name: "login differs is a mismatch", mismatch: true, mutate: func(_ *testing.T, p *profile.Profile, _ *Credential) {
			p.ExpectedLogin = "bob"
		}},
		{name: "service url differs is a mismatch", mismatch: true, mutate: func(t *testing.T, p *profile.Profile, _ *Credential) {
			service := "https://other.example.test"
			mcp, err := endpoint.CanonicalMCPURL(service)
			if err != nil {
				t.Fatal(err)
			}
			p.ServiceURL, p.RESTBaseURL, p.MCPURL = service, service+"/api", mcp
		}},
		{name: "oauth client id differs is a mismatch", mismatch: true, mutate: func(_ *testing.T, p *profile.Profile, _ *Credential) {
			p.OAuth.ClientID = "other-client"
		}},
		{name: "executor and assurance differ is a mismatch", mismatch: true, mutate: func(_ *testing.T, p *profile.Profile, _ *Credential) {
			p.Executor, p.Assurance = profile.ExecutorCustomMCPAtomic, profile.AssuranceStrictAtomic
		}},
		{name: "forged profile identity is a mismatch", mismatch: true, mutate: func(_ *testing.T, _ *profile.Profile, c *Credential) {
			c.ProfileIdentity = forged
		}},
		{name: "forged identity with widened profile is a mismatch", mismatch: true, mutate: func(_ *testing.T, p *profile.Profile, c *Credential) {
			p.Capabilities = append(slices.Clone(p.Capabilities), profile.CapabilityIssueTag)
			c.ProfileIdentity = forged
		}},
		{name: "non canonical recorded capabilities are rejected", invalid: true, mutate: func(_ *testing.T, _ *profile.Profile, c *Credential) {
			c.Capabilities = []profile.Capability{profile.CapabilityIssueUpdate, profile.CapabilityRead}
		}},
		{name: "recorded capabilities without read are rejected", invalid: true, mutate: func(_ *testing.T, _ *profile.Profile, c *Credential) {
			c.Capabilities = []profile.Capability{profile.CapabilityIssueUpdate}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			base := authTestProfile(t)
			base.Capabilities = slices.Clone(recorded)
			credential, err := BindCredential(Credential{Kind: CredentialPermanentToken, PermanentToken: "sentinel"}, base)
			if err != nil {
				t.Fatal(err)
			}
			selected := base
			selected.Capabilities = slices.Clone(base.Capabilities)
			test.mutate(t, &selected, &credential)
			before := slices.Clone(selected.Capabilities)

			err = ValidateCredentialBinding(credential, selected)
			switch {
			case test.mismatch:
				if !errors.Is(err, ErrCredentialBindingMismatch) {
					t.Fatalf("error = %v, want ErrCredentialBindingMismatch", err)
				}
			case test.invalid:
				if err == nil || errors.Is(err, ErrCredentialBindingMismatch) {
					t.Fatalf("error = %v, want a validation error", err)
				}
			default:
				if err != nil {
					t.Fatalf("error = %v, want nil", err)
				}
			}
			if !slices.Equal(selected.Capabilities, before) {
				t.Fatalf("caller capabilities mutated: %v, want %v", selected.Capabilities, before)
			}
		})
	}
}

func TestValidateCredentialBindingDoesNotAliasProfileCapabilities(t *testing.T) {
	base := authTestProfile(t)
	credential, err := BindCredential(Credential{Kind: CredentialPermanentToken, PermanentToken: "sentinel"}, base)
	if err != nil {
		t.Fatal(err)
	}
	selected := base
	selected.Capabilities = []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate, profile.CapabilityCommentAdd}
	recorded := slices.Clone(credential.Capabilities)
	if err := ValidateCredentialBinding(credential, selected); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(credential.Capabilities, recorded) {
		t.Fatalf("credential capabilities mutated: %v", credential.Capabilities)
	}
	if strings.Join(capabilityStrings(selected.Capabilities), ",") != "read,issue-update,comment-add" {
		t.Fatalf("profile capabilities mutated: %v", selected.Capabilities)
	}
}

func capabilityStrings(values []profile.Capability) []string {
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = string(value)
	}
	return out
}
