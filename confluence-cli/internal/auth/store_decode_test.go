package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestDecodeCredentialValueFailureClassification(t *testing.T) {
	identity := strings.Repeat("a", 64)
	generation := strings.Repeat("A", 43)
	payload := func(version, identity, generation, token string) []byte {
		return []byte(credentialPayloadPrefix + `{"version":` + version + `,"profile_identity":"` + identity +
			`","generation":"` + generation + `","capabilities":["read"],"token":"` + token + `"}`)
	}
	valid := payload("1", identity, generation, "token")
	if _, err := decodeCredentialValue(valid); err != nil {
		t.Fatalf("base payload must decode, so each case fails for its own reason: %v", err)
	}
	tests := []struct {
		name      string
		value     []byte
		wantToken bool
	}{
		{"empty value is a token error", nil, true},
		{"oversized value is a token error", []byte(strings.Repeat("a", maxStoredCredentialBytes+1)), true},
		{"legacy token with newline is a token error", []byte("token\n"), true},
		{"legacy token over the limit is a token error", []byte(strings.Repeat("a", MaxTokenBytes+1)), true},
		{"payload with empty token is a token error", payload("1", identity, generation, ""), true},
		{"unparseable payload is not a token error", []byte(credentialPayloadPrefix + "{"), false},
		{"unknown payload field is not a token error", []byte(credentialPayloadPrefix + `{"extra":true}`), false},
		{"trailing data is not a token error", append(append([]byte(nil), valid...), "{}"...), false},
		{"unsupported version is not a token error", payload("2", identity, generation, "token"), false},
		{"bad identity binding is not a token error", payload("1", "bad", generation, "token"), false},
		{"bad generation binding is not a token error", payload("1", identity, "bad", "token"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeCredentialValue(tt.value)
			if !errors.Is(err, ErrStoredCredentialInvalid) {
				t.Fatalf("error = %v, want ErrStoredCredentialInvalid", err)
			}
			if got := errors.Is(err, ErrInvalidToken); got != tt.wantToken {
				t.Fatalf("errors.Is(%v, ErrInvalidToken) = %t, want %t", err, got, tt.wantToken)
			}
		})
	}
}
