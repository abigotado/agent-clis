package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/abigotado/agent-clis/confluence-cli/internal/errx"
	"github.com/abigotado/agent-clis/confluence-cli/internal/output"
)

func TestRunWithRecoveryMapsPanicToInternalEnvelope(t *testing.T) {
	var stdout bytes.Buffer
	code := runWithRecovery(func() errx.Code {
		panic("PANIC_SENTINEL")
	}, &stdout)
	if code != errx.CodeInternal {
		t.Fatalf("code=%d want=%d", code, errx.CodeInternal)
	}
	var envelope output.Envelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.OK || envelope.Error == nil || envelope.Error.Code != "INTERNAL" || bytes.Contains(stdout.Bytes(), []byte("PANIC_SENTINEL")) {
		t.Fatalf("panic envelope = %s", stdout.String())
	}
}

func TestRunRefusesToExecuteWhenHardeningFails(t *testing.T) {
	tests := []struct {
		name        string
		err         error
		wantMessage string
	}{
		{
			name:        "status",
			err:         fmt.Errorf("OS_SENTINEL: %w", &hardeningError{status: 22}),
			wantMessage: "the process could not lower its core-dump limit (status 22)",
		},
		{
			name:        "no status",
			err:         &hardeningError{},
			wantMessage: "the process could not lower its core-dump limit",
		},
		{
			name:        "foreign error",
			err:         errors.New("OS_SENTINEL"),
			wantMessage: "the process could not lower its core-dump limit",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout bytes.Buffer
			executed := false
			code := run(
				func() error { return test.err },
				func() errx.Code { executed = true; return errx.CodeOK },
				&stdout,
			)
			if executed {
				t.Fatal("execute ran after a hardening failure")
			}
			if code != errx.CodeInternal {
				t.Fatalf("code=%d want=%d", code, errx.CodeInternal)
			}
			decoder := json.NewDecoder(&stdout)
			var envelope output.Envelope
			if err := decoder.Decode(&envelope); err != nil {
				t.Fatal(err)
			}
			if decoder.More() {
				t.Fatal("stdout holds more than one envelope")
			}
			if envelope.OK || envelope.Error == nil || envelope.Error.Code != "INTERNAL" || envelope.Error.Message != test.wantMessage {
				t.Fatalf("envelope = %+v error = %+v", envelope, envelope.Error)
			}
			if strings.Contains(envelope.Error.Message+envelope.Hint, "OS_SENTINEL") {
				t.Fatalf("operating-system text leaked: %+v", envelope)
			}
		})
	}
}

func TestRunExecutesAfterHardening(t *testing.T) {
	var stdout bytes.Buffer
	var calls []string
	code := run(
		func() error { calls = append(calls, "harden"); return nil },
		func() errx.Code { calls = append(calls, "execute"); return errx.CodeNotFound },
		&stdout,
	)
	if got := strings.Join(calls, ","); got != "harden,execute" {
		t.Fatalf("calls = %q", got)
	}
	if code != errx.CodeNotFound || stdout.Len() != 0 {
		t.Fatalf("code=%d stdout=%q", code, stdout.String())
	}
}
