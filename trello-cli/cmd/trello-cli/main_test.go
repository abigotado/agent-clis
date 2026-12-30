package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
)

func TestRunHardensBeforeExecuting(t *testing.T) {
	succeed := func() error { return nil }
	tests := []struct {
		name    string
		harden  func() error
		execute func() errx.Code
		want    errx.Code
		// wantExecuted is whether the command tree ran.
		wantExecuted bool
		wantEnvelope bool
		wantStderr   string
	}{
		{
			name:         "hardening succeeds and the command's code is returned",
			harden:       succeed,
			execute:      func() errx.Code { return errx.CodeAmbiguous },
			want:         errx.CodeAmbiguous,
			wantExecuted: true,
		},
		{
			name:         "hardening fails and no command runs",
			harden:       func() error { return errors.New("status 1") },
			execute:      func() errx.Code { return errx.CodeOK },
			want:         errx.CodeInternal,
			wantEnvelope: true,
		},
		{
			name:         "a panicking command is internal, not usage",
			harden:       succeed,
			execute:      func() errx.Code { panic("simulated defect") },
			want:         errx.CodeInternal,
			wantExecuted: true,
			wantStderr:   "simulated defect",
		},
		{
			name:       "a panicking hardening step runs no command",
			harden:     func() error { panic("hardening defect") },
			execute:    func() errx.Code { return errx.CodeOK },
			want:       errx.CodeInternal,
			wantStderr: "hardening defect",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			var steps []string
			got := run(
				func() error { steps = append(steps, "harden"); return tt.harden() },
				func() errx.Code { steps = append(steps, "execute"); return tt.execute() },
				&stdout, &stderr,
			)

			if got != tt.want {
				t.Errorf("exit code = %d, want %d", got, tt.want)
			}
			want := []string{"harden"}
			if tt.wantExecuted {
				want = append(want, "execute")
			}
			if !slices.Equal(steps, want) {
				t.Errorf("steps = %v, want %v", steps, want)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to mention %q", stderr.String(), tt.wantStderr)
			}
			if !tt.wantEnvelope {
				if stdout.Len() != 0 {
					t.Errorf("stdout = %q, want nothing from run itself", stdout.String())
				}
				return
			}
			var envelope struct {
				OK    *bool `json:"ok"`
				V     int   `json:"v"`
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
				Hint string `json:"hint"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
				t.Fatalf("stdout is not an envelope: %v\n%s", err, stdout.String())
			}
			if envelope.OK == nil || *envelope.OK || envelope.V != errx.EnvelopeVersion || envelope.Error.Code != "INTERNAL" {
				t.Errorf("envelope = %s", stdout.String())
			}
			if envelope.Hint != "report this error; do not retry unchanged" {
				t.Errorf("hint = %q", envelope.Hint)
			}
		})
	}
}
