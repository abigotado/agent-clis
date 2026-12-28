package operatorwrite

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// These hashes pin the complete canonical wire bytes captured before the
// comment-delete schema extension. The v2 values are derived from each stored
// v1 plan by changing only its plan version, removing expiry, and recomputing
// its digest; random plan IDs are deliberately not involved.
func TestPlanWireCompatibilityGoldens(t *testing.T) {
	tests := []struct {
		name, fixture, v1BytesSHA256, v1PlanSHA256, v2BytesSHA256, v2PlanSHA256 string
		kind                                                                    Kind
	}{
		{"comment add preserves v1 and v2 canonical bytes", "plan-v1-comment-add.json", "a8ebe6bbb8e2c9604ccb740f5925f71ebb2fd34cde0f475bbe1b81d279666e61", "59f6c28b159d87c251093e1ff81fe4577a8d455a05762e0eb5c02556bb471491", "a6907c40bb992d9559ac513c3b05cc61dd20edd12a6771a2fc135f2dd911abee", "a685384bed1053535b5233b1e86c43c85482f42c4d49bff0d3effaa4c01caac4", KindCommentAdd},
		{"issue create preserves v1 and v2 canonical bytes", "plan-v1-issue-create.json", "47a126025aa54194a5bfb74c37b4130715f092a2fb656fe9baa859ea9fe9cb35", "1522e70be785de687c3a4d5e3f7fbf2383297d9a6875debbc3ee0a45b8918ec7", "eeaeb15289578274fc47d830b99478d7f6ab1b8aa6e4294624911acc95b23d30", "1a8acfb8a02b56359dd6ea27a2f849ab334fbc9296ca7c61efcbe0cbe846131c", KindIssueCreate},
		{"issue update preserves v1 and v2 canonical bytes", "plan-v1-issue-update.json", "037c5d5ea1a0f5ada3289f4d2a73564fe5cae21a96ab9a75beb2fe6827317904", "2a45cb2b83f451bf5c46a6c3d8ab721b2ff724f952c2790889c815541a2fb56e", "e7eba6ac58e857c03262f2e31ea13b37f90a2a8e2caa7be1c845477c8fec4d53", "be4a0d17e832ef71893935edfde844fa01b5e7d83113f0068a1b100379fb0afa", KindIssueUpdate},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", test.fixture))
			if err != nil {
				t.Fatal(err)
			}
			if got := wireSHA256(raw); got != test.v1BytesSHA256 {
				t.Fatalf("v1 frozen bytes sha256=%s, want %s", got, test.v1BytesSHA256)
			}
			v1, err := DecodePlan(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("DecodePlan(v1): %v", err)
			}
			if v1.Version != LegacyPlanVersion1 || v1.SHA256 != test.v1PlanSHA256 || v1.Snapshot.Kind != test.kind || PlanLifetime(v1.Version) != LegacyPlanLifetime {
				t.Fatalf("v1 plan=%#v", v1)
			}
			v1Bytes, err := json.Marshal(v1)
			if err != nil {
				t.Fatal(err)
			}
			v1Canonical := bytes.TrimSuffix(raw, []byte("\n"))
			if !bytes.Equal(v1Bytes, v1Canonical) {
				t.Fatalf("v1 canonical bytes changed:\nwant %s\n got %s", v1Canonical, v1Bytes)
			}

			v2 := v1
			v2.Version, v2.ExpiresAt, v2.SHA256 = PlanVersion2, time.Time{}, ""
			v2.SHA256, err = digest(v2)
			if err != nil {
				t.Fatal(err)
			}
			if v2.SHA256 != test.v2PlanSHA256 || PlanLifetime(v2.Version) != CurrentPlanLifetime {
				t.Fatalf("v2 digest/lifetime=%q/%q, want %q/%q", v2.SHA256, PlanLifetime(v2.Version), test.v2PlanSHA256, CurrentPlanLifetime)
			}
			if err := ValidatePlan(v2); err != nil {
				t.Fatalf("ValidatePlan(v2): %v", err)
			}
			v2Bytes, err := json.Marshal(v2)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(v2Bytes, []byte(`"expires_at"`)) {
				t.Fatalf("v2 retained legacy expiry: %s", v2Bytes)
			}
			if got := wireSHA256(v2Bytes); got != test.v2BytesSHA256 {
				t.Fatalf("v2 frozen bytes sha256=%s, want %s", got, test.v2BytesSHA256)
			}
			decoded, err := DecodePlan(bytes.NewReader(v2Bytes))
			if err != nil {
				t.Fatalf("DecodePlan(v2): %v", err)
			}
			decodedBytes, err := json.Marshal(decoded)
			if err != nil || !bytes.Equal(decodedBytes, v2Bytes) {
				t.Fatalf("v2 decode bytes=%s err=%v", decodedBytes, err)
			}
		})
	}
}

func wireSHA256(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
