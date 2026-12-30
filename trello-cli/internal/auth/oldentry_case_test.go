package auth

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOldEntryUnaccountedIgnoresCase(t *testing.T) {
	tests := []struct {
		name     string
		registry string
		logout   string
		want     bool
	}{
		{"unmarked other spelling", `{"version":1,"accounts":["Work"]}`, "work", true},
		{"marked other spelling", `{"version":1,"accounts":["Work"],"noOldEntry":["Work"]}`, "work", false},
		{"unrelated name", `{"version":1,"accounts":["Work"]}`, "home", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "accounts.json")
			if err := os.WriteFile(path, []byte(tc.registry), 0o600); err != nil {
				t.Fatal(err)
			}
			registry := &Registry{path: path}
			if got := registry.OldEntryUnaccounted(tc.logout); got != tc.want {
				t.Fatalf("OldEntryUnaccounted(%q) = %v, want %v", tc.logout, got, tc.want)
			}
		})
	}
}
