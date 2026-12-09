package writepolicy

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRebind(t *testing.T) {
	ctx := context.Background()
	oldID := strings.Repeat("a", 64)
	newID := strings.Repeat("b", 64)
	otherID := strings.Repeat("c", 64)
	projects := []Project{{ID: "0-1", Key: "CORE"}}

	// setup seeds the registry for profile "work" (policy under work, plus an
	// untouched policy for "other") and returns the registry and file path.
	setup := func(t *testing.T, workIdentity string, withWork bool) (*Registry, string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config", "write-policies.json")
		registry := NewRegistry(path)
		if _, err := registry.Set(ctx, policyProfile("other"), []Project{{ID: "0-9", Key: "OTH"}}); err != nil {
			t.Fatal(err)
		}
		if withWork {
			if _, err := registry.Set(ctx, policyProfile("work"), projects); err != nil {
				t.Fatal(err)
			}
			if _, err := registry.Set(ctx, policyProfile("work"), projects); err != nil { // revision 2
				t.Fatal(err)
			}
			// Force the stored identity to the scenario value.
			file, err := registry.read()
			if err != nil {
				t.Fatal(err)
			}
			for i := range file.Policies {
				if file.Policies[i].Profile == "work" {
					file.Policies[i].Identity = workIdentity
				}
			}
			if err := registry.write(file); err != nil {
				t.Fatal(err)
			}
		}
		return registry, path
	}
	rebind := func(registry *Registry, name, from, to string) (RebindOutcome, error) {
		var outcome RebindOutcome
		err := registry.WithPolicyLock(ctx, name, func() error {
			var rebindErr error
			outcome, rebindErr = registry.Rebind(ctx, name, from, to)
			return rebindErr
		})
		return outcome, err
	}

	t.Run("absent with no registry file creates nothing", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "config")
		path := filepath.Join(dir, "write-policies.json")
		registry := NewRegistry(path)
		outcome, err := registry.Rebind(ctx, "work", oldID, newID)
		if err != nil || outcome != RebindAbsent {
			t.Fatalf("outcome=%q err=%v", outcome, err)
		}
		if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("registry file created: %v", statErr)
		}
		if _, statErr := os.Stat(dir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("config dir created: %v", statErr)
		}
	})

	t.Run("absent when file holds only another profile leaves bytes identical", func(t *testing.T) {
		registry, path := setup(t, oldID, false)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		outcome, err := rebind(registry, "work", oldID, newID)
		if err != nil || outcome != RebindAbsent {
			t.Fatalf("outcome=%q err=%v", outcome, err)
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) {
			t.Fatalf("file changed:\n%s\n%s", before, after)
		}
	})

	t.Run("from to rewrites identity only", func(t *testing.T) {
		registry, path := setup(t, oldID, true)
		otherBefore, err := registry.Get(ctx, "other")
		if err != nil {
			t.Fatal(err)
		}
		before, err := registry.Get(ctx, "work")
		if err != nil || before.Revision != 2 {
			t.Fatalf("seed=%#v err=%v", before, err)
		}
		outcome, err := rebind(registry, "work", oldID, newID)
		if err != nil || outcome != RebindRebound {
			t.Fatalf("outcome=%q err=%v", outcome, err)
		}
		after, err := registry.Get(ctx, "work")
		if err != nil {
			t.Fatal(err)
		}
		if after.Identity != newID || after.Revision != before.Revision || len(after.Projects) != 1 || after.Projects[0] != projects[0] || after.Profile != "work" {
			t.Fatalf("after=%#v before=%#v", after, before)
		}
		otherAfter, err := registry.Get(ctx, "other")
		if err != nil || otherAfter.Identity != otherBefore.Identity || otherAfter.Revision != otherBefore.Revision || otherAfter.Projects[0] != otherBefore.Projects[0] {
			t.Fatalf("other policy changed: %#v -> %#v err=%v", otherBefore, otherAfter, err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("mode=%v err=%v", info, err)
		}
	})

	t.Run("already bound to target does not write", func(t *testing.T) {
		registry, path := setup(t, newID, true)
		before, _ := os.ReadFile(path)
		outcome, err := rebind(registry, "work", oldID, newID)
		if err != nil || outcome != RebindAlreadyBound {
			t.Fatalf("outcome=%q err=%v", outcome, err)
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) {
			t.Fatal("file changed")
		}
	})

	t.Run("other identity is stale and does not write", func(t *testing.T) {
		registry, path := setup(t, otherID, true)
		before, _ := os.ReadFile(path)
		outcome, err := rebind(registry, "work", oldID, newID)
		if err != nil || outcome != RebindStale {
			t.Fatalf("outcome=%q err=%v", outcome, err)
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) {
			t.Fatal("file changed")
		}
	})

	for _, test := range []struct {
		name     string
		from, to string
	}{
		{name: "short from digest", from: "abc", to: newID},
		{name: "uppercase from digest", from: strings.Repeat("A", 64), to: newID},
		{name: "empty to digest", from: oldID, to: ""},
		{name: "non hex to digest", from: oldID, to: strings.Repeat("z", 64)},
	} {
		t.Run("malformed digest rejected: "+test.name, func(t *testing.T) {
			registry, path := setup(t, oldID, true)
			before, _ := os.ReadFile(path)
			if _, err := registry.Rebind(ctx, "work", test.from, test.to); !errors.Is(err, ErrInvalid) {
				t.Fatalf("error=%v, want ErrInvalid", err)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("file changed")
			}
		})
	}

	t.Run("invalid profile name is rejected", func(t *testing.T) {
		registry, path := setup(t, oldID, true)
		before, _ := os.ReadFile(path)
		for _, name := range []string{"", "Bad Name", "../x"} {
			if outcome, err := registry.Rebind(ctx, name, oldID, newID); err == nil || outcome != "" {
				t.Fatalf("name %q: outcome=%q err=%v", name, outcome, err)
			}
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) {
			t.Fatal("file changed")
		}
	})
}
