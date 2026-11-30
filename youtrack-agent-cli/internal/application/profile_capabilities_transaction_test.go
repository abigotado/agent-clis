package application

import (
	"errors"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/errx"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/profile"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/writepolicy"
)

func (env *capabilityEnv) setSlots(t *testing.T, read, write *profile.DefaultSlot) {
	t.Helper()
	if _, err := env.service.Profiles.UpdateDefaults(t.Context(), func(saved profile.Defaults) (profile.Defaults, error) {
		saved.Version, saved.Read, saved.Write = 1, read, write
		return saved, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func selectionSlot(value profile.Profile) *profile.DefaultSlot {
	return &profile.DefaultSlot{ProfileName: value.Name, ProfileIdentitySHA256: profile.SelectionIdentity(value)}
}

func TestSetProfileCapabilitiesSavedDefaults(t *testing.T) {
	staleIdentity := strings.Repeat("a", 64)
	tests := []struct {
		name      string
		from, to  []profile.Capability
		prepare   func(t *testing.T, env *capabilityEnv)
		wantRead  string
		wantWrite string
		check     func(t *testing.T, env *capabilityEnv, before, after profile.Defaults)
	}{
		{
			name: "read slot is rebound and still resolves after widening", from: capsUpdate, to: capsWide,
			prepare:  func(t *testing.T, env *capabilityEnv) { env.saveDefaults(t, "work", "") },
			wantRead: "rebound", wantWrite: "not_selected",
			check: func(t *testing.T, env *capabilityEnv, _, after profile.Defaults) {
				env.requireResolves(t, "read")
				if after.Write != nil {
					t.Errorf("write slot appeared: %#v", after.Write)
				}
			},
		},
		{
			name: "write slot is rebound and still resolves after widening", from: capsUpdate, to: capsWide,
			prepare:  func(t *testing.T, env *capabilityEnv) { env.saveDefaults(t, "", "work") },
			wantRead: "not_selected", wantWrite: "rebound",
			check: func(t *testing.T, env *capabilityEnv, _, after profile.Defaults) {
				env.requireResolves(t, "write")
				if after.Read != nil {
					t.Errorf("read slot appeared: %#v", after.Read)
				}
			},
		},
		{
			name: "narrowing to read keeps the read slot and leaves the write slot stale", from: capsUpdate, to: capsRead,
			prepare:  func(t *testing.T, env *capabilityEnv) { env.saveDefaults(t, "work", "work") },
			wantRead: "rebound", wantWrite: "stale",
			check: func(t *testing.T, env *capabilityEnv, before, after profile.Defaults) {
				env.requireResolves(t, "read")
				env.requireStaleDefault(t, "write")
				if !reflect.DeepEqual(after.Write, before.Write) {
					t.Errorf("stale write slot was rewritten: %#v -> %#v", before.Write, after.Write)
				}
			},
		},
		{
			name: "slot naming another profile is left byte for byte", from: capsUpdate, to: capsWide,
			prepare: func(t *testing.T, env *capabilityEnv) {
				env.addProfile(t, "other")
				env.saveDefaults(t, "other", "work")
			},
			wantRead: "not_selected", wantWrite: "rebound",
			check: func(t *testing.T, env *capabilityEnv, before, after profile.Defaults) {
				if !reflect.DeepEqual(after.Read, before.Read) || after.Read == nil || after.Read.ProfileName != "other" {
					t.Errorf("other profile's slot changed: %#v -> %#v", before.Read, after.Read)
				}
				env.requireResolves(t, "write")
			},
		},
		{
			name: "slots that were already stale stay stale", from: capsUpdate, to: capsWide,
			prepare: func(t *testing.T, env *capabilityEnv) {
				env.setSlots(t, &profile.DefaultSlot{ProfileName: "work", ProfileIdentitySHA256: staleIdentity}, &profile.DefaultSlot{ProfileName: "work", ProfileIdentitySHA256: staleIdentity})
			},
			wantRead: "stale", wantWrite: "stale",
			check: func(t *testing.T, env *capabilityEnv, before, after profile.Defaults) {
				if !reflect.DeepEqual(before, after) {
					t.Errorf("stale defaults were rewritten: %#v -> %#v", before, after)
				}
				env.requireStaleDefault(t, "read")
				env.requireStaleDefault(t, "write")
			},
		},
		{
			name: "no defaults file is not created", from: capsUpdate, to: capsWide,
			prepare:  func(*testing.T, *capabilityEnv) {},
			wantRead: "not_selected", wantWrite: "not_selected",
			check: func(t *testing.T, env *capabilityEnv, _, _ profile.Defaults) {
				if _, err := os.Lstat(env.defaultsPath()); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("a change with no saved default created the defaults file: %v", err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			env := newCapabilityEnv(t, test.from, true)
			test.prepare(t, env)
			before := env.defaults(t)
			beforeFiles := readFiles(t, env.configDir)

			info, err := env.set(test.to, true, t)
			if err != nil {
				t.Fatal(err)
			}

			if info.ReadDefault != test.wantRead || info.WriteDefault != test.wantWrite {
				t.Fatalf("read_default=%q write_default=%q, want %q and %q", info.ReadDefault, info.WriteDefault, test.wantRead, test.wantWrite)
			}
			after := env.defaults(t)
			updated := env.profile(t)
			if test.wantRead == "rebound" && (after.Read == nil || after.Read.ProfileIdentitySHA256 != profile.SelectionIdentity(updated)) {
				t.Errorf("read slot=%#v, want identity %s", after.Read, profile.SelectionIdentity(updated))
			}
			if test.wantWrite == "rebound" && (after.Write == nil || after.Write.ProfileIdentitySHA256 != profile.SelectionIdentity(updated)) {
				t.Errorf("write slot=%#v, want identity %s", after.Write, profile.SelectionIdentity(updated))
			}
			if test.wantRead != "rebound" && test.wantWrite != "rebound" {
				requireSameFiles(t, dataFiles(filterNames(beforeFiles, "profile-defaults.json")), dataFiles(filterNames(readFiles(t, env.configDir), "profile-defaults.json")))
			}
			test.check(t, env, before, after)
			env.requireNoTrapCalls(t)
		})
	}
}

func filterNames(files map[string]fileState, names ...string) map[string]fileState {
	result := map[string]fileState{}
	for _, name := range names {
		if state, ok := files[name]; ok {
			result[name] = state
		}
	}
	return result
}

// The defaults file lock is the only lock that serializes another process's
// slot change, so the decision to rebind a slot must be made from the file as
// it is when that lock is held, not from the earlier pre-read.
func TestSetProfileCapabilitiesKeepsConcurrentDefaultsChange(t *testing.T) {
	tests := []struct {
		name      string
		concurent func(t *testing.T, env *capabilityEnv)
		wantRead  string
		wantWrite string
		check     func(t *testing.T, env *capabilityEnv, after profile.Defaults)
	}{
		{
			name: "another profile replaces the read slot",
			concurent: func(t *testing.T, env *capabilityEnv) {
				env.setSlots(t, selectionSlot(capabilityProfile(t, "other", capsUpdate, true)), selectionSlot(env.profile(t)))
			},
			wantRead: "not_selected", wantWrite: "rebound",
			check: func(t *testing.T, env *capabilityEnv, after profile.Defaults) {
				if after.Read == nil || after.Read.ProfileName != "other" {
					t.Errorf("concurrent read slot was overwritten: %#v", after.Read)
				}
				env.requireResolves(t, "write")
			},
		},
		{
			name: "this profile's write slot is cleared",
			concurent: func(t *testing.T, env *capabilityEnv) {
				if _, err := env.service.Profiles.ClearDefaults(t.Context(), false, true); err != nil {
					t.Fatal(err)
				}
			},
			wantRead: "rebound", wantWrite: "not_selected",
			check: func(t *testing.T, env *capabilityEnv, after profile.Defaults) {
				if after.Write != nil {
					t.Errorf("cleared write slot was resurrected: %#v", after.Write)
				}
				env.requireResolves(t, "read")
			},
		},
		{
			name: "both slots are cleared so the file is not rewritten",
			concurent: func(t *testing.T, env *capabilityEnv) {
				if _, err := env.service.Profiles.ClearDefaults(t.Context(), true, true); err != nil {
					t.Fatal(err)
				}
			},
			wantRead: "not_selected", wantWrite: "not_selected",
			check: func(t *testing.T, _ *capabilityEnv, after profile.Defaults) {
				if after.Read != nil || after.Write != nil {
					t.Errorf("cleared defaults were resurrected: %#v", after)
				}
			},
		},
		{
			name: "the write slot no longer matches the old identity",
			concurent: func(t *testing.T, env *capabilityEnv) {
				env.setSlots(t, selectionSlot(env.profile(t)), &profile.DefaultSlot{ProfileName: "work", ProfileIdentitySHA256: strings.Repeat("b", 64)})
			},
			wantRead: "rebound", wantWrite: "stale",
			check: func(t *testing.T, env *capabilityEnv, after profile.Defaults) {
				if after.Write == nil || after.Write.ProfileIdentitySHA256 != strings.Repeat("b", 64) {
					t.Errorf("concurrent write slot was rebound blindly: %#v", after.Write)
				}
				env.requireStaleDefault(t, "write")
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			env := newCapabilityEnv(t, capsUpdate, true)
			env.saveDefaults(t, "work", "work")
			calls := 0
			env.service.beforeCapabilityDefaultsUpdate = func() {
				calls++
				test.concurent(t, env)
			}

			info := env.mustSet(t, capsWide)

			if calls != 1 {
				t.Fatalf("seam calls=%d, want 1", calls)
			}
			if info.ReadDefault != test.wantRead || info.WriteDefault != test.wantWrite {
				t.Fatalf("read_default=%q write_default=%q, want %q and %q", info.ReadDefault, info.WriteDefault, test.wantRead, test.wantWrite)
			}
			test.check(t, env, env.defaults(t))
		})
	}
}

func TestSetProfileCapabilitiesHoldsProfileLock(t *testing.T) {
	tests := []struct {
		name string
		hold func(t *testing.T, env *capabilityEnv, fn func() error) error
	}{
		{"profile lock held", func(t *testing.T, env *capabilityEnv, fn func() error) error {
			return env.service.Profiles.WithProfileLock(t.Context(), "work", fn)
		}},
		{"policy lock held", func(t *testing.T, env *capabilityEnv, fn func() error) error {
			return env.service.Policies.WithPolicyLock(t.Context(), "work", fn)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newCapabilityEnv(t, capsUpdate, true)
			env.saveDefaults(t, "work", "work")
			before := dataFiles(readFiles(t, env.configDir))
			var applyErr, previewErr error
			var preview ProfileCapabilitiesInfo

			holdErr := test.hold(t, env, func() error {
				_, applyErr = env.set(capsWide, true, t)
				preview, previewErr = env.set(capsWide, false, t)
				return nil
			})

			if holdErr != nil {
				t.Fatal(holdErr)
			}
			if !profile.IsLockTimeout(applyErr) {
				t.Fatalf("apply while another holder owns the lock: %v, want a lock timeout", applyErr)
			}
			if previewErr != nil || preview.State != "validated_not_applied" {
				t.Fatalf("dry-run must not need the lock: %#v %v", preview, previewErr)
			}
			requireSameFiles(t, before, dataFiles(readFiles(t, env.configDir)))
			env.requireNoTrapCalls(t)
		})
	}
}

// preBind simulates a crash after the dependents were rebound to target but
// before the profile was committed.
func (env *capabilityEnv) preBind(t *testing.T, current profile.Profile, target []profile.Capability) {
	t.Helper()
	next := withCapabilities(current, target)
	err := env.service.Policies.WithPolicyLock(t.Context(), "work", func() error {
		outcome, err := env.service.Policies.Rebind(t.Context(), "work", writepolicy.IdentityFor(current), writepolicy.IdentityFor(next))
		if err == nil && outcome != writepolicy.RebindRebound {
			t.Fatalf("pre-bind outcome=%q", outcome)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	env.setSlots(t, selectionSlot(next), selectionSlot(next))
}

func TestSetProfileCapabilitiesCrashRecovery(t *testing.T) {
	t.Run("re-running the same target completes", func(t *testing.T) {
		env := newCapabilityEnv(t, capsUpdate, true)
		env.saveDefaults(t, "work", "work")
		env.preBind(t, env.profile(t), capsWide)
		env.requireStaleDefault(t, "read")
		if _, err := env.service.GetPolicy(t.Context(), "work"); !errors.Is(err, writepolicy.ErrStale) {
			t.Fatalf("pre-bound policy against the old profile: %v, want it to fail closed", err)
		}
		policyBefore := env.policy(t)

		info := env.mustSet(t, capsWide)

		if info.State != "applied" || info.WritePolicy != "already_bound" || info.ReadDefault != "already_bound" || info.WriteDefault != "already_bound" {
			t.Fatalf("info=%#v", info)
		}
		if _, err := env.service.GetPolicy(t.Context(), "work"); err != nil {
			t.Fatalf("policy is not bound after recovery: %v", err)
		}
		if policy := env.policy(t); policy.Revision != policyBefore.Revision || !reflect.DeepEqual(policy.Projects, policyBefore.Projects) {
			t.Errorf("recovery changed the allowlist: %#v", policy)
		}
		env.requireResolves(t, "read")
		env.requireResolves(t, "write")
		if !slices.Equal(env.profile(t).Capabilities, capsWide) {
			t.Errorf("profile capabilities=%v", env.profile(t).Capabilities)
		}
		env.requireNoTrapCalls(t)
	})

	t.Run("a different target after the crash reports stale and the first target repairs it", func(t *testing.T) {
		env := newCapabilityEnv(t, capsUpdate, true)
		env.saveDefaults(t, "work", "work")
		env.preBind(t, env.profile(t), capsWide)
		policyBefore := readFiles(t, env.configDir)[`write-policies.json`]
		defaultsBefore := readFiles(t, env.configDir)["profile-defaults.json"]

		info := env.mustSet(t, capsEdit)

		if info.State != "applied" || info.WritePolicy != "stale" || info.ReadDefault != "stale" || info.WriteDefault != "stale" {
			t.Fatalf("info=%#v, want every dependent reported stale", info)
		}
		files := readFiles(t, env.configDir)
		if !reflect.DeepEqual(files["write-policies.json"].data, policyBefore.data) || !reflect.DeepEqual(files["profile-defaults.json"].data, defaultsBefore.data) {
			t.Fatal("stale dependents were rewritten")
		}
		if _, err := env.service.GetPolicy(t.Context(), "work"); !errors.Is(err, writepolicy.ErrStale) {
			t.Fatalf("policy against the new profile: %v, want WRITE_POLICY_STALE", err)
		}
		env.requireStaleDefault(t, "read")
		env.requireStaleDefault(t, "write")

		repaired := env.mustSet(t, capsWide)

		if repaired.WritePolicy != "already_bound" || repaired.ReadDefault != "already_bound" || repaired.WriteDefault != "already_bound" {
			t.Fatalf("repair info=%#v", repaired)
		}
		if _, err := env.service.GetPolicy(t.Context(), "work"); err != nil {
			t.Fatalf("policy is not bound after setting the first target again: %v", err)
		}
		env.requireResolves(t, "read")
		env.requireResolves(t, "write")
	})

	t.Run("a policy that was stale before the command stays stale and is reported", func(t *testing.T) {
		env := newCapabilityEnv(t, capsUpdate, true)
		old := env.profile(t)
		forged := strings.Repeat("c", 64)
		if err := env.service.Policies.WithPolicyLock(t.Context(), "work", func() error {
			_, err := env.service.Policies.Rebind(t.Context(), "work", writepolicy.IdentityFor(old), forged)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		before := readFiles(t, env.configDir)["write-policies.json"]

		info := env.mustSet(t, capsWide)

		if info.WritePolicy != "stale" {
			t.Fatalf("write_policy=%q, want stale", info.WritePolicy)
		}
		if after := readFiles(t, env.configDir)["write-policies.json"]; !reflect.DeepEqual(after.data, before.data) || !os.SameFile(after.info, before.info) {
			t.Fatal("stale policy was rewritten")
		}
	})
}

// seamChmod makes a registry file insecure inside the window between the
// policy rebind and the profile commit, so the next write to it fails before
// its rename.
func seamChmod(t *testing.T, env *capabilityEnv, paths ...string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not model a failing write here")
	}
	env.service.beforeCapabilityDefaultsUpdate = func() {
		for _, path := range paths {
			if err := os.Chmod(path, 0o644); err != nil {
				t.Error(err)
			}
		}
	}
}

func restoreMode(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSetProfileCapabilitiesCompensatesFailedCommit(t *testing.T) {
	t.Run("a failed profile write restores the policy and the rebound slots", func(t *testing.T) {
		env := newCapabilityEnv(t, capsUpdate, true)
		env.saveDefaults(t, "work", "work")
		before := dataFiles(readFiles(t, env.configDir))
		oldProfile := env.profile(t)
		seamChmod(t, env, env.profilesPath())

		info, err := env.set(capsWide, true, t)

		if !errors.Is(err, profile.ErrInsecurePermissions) {
			t.Fatalf("error=%v, want the profile write failure", err)
		}
		var typed *errx.Error
		if errors.As(err, &typed) {
			t.Fatalf("a restored change must not report %s", typed.Reason)
		}
		if !reflect.DeepEqual(info, ProfileCapabilitiesInfo{}) {
			t.Errorf("failed change returned info %#v", info)
		}
		restoreMode(t, env.profilesPath())
		if !reflect.DeepEqual(env.profile(t), oldProfile) {
			t.Fatalf("profile changed despite the failed commit")
		}
		after := dataFiles(readFiles(t, env.configDir))
		for _, name := range []string{"write-policies.json", "profile-defaults.json"} {
			if !reflect.DeepEqual(before[name].data, after[name].data) {
				t.Errorf("%s was not restored:\nbefore %s\nafter  %s", name, before[name].data, after[name].data)
			}
		}
		if _, err := env.service.GetPolicy(t.Context(), "work"); err != nil {
			t.Errorf("policy no longer binds the unchanged profile: %v", err)
		}
		env.requireResolves(t, "read")
		env.requireResolves(t, "write")

		env.service.beforeCapabilityDefaultsUpdate = nil
		if retried := env.mustSet(t, capsWide); retried.State != "applied" || retried.WritePolicy != "rebound" || retried.ReadDefault != "rebound" {
			t.Fatalf("retry after the failure=%#v", retried)
		}
	})

	t.Run("a failed defaults update restores the policy", func(t *testing.T) {
		env := newCapabilityEnv(t, capsUpdate, true)
		env.saveDefaults(t, "work", "work")
		before := dataFiles(readFiles(t, env.configDir))
		oldProfile := env.profile(t)
		seamChmod(t, env, env.defaultsPath())

		_, err := env.set(capsWide, true, t)

		if !errors.Is(err, profile.ErrInsecurePermissions) {
			t.Fatalf("error=%v, want the defaults failure", err)
		}
		restoreMode(t, env.defaultsPath())
		if !reflect.DeepEqual(env.profile(t), oldProfile) {
			t.Fatal("profile changed despite the failed defaults update")
		}
		if after := dataFiles(readFiles(t, env.configDir)); !reflect.DeepEqual(before["write-policies.json"].data, after["write-policies.json"].data) {
			t.Fatalf("policy was left rebound to the unsaved target:\nbefore %s\nafter  %s", before["write-policies.json"].data, after["write-policies.json"].data)
		}
		if _, err := env.service.GetPolicy(t.Context(), "work"); err != nil {
			t.Errorf("policy no longer binds the unchanged profile: %v", err)
		}
		env.requireResolves(t, "read")
		env.requireResolves(t, "write")
	})

	t.Run("a failed commit with dependents pre-bound by an interrupted run reports PROFILE_CAPABILITIES_INCOMPLETE and a re-run completes", func(t *testing.T) {
		env := newCapabilityEnv(t, capsUpdate, true)
		env.saveDefaults(t, "work", "work")
		oldProfile := env.profile(t)
		env.preBind(t, oldProfile, capsWide)
		seamChmod(t, env, env.profilesPath())

		_, err := env.set(capsWide, true, t)

		typed := requireCapabilityError(t, err, "PROFILE_CAPABILITIES_INCOMPLETE", errx.CodeConflict)
		if !strings.Contains(typed.Hint, "re-run") {
			t.Errorf("hint=%q, want the re-run instruction", typed.Hint)
		}
		restoreMode(t, env.profilesPath())
		if !reflect.DeepEqual(env.profile(t), oldProfile) {
			t.Fatal("profile changed despite the failed commit")
		}

		env.service.beforeCapabilityDefaultsUpdate = nil
		info := env.mustSet(t, capsWide)

		if info.State != "applied" || info.WritePolicy != "already_bound" || info.ReadDefault != "already_bound" || info.WriteDefault != "already_bound" {
			t.Fatalf("re-run info=%#v", info)
		}
		if _, err := env.service.GetPolicy(t.Context(), "work"); err != nil {
			t.Fatalf("policy is not bound after the re-run: %v", err)
		}
		env.requireResolves(t, "read")
		env.requireResolves(t, "write")
	})

	t.Run("a failed restore reports PROFILE_CAPABILITIES_INCOMPLETE and a re-run completes", func(t *testing.T) {
		env := newCapabilityEnv(t, capsUpdate, true)
		oldProfile := env.profile(t)
		policyBefore := env.policy(t)
		seamChmod(t, env, env.profilesPath(), env.policyPath())

		_, err := env.set(capsWide, true, t)

		typed := requireCapabilityError(t, err, "PROFILE_CAPABILITIES_INCOMPLETE", errx.CodeConflict)
		if !strings.Contains(typed.Hint, "re-run") {
			t.Errorf("hint=%q, want the re-run instruction", typed.Hint)
		}
		restoreMode(t, env.profilesPath(), env.policyPath())
		if !reflect.DeepEqual(env.profile(t), oldProfile) {
			t.Fatal("profile changed despite the failed commit")
		}
		if _, err := env.service.GetPolicy(t.Context(), "work"); !errors.Is(err, writepolicy.ErrStale) {
			t.Fatalf("policy left rebound to the unsaved target must fail closed, got %v", err)
		}

		env.service.beforeCapabilityDefaultsUpdate = nil
		info := env.mustSet(t, capsWide)

		if info.State != "applied" || info.WritePolicy != "already_bound" {
			t.Fatalf("re-run info=%#v", info)
		}
		if policy, err := env.service.GetPolicy(t.Context(), "work"); err != nil || policy.Revision != policyBefore.Revision || !reflect.DeepEqual(policy.Projects, policyBefore.Projects) {
			t.Fatalf("policy=%#v err=%v after the re-run", policy, err)
		}
	})
}

// Two applies for one profile serialize on its lock; the second sees the first
// one's profile, so exactly one of them reports a change.
func TestSetProfileCapabilitiesConcurrentSameTargetAppliesOnce(t *testing.T) {
	env := newCapabilityEnv(t, capsUpdate, true)
	env.saveDefaults(t, "work", "work")
	var wg sync.WaitGroup
	infos := make([]ProfileCapabilitiesInfo, 2)
	errs := make([]error, 2)
	for index := range infos {
		wg.Add(1)
		go func() {
			defer wg.Done()
			infos[index], errs[index] = env.service.SetProfileCapabilities(t.Context(), "work", capsWide, true)
		}()
	}
	wg.Wait()

	changed := 0
	for index, info := range infos {
		if errs[index] != nil {
			t.Fatalf("apply %d: %v", index, errs[index])
		}
		if info.Changed {
			changed++
		}
	}
	if changed != 1 {
		t.Fatalf("%d applies reported a change, want 1: %#v", changed, infos)
	}
	if _, err := env.service.GetPolicy(t.Context(), "work"); err != nil {
		t.Fatal(err)
	}
	env.requireResolves(t, "read")
	env.requireResolves(t, "write")
}
