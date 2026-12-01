package application

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/errx"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/profile"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/writepolicy"
)

const (
	profileCapabilitiesValidatedNotApplied = "validated_not_applied"
	profileCapabilitiesApplied             = "applied"
	profileCapabilitiesUnchanged           = "unchanged"

	capabilityDefaultRebound      = "rebound"
	capabilityDefaultAlreadyBound = "already_bound"
	capabilityDefaultNotSelected  = "not_selected"
	capabilityDefaultStale        = "stale"

	profileCapabilitiesCompensationTimeout = 3 * time.Second
)

// errNoDefaultsChange lets the defaults closure report that nothing needs to
// be written without changing how UpdateDefaults always persists.
var errNoDefaultsChange = errors.New("profile defaults need no change")

// ProfileCapabilitiesInfo reports a local profile capability change. It holds
// only non-secret metadata; no credential is ever read to produce it.
type ProfileCapabilitiesInfo struct {
	Name                 string   `json:"name"`
	Capabilities         []string `json:"capabilities"`
	PreviousCapabilities []string `json:"previous_capabilities"`
	Changed              bool     `json:"changed"`
	// State is validated_not_applied, applied, or unchanged.
	State string `json:"state"`
	// WritePolicy is rebound, already_bound, absent, or stale.
	WritePolicy string `json:"write_policy"`
	// ReadDefault and WriteDefault are rebound, already_bound, not_selected,
	// or stale.
	ReadDefault  string `json:"read_default"`
	WriteDefault string `json:"write_default"`
}

// SetProfileCapabilities replaces one profile's complete capability list in
// place. It never reads or writes a credential and never contacts YouTrack:
// authority comes from the profile, and the credential binding ignores
// capability drift. With apply false it is a lock-free preview that creates no
// directory, lock, or file. With apply true it rebinds the write-policy
// identity and the saved defaults that were valid for this profile, then
// commits the profile last, so a crash leaves dependents failing closed and a
// re-run of the same command completes.
//
// When the profile is committed but a directory durability step failed, the
// completed info is returned together with the commit error, mirroring
// ChangeProfileDefaults.
func (s *Service) SetProfileCapabilities(ctx context.Context, name string, capabilities []profile.Capability, apply bool) (ProfileCapabilitiesInfo, error) {
	if s == nil || s.Profiles == nil || s.Policies == nil {
		return ProfileCapabilitiesInfo{}, errx.Internal("profile or policy registry is unavailable")
	}
	if err := profile.RequireName(name); err != nil {
		return ProfileCapabilitiesInfo{}, err
	}
	if err := profile.ValidateCapabilities(capabilities); err != nil {
		return ProfileCapabilitiesInfo{}, errx.Unsupported("PROFILE_CAPABILITIES_INVALID", "profile capabilities are invalid").
			WithHint("pass --capability for the complete list: read first, each value once, in canonical order; unknown values are rejected").
			Wrap(err)
	}
	if !apply {
		info, err := s.previewProfileCapabilities(ctx, name, capabilities)
		return info, mapLocalDenial(err)
	}
	// A lock-free lookup first keeps a mistyped --profile from creating the
	// state directory or a lock file; the locked re-read below decides.
	if _, err := s.Profiles.Get(ctx, name); err != nil {
		return ProfileCapabilitiesInfo{}, mapLocalDenial(checkSelectionLookupError(ctx, name, err))
	}
	var info ProfileCapabilitiesInfo
	var durability error
	err := s.Profiles.WithProfileLock(ctx, name, func() error {
		current, err := s.Profiles.Get(ctx, name)
		if err != nil {
			return checkSelectionLookupError(ctx, name, err)
		}
		target, err := capabilityTarget(current, capabilities)
		if err != nil {
			return err
		}
		info = newProfileCapabilitiesInfo(current, target)
		return s.Policies.WithPolicyLock(ctx, name, func() error {
			return s.applyProfileCapabilities(ctx, current, target, &info, &durability)
		})
	})
	if err != nil {
		return ProfileCapabilitiesInfo{}, mapLocalDenial(err)
	}
	return info, durability
}

// SetProfileCapabilitiesInfo is the CLI-facing form of SetProfileCapabilities:
// it takes capability names as given, so the CLI need not import the profile
// domain package.
func (s *Service) SetProfileCapabilitiesInfo(ctx context.Context, name string, capabilities []string, apply bool) (ProfileCapabilitiesInfo, error) {
	values := make([]profile.Capability, len(capabilities))
	for index, value := range capabilities {
		values[index] = profile.Capability(value)
	}
	return s.SetProfileCapabilities(ctx, name, values, apply)
}

func (s *Service) previewProfileCapabilities(ctx context.Context, name string, capabilities []profile.Capability) (ProfileCapabilitiesInfo, error) {
	current, err := s.GetProfile(ctx, name)
	if err != nil {
		return ProfileCapabilitiesInfo{}, err
	}
	target, err := capabilityTarget(current, capabilities)
	if err != nil {
		return ProfileCapabilitiesInfo{}, err
	}
	info := newProfileCapabilitiesInfo(current, target)
	if err := s.classifyCapabilityDependents(ctx, current, target, &info); err != nil {
		return ProfileCapabilitiesInfo{}, err
	}
	return info, nil
}

// applyProfileCapabilities runs under the profile and policy locks. Post-commit
// durability warnings accumulate in durability and are not failures.
func (s *Service) applyProfileCapabilities(ctx context.Context, current, target profile.Profile, info *ProfileCapabilitiesInfo, durability *error) error {
	if !info.Changed {
		return s.classifyCapabilityDependents(ctx, current, target, info)
	}
	name := current.Name
	oldID, newID := writepolicy.IdentityFor(current), writepolicy.IdentityFor(target)

	outcome, err := s.Policies.Rebind(ctx, name, oldID, newID)
	if err != nil {
		if !writepolicy.WasCommitted(err) {
			return fmt.Errorf("rebind write policy for profile %q: %w", name, err)
		}
		*durability = errors.Join(*durability, err)
	}
	info.WritePolicy = string(outcome)
	policyRebound := outcome == writepolicy.RebindRebound

	readState, writeState := capabilityDefaultNotSelected, capabilityDefaultNotSelected
	var readRebound, writeRebound bool
	preRead, err := s.Profiles.GetDefaults(ctx)
	if err != nil {
		return s.compensateCapabilityRebind(ctx, current, target, policyRebound, false, false, fmt.Errorf("read saved profile defaults: %w", err))
	}
	if s.beforeCapabilityDefaultsUpdate != nil {
		s.beforeCapabilityDefaultsUpdate()
	}
	if defaultSlotNames(preRead.Read, name) || defaultSlotNames(preRead.Write, name) {
		_, err = s.Profiles.UpdateDefaults(ctx, func(saved profile.Defaults) (profile.Defaults, error) {
			read, readResult := classifyDefaultSlot(saved.Read, "read", current, target)
			write, writeResult := classifyDefaultSlot(saved.Write, "write", current, target)
			readState, writeState = readResult, writeResult
			readRebound = readResult == capabilityDefaultRebound
			writeRebound = writeResult == capabilityDefaultRebound
			if !readRebound && !writeRebound {
				return profile.Defaults{}, errNoDefaultsChange
			}
			saved.Read, saved.Write = read, write
			return saved, nil
		})
		switch {
		case err == nil:
		case errors.Is(err, errNoDefaultsChange):
			readRebound, writeRebound = false, false
		case profile.WasCommitted(err):
			*durability = errors.Join(*durability, err)
		default:
			return s.compensateCapabilityRebind(ctx, current, target, policyRebound, false, false, fmt.Errorf("rebind saved profile defaults: %w", err))
		}
	}
	info.ReadDefault, info.WriteDefault = readState, writeState

	if err := s.Profiles.Put(ctx, target); err != nil {
		if !profile.WasCommitted(err) {
			cause := fmt.Errorf("save profile %q: %w", name, err)
			// A dependent an earlier interrupted run already bound to the target
			// stays there after compensation, so local state remains split and
			// only a re-run of the same command completes it.
			if outcome == writepolicy.RebindAlreadyBound || readState == capabilityDefaultAlreadyBound || writeState == capabilityDefaultAlreadyBound {
				cause = capabilitiesIncomplete(name, cause)
			}
			return s.compensateCapabilityRebind(ctx, current, target, policyRebound, readRebound, writeRebound, cause)
		}
		*durability = errors.Join(*durability, err)
	}
	info.State = profileCapabilitiesApplied
	return nil
}

// compensateCapabilityRebind best-effort restores what this run rebound after
// the commit failed, as compare-and-swaps so a concurrent change survives. It
// returns the original failure when the restore succeeds and
// PROFILE_CAPABILITIES_INCOMPLETE when it does not.
func (s *Service) compensateCapabilityRebind(ctx context.Context, current, target profile.Profile, policyRebound, readRebound, writeRebound bool, cause error) error {
	compensationContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), profileCapabilitiesCompensationTimeout)
	defer cancel()
	name := current.Name
	var failures error
	if policyRebound {
		if _, err := s.Policies.Rebind(compensationContext, name, writepolicy.IdentityFor(target), writepolicy.IdentityFor(current)); err != nil && !writepolicy.WasCommitted(err) {
			failures = errors.Join(failures, fmt.Errorf("restore write policy: %w", err))
		}
	}
	if readRebound || writeRebound {
		currentIdentity, targetIdentity := profile.SelectionIdentity(current), profile.SelectionIdentity(target)
		_, err := s.Profiles.UpdateDefaults(compensationContext, func(saved profile.Defaults) (profile.Defaults, error) {
			changed := false
			if readRebound && saved.Read != nil && saved.Read.ProfileName == name && saved.Read.ProfileIdentitySHA256 == targetIdentity {
				saved.Read = &profile.DefaultSlot{ProfileName: name, ProfileIdentitySHA256: currentIdentity}
				changed = true
			}
			if writeRebound && saved.Write != nil && saved.Write.ProfileName == name && saved.Write.ProfileIdentitySHA256 == targetIdentity {
				saved.Write = &profile.DefaultSlot{ProfileName: name, ProfileIdentitySHA256: currentIdentity}
				changed = true
			}
			if !changed {
				return profile.Defaults{}, errNoDefaultsChange
			}
			return saved, nil
		})
		if err != nil && !errors.Is(err, errNoDefaultsChange) && !profile.WasCommitted(err) {
			failures = errors.Join(failures, fmt.Errorf("restore saved profile defaults: %w", err))
		}
	}
	if failures == nil {
		return cause
	}
	return capabilitiesIncomplete(name, errors.Join(cause, failures))
}

func capabilitiesIncomplete(name string, cause error) error {
	var typed *errx.Error
	if errors.As(cause, &typed) && typed.Reason == "PROFILE_CAPABILITIES_INCOMPLETE" {
		return cause
	}
	return errx.Conflict("PROFILE_CAPABILITIES_INCOMPLETE", "profile %q capabilities were not saved and dependent local bindings are split between the old and new list", name).
		WithHint("re-run the same profile capabilities set command with the same --capability list to complete it").
		Wrap(cause)
}

// classifyCapabilityDependents reports, without writing, what an apply would
// do to the write policy and saved defaults. For an unchanged list it reports
// the current binding state.
func (s *Service) classifyCapabilityDependents(ctx context.Context, current, target profile.Profile, info *ProfileCapabilitiesInfo) error {
	policy, err := s.Policies.Get(ctx, current.Name)
	switch {
	case errors.Is(err, writepolicy.ErrNotFound):
		info.WritePolicy = string(writepolicy.RebindAbsent)
	case err != nil:
		return fmt.Errorf("read write policy for profile %q: %w", current.Name, err)
	default:
		switch policy.Identity {
		case writepolicy.IdentityFor(target):
			info.WritePolicy = string(writepolicy.RebindAlreadyBound)
		case writepolicy.IdentityFor(current):
			info.WritePolicy = string(writepolicy.RebindRebound)
		default:
			info.WritePolicy = string(writepolicy.RebindStale)
		}
	}
	defaults, err := s.Profiles.GetDefaults(ctx)
	if err != nil {
		return fmt.Errorf("read saved profile defaults: %w", err)
	}
	_, info.ReadDefault = classifyDefaultSlot(defaults.Read, "read", current, target)
	_, info.WriteDefault = classifyDefaultSlot(defaults.Write, "write", current, target)
	return nil
}

// classifyDefaultSlot decides one slot from the saved value it is given. A
// slot is rebound only when it still names this profile with the previous
// stable identity and the target remains eligible for the role; any other
// slot naming this profile is left untouched and fails closed as stale.
func classifyDefaultSlot(slot *profile.DefaultSlot, role string, current, target profile.Profile) (*profile.DefaultSlot, string) {
	if !defaultSlotNames(slot, current.Name) {
		return slot, capabilityDefaultNotSelected
	}
	currentIdentity, targetIdentity := profile.SelectionIdentity(current), profile.SelectionIdentity(target)
	supported := supportsDefaultRole(target, role)
	switch {
	case slot.ProfileIdentitySHA256 == targetIdentity && supported:
		return slot, capabilityDefaultAlreadyBound
	case slot.ProfileIdentitySHA256 == currentIdentity && supported && currentIdentity != targetIdentity:
		return &profile.DefaultSlot{ProfileName: slot.ProfileName, ProfileIdentitySHA256: targetIdentity}, capabilityDefaultRebound
	default:
		return slot, capabilityDefaultStale
	}
}

func defaultSlotNames(slot *profile.DefaultSlot, name string) bool {
	return slot != nil && slot.ProfileName == name
}

func capabilityTarget(current profile.Profile, capabilities []profile.Capability) (profile.Profile, error) {
	target := current
	target.Capabilities = slices.Clone(capabilities)
	if err := target.Validate(); err != nil {
		return profile.Profile{}, err
	}
	return target, nil
}

func newProfileCapabilitiesInfo(current, target profile.Profile) ProfileCapabilitiesInfo {
	changed := !slices.Equal(current.Capabilities, target.Capabilities)
	state := profileCapabilitiesUnchanged
	if changed {
		state = profileCapabilitiesValidatedNotApplied
	}
	return ProfileCapabilitiesInfo{
		Name:                 current.Name,
		Capabilities:         capabilityStrings(target.Capabilities),
		PreviousCapabilities: capabilityStrings(current.Capabilities),
		Changed:              changed,
		State:                state,
	}
}

func capabilityStrings(values []profile.Capability) []string {
	result := make([]string, len(values))
	for index, value := range values {
		result[index] = string(value)
	}
	return result
}
