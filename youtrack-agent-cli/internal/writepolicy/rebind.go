package writepolicy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/profile"
)

// RebindOutcome reports what Rebind decided under the registry file lock.
type RebindOutcome string

const (
	// RebindAbsent means the profile has no policy; nothing was written.
	RebindAbsent RebindOutcome = "absent"
	// RebindRebound means the policy identity was rewritten from the old to
	// the new digest. Projects and Revision are unchanged.
	RebindRebound RebindOutcome = "rebound"
	// RebindAlreadyBound means the policy already carries the new digest;
	// nothing was written.
	RebindAlreadyBound RebindOutcome = "already_bound"
	// RebindStale means the policy carries neither digest; nothing was written.
	RebindStale RebindOutcome = "stale"
)

// errSkipWrite lets a mutate callback decide that the registry must stay
// untouched without changing how Set and Clear always persist.
var errSkipWrite = errors.New("write policy registry write skipped")

// Rebind compare-and-swaps one profile's policy identity from fromIdentity to
// toIdentity under the registry file lock. Only Identity changes: Projects
// and Revision are preserved, so the project allowlist survives a profile
// metadata change. Absent, already-bound, and stale outcomes never write, and
// an absent policy never creates the registry file. A post-rename durability
// failure is returned as a *CommitError (see WasCommitted) together with
// RebindRebound.
//
// The caller must hold WithPolicyLock for profileName.
func (r *Registry) Rebind(ctx context.Context, profileName, fromIdentity, toIdentity string) (RebindOutcome, error) {
	if err := profile.RequireName(profileName); err != nil {
		return "", err
	}
	if !identityPattern.MatchString(fromIdentity) || !identityPattern.MatchString(toIdentity) {
		return "", fmt.Errorf("%w: identity must be a lowercase SHA-256 digest", ErrInvalid)
	}
	if r != nil && r.path != "" {
		// The caller's policy lock keeps this profile's policy from appearing
		// concurrently, so a missing registry file means absent; returning early
		// avoids creating the config directory and lock file.
		if _, statErr := os.Lstat(r.path); errors.Is(statErr, fs.ErrNotExist) {
			return RebindAbsent, nil
		}
	}
	outcome := RebindAbsent
	err := r.mutate(ctx, func(file registryFile) (registryFile, error) {
		for index := range file.Policies {
			if file.Policies[index].Profile != profileName {
				continue
			}
			switch file.Policies[index].Identity {
			case toIdentity:
				outcome = RebindAlreadyBound
				return file, errSkipWrite
			case fromIdentity:
				file.Policies[index].Identity = toIdentity
				outcome = RebindRebound
				return file, nil
			default:
				outcome = RebindStale
				return file, errSkipWrite
			}
		}
		outcome = RebindAbsent
		return file, errSkipWrite
	})
	if errors.Is(err, errSkipWrite) {
		return outcome, nil
	}
	if err != nil {
		if WasCommitted(err) {
			return outcome, err
		}
		return "", err
	}
	return outcome, nil
}
