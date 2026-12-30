package auth

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/abigotado/agent-clis/trello-cli/internal/errx"
	"github.com/abigotado/agent-clis/trello-cli/internal/lockfile"
)

const (
	// writeLockName sits next to the registry. It is not the registry's own
	// short-lived lock, which saving takes while this one is held.
	writeLockName = "credentials.lock"
	writeLockWait = 5 * time.Second
)

// LockWrites serialises credential changes across processes. A caller holds it
// around every store call and registry update of one change, and must not
// proceed without it. What the registry had loaded is discarded, so that later
// reads see the state under the lock.
//
// With no config directory there is no registry to keep in step, and the change
// runs unlocked.
func (r *Registry) LockWrites(ctx context.Context) (func(), error) {
	if r == nil || r.path == "" {
		return func() {}, nil
	}
	dir := filepath.Dir(r.path)
	unlock, err := lockfile.Exclusive(ctx, filepath.Join(dir, writeLockName), writeLockWait)
	switch {
	case errors.Is(err, lockfile.ErrContended):
		return nil, errx.Retryable("KEYRING_CONTENDED", 0, "another trello-cli process is changing stored credentials").
			WithHint("retry the command").
			Wrap(err)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil, fmt.Errorf("lock stored credentials: %w", err)
	case err != nil:
		return nil, errx.Internal("lock stored credentials: %v", err).
			WithHint("check that %s is a writable directory", dir).
			Wrap(err)
	}
	r.loaded = false
	return unlock, nil
}
