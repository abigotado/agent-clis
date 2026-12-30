package lockfile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrContended reports that another holder kept the lock for the whole wait.
var ErrContended = errors.New("the lock is held by another process")

// retryEvery is the pause between attempts to take an exclusive lock.
const retryEvery = 25 * time.Millisecond

// Exclusive takes an operating system advisory lock on the file at path,
// creating it when needed, and returns the release function.
//
// Unlike [With] it fails closed: there is no timeout after which the lock is
// taken over, and a caller that does not get it must not proceed. The system
// releases it when the holder dies, so nothing can be orphaned. The file is
// never removed, since unlinking a locked file would let two processes each
// lock their own.
func Exclusive(ctx context.Context, path string, wait time.Duration) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create the lock directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open the lock file: %w", err)
	}
	if err := waitForLock(ctx, file, wait); err != nil {
		// Nothing was written and no lock is held, so a close failure adds nothing.
		_ = file.Close()
		return nil, err
	}
	return func() { release(file) }, nil
}

func waitForLock(ctx context.Context, file *os.File, wait time.Duration) error {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	retry := time.NewTicker(retryEvery)
	defer retry.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("wait for the lock: %w", err)
		}
		locked, err := tryLock(file)
		if err != nil {
			return fmt.Errorf("lock the file: %w", err)
		}
		if locked {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for the lock: %w", ctx.Err())
		case <-deadline.C:
			return ErrContended
		case <-retry.C:
		}
	}
}
