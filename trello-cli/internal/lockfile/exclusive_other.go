//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package lockfile

import (
	"errors"
	"os"
)

// tryLock fails closed where no advisory lock is implemented.
func tryLock(*os.File) (bool, error) {
	return false, errors.New("file locking is not supported on this platform")
}

func release(file *os.File) {
	// Unreachable: tryLock never succeeds here.
	_ = file.Close()
}
