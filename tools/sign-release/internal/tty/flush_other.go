//go:build !darwin

package tty

import (
	"errors"
	"os"
)

// flushInput is darwin-only, like the tool; elsewhere the prompts refuse
// rather than read input they could not discard.
func flushInput(*os.File) error {
	return errors.New("flushing the terminal input is supported on darwin only")
}
