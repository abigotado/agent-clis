// Package tty opens the controlling terminal for the two typed-tag prompts.
// The prompts must read what the operator types after the question appears, so
// they read /dev/tty and never stdin, and they discard what was typed before.
package tty

import (
	"errors"
	"fmt"
	"os"
)

// ErrNoTerminal reports that the process has no controlling terminal. The tool
// refuses to run then; it never falls back to stdin.
var ErrNoTerminal = errors.New("there is no controlling terminal (/dev/tty cannot be opened)")

// Terminal is an open controlling terminal.
type Terminal struct {
	f     *os.File
	flush func(*os.File) error
}

// path is the controlling terminal's device node.
const path = "/dev/tty"

// Open opens the controlling terminal for reading. A process without one
// (no session terminal, a detached run, a CI job) gets ErrNoTerminal.
func Open() (*Terminal, error) {
	return open(os.OpenFile, flushInput)
}

func open(openFile func(string, int, os.FileMode) (*os.File, error), flush func(*os.File) error) (*Terminal, error) {
	f, err := openFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoTerminal, err)
	}
	return &Terminal{f: f, flush: flush}, nil
}

// Read reads what the operator typed; a terminal in line mode delivers one
// line per call.
func (t *Terminal) Read(p []byte) (int, error) { return t.f.Read(p) }

// Flush discards every byte typed but not yet read.
func (t *Terminal) Flush() error { return t.flush(t.f) }

// Close closes the terminal.
func (t *Terminal) Close() error { return t.f.Close() }
