package tty

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestOpenWithoutAControllingTerminalIsARefusal(t *testing.T) {
	_, err := open(func(string, int, os.FileMode) (*os.File, error) {
		return nil, &os.PathError{Op: "open", Path: path, Err: syscall.ENXIO}
	}, func(*os.File) error { return nil })
	if !errors.Is(err, ErrNoTerminal) {
		t.Fatalf("open() error = %v, want ErrNoTerminal", err)
	}
}

func TestOpenReadsTheTerminalDeviceOnly(t *testing.T) {
	var gotPath string
	var gotFlag int
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open /dev/null: %v", err)
	}
	flushed := 0
	term, err := open(func(p string, flag int, _ os.FileMode) (*os.File, error) {
		gotPath, gotFlag = p, flag
		return f, nil
	}, func(*os.File) error { flushed++; return nil })
	if err != nil {
		t.Fatalf("open() error = %v", err)
	}
	if gotPath != "/dev/tty" || gotFlag != os.O_RDONLY {
		t.Fatalf("opened %q with flag %d, want /dev/tty read-only: stdin is never the source", gotPath, gotFlag)
	}
	if err := term.Flush(); err != nil || flushed != 1 {
		t.Fatalf("Flush() = %v, flush calls %d, want one", err, flushed)
	}
	if err := term.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}
