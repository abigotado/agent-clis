//go:build darwin

package tty

import (
	"bytes"
	"os"
	"syscall"
	"testing"
	"unsafe"
)

func ioctl(t *testing.T, f *os.File, req uintptr, arg unsafe.Pointer) {
	t.Helper()
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), req, uintptr(arg)); errno != 0 {
		t.Skipf("ioctl %#x on the pseudo-terminal: %v", req, errno)
	}
}

// TestFlushInputDiscardsWhatWasTypedBefore opens a real pseudo-terminal pair,
// types a stale line, flushes, types another and reads: only the second is
// there.
func TestFlushInputDiscardsWhatWasTypedBefore(t *testing.T) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	ioctl(t, master, syscall.TIOCPTYGRANT, nil)
	ioctl(t, master, syscall.TIOCPTYUNLK, nil)
	var name [128]byte
	ioctl(t, master, syscall.TIOCPTYGNAME, unsafe.Pointer(&name[0]))
	slavePath := string(name[:bytes.IndexByte(name[:], 0)])
	slave, err := os.OpenFile(slavePath, os.O_RDWR, 0)
	if err != nil {
		t.Skipf("open the slave %s: %v", slavePath, err)
	}
	t.Cleanup(func() { _ = slave.Close() })

	if _, err := master.WriteString("stale\n"); err != nil {
		t.Fatalf("type the stale line: %v", err)
	}
	if err := flushInput(slave); err != nil {
		t.Fatalf("flushInput() error = %v", err)
	}
	if _, err := master.WriteString("typed\n"); err != nil {
		t.Fatalf("type the answer: %v", err)
	}
	buf := make([]byte, 64)
	n, err := slave.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got := string(buf[:n]); got != "typed\n" {
		t.Fatalf("read %q, want only the line typed after the flush", got)
	}
}
