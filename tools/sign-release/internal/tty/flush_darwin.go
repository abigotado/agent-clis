//go:build darwin

package tty

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// flushInput discards the unread input of the terminal with TIOCFLUSH and
// FREAD, as tcflush(fd, TCIFLUSH) does.
func flushInput(f *os.File) error {
	const fread = 0x1 // FREAD in sys/fcntl.h
	what := int32(fread)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(syscall.TIOCFLUSH), uintptr(unsafe.Pointer(&what)))
	if errno != 0 {
		return fmt.Errorf("flush the terminal input: %w", errno)
	}
	return nil
}
