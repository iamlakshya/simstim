// Package pty allocates and manages Unix pseudo-terminals using Go
// unsafe.Pointer Rule-4-safe ioctls.
//
// github.com/creack/pty@v1.1.24 converts stack-variable pointers to uintptr
// before calling a non-inlined Go wrapper that invokes f.Fd() and
// syscall.Syscall. When the Go runtime copies or shrinks the goroutine stack
// between the uintptr conversion and the syscall, TIOCGPTN writes the slave
// index to the old stack while the local variable remains 0, causing Open to
// open /dev/pts/0 instead of the newly allocated slave and TIOCSCTTY to fail
// with EPERM (or silently attach to the wrong terminal). This package keeps
// every pointer ioctl safe through golang.org/x/sys/unix or inline
// syscall.Syscall arguments.
package pty

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// ErrUnsupported is returned on platforms without PTY support.
var ErrUnsupported = errors.New("pty unsupported on this platform")

// Winsize describes a pseudo-terminal window size in cells and pixels.
type Winsize struct {
	Rows uint16
	Cols uint16
	X    uint16
	Y    uint16
}

// Open allocates a new pseudo-terminal pair and returns the master (ptmx) and
// slave (tty) files.
func Open() (ptmx, tty *os.File, err error) {
	return open()
}

// Start runs cmd in a new session attached to a fresh pseudo-terminal and
// returns the master file.
func Start(cmd *exec.Cmd) (*os.File, error) {
	return StartWithSize(cmd, nil)
}

// InheritSize copies the window size from src to dst.
func InheritSize(src, dst *os.File) error {
	ws, err := GetsizeFull(src)
	if err != nil {
		return fmt.Errorf("read pty size: %w", err)
	}
	if err := Setsize(dst, ws); err != nil {
		return fmt.Errorf("apply pty size: %w", err)
	}
	return nil
}
