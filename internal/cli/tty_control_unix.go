//go:build !windows

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// ignoreSIGPIPE prevents default SIGPIPE termination while a diagnostic command
// holds the terminal in raw or kitty mode, so a closed stdout pipe delivers
// EPIPE and lets terminal-restore defers run cleanly.
func ignoreSIGPIPE() func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGPIPE)
	return func() { signal.Stop(ch) }
}

type ttyFDWriter int

func (fd ttyFDWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n, err := unix.Write(int(fd), p)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return written, fmt.Errorf("write terminal control sequence: %w", err)
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// openTTYControl opens a writable handle to the controlling terminal for --json
// diagnostic commands before term.MakeRaw runs, without touching stdout or
// falling back to stderr.
var (
	openTTYControl     = openUnixTTYControl
	controllingTTYPath = "/dev/tty"
)

func openUnixTTYControl(in *os.File) (io.Writer, func(), error) {
	if in == nil {
		return nil, nil, errors.New("stdin is not a terminal")
	}
	stdinFD := in.Fd()
	fd := int(stdinFD)
	if !term.IsTerminal(fd) {
		return nil, nil, errors.New("stdin is not a terminal")
	}
	if flags, err := unix.FcntlInt(stdinFD, unix.F_GETFL, 0); err == nil {
		acc := flags & unix.O_ACCMODE
		if acc == unix.O_RDWR || acc == unix.O_WRONLY {
			return ttyFDWriter(fd), func() {}, nil
		}
	}
	tty, err := os.OpenFile(controllingTTYPath, os.O_WRONLY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open controlling terminal: %w", err)
	}
	if !term.IsTerminal(int(tty.Fd())) {
		_ = tty.Close()
		return nil, nil, errors.New("controlling terminal is not a terminal")
	}
	return tty, func() { _ = tty.Close() }, nil
}
