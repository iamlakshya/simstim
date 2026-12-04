//go:build unix

package client

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

type pollFileReader struct {
	file   *os.File
	wakeR  *os.File
	wakeW  *os.File
	mu     sync.Mutex
	closed bool
}

func wrapNonPollableStdinFile(f *os.File) (io.Reader, func(), func(), error) {
	info, err := f.Stat()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("stat stdin file: %w", err)
	}
	if info.Mode().IsRegular() {
		return f, nil, nil, nil
	}
	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create stdin wake pipe: %w", err)
	}
	pr := &pollFileReader{
		file:  f,
		wakeR: wakeR,
		wakeW: wakeW,
	}
	interrupt := func() {
		pr.mu.Lock()
		if !pr.closed {
			pr.closed = true
			_ = pr.wakeW.Close()
		}
		pr.mu.Unlock()
	}
	cleanup := func() {
		interrupt()
		_ = pr.wakeR.Close()
	}
	return pr, interrupt, cleanup, nil
}

func (p *pollFileReader) Read(buf []byte) (int, error) {
	sc, err := p.file.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("access stdin descriptor: %w", err)
	}
	rawWakeFD := p.wakeR.Fd()
	if rawWakeFD > math.MaxInt32 {
		return 0, fmt.Errorf("stdin wake descriptor %d out of range", rawWakeFD)
	}
	wakeFD := int32(rawWakeFD)
	var (
		stopped bool
		pollErr error
	)
	ctrlErr := sc.Control(func(fd uintptr) {
		if fd > math.MaxInt32 {
			pollErr = fmt.Errorf("stdin descriptor %d out of range", fd)
			return
		}
		fds := []unix.PollFd{
			{Fd: int32(fd), Events: unix.POLLIN},
			{Fd: wakeFD, Events: unix.POLLIN},
		}
		for {
			_, perr := unix.Poll(fds, -1)
			if errors.Is(perr, unix.EINTR) {
				continue
			}
			if perr != nil {
				pollErr = perr
				return
			}
			if fds[1].Revents != 0 {
				stopped = true
				return
			}
			if fds[0].Revents != 0 {
				return
			}
		}
	})
	if ctrlErr != nil {
		return 0, ctrlErr //nolint:wrapcheck // io.Reader error reported by caller
	}
	if pollErr != nil {
		return 0, pollErr
	}
	if stopped {
		return 0, errStdinStopped
	}
	return p.file.Read(buf) //nolint:wrapcheck // io.Reader pass-through
}
