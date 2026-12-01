//go:build linux

package main

import (
	"errors"
	"fmt"
	"math"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// waitFileReadable waits up to timeout for f to become readable (or reach
// EOF/error) using poll(2) so inherited blocking pipes such as os.Stdin honour
// read deadlines without mutating shared O_NONBLOCK flags.
func waitFileReadable(f *os.File, timeout time.Duration) (supported bool, err error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return true, fmt.Errorf("read input: %w", err)
	}
	deadline := time.Now().Add(timeout)
	var pollErr error
	var timedOut bool
	ctrlErr := rc.Control(func(fd uintptr) {
		if fd > math.MaxInt32 {
			pollErr = fmt.Errorf("input fd out of range: %d", fd)
			return
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			rem := time.Until(deadline)
			if rem <= 0 {
				timedOut = true
				return
			}
			ms := int(rem / time.Millisecond)
			if rem%time.Millisecond != 0 {
				ms++
			}
			if ms <= 0 {
				ms = 1
			}
			if ms > math.MaxInt32 {
				ms = math.MaxInt32
			}
			n, perr := unix.Poll(fds, ms)
			if errors.Is(perr, unix.EINTR) {
				continue
			}
			if perr != nil {
				pollErr = fmt.Errorf("poll input: %w", perr)
				return
			}
			if n == 0 {
				timedOut = true
				return
			}
			return
		}
	})
	if ctrlErr != nil {
		return true, fmt.Errorf("read input: %w", ctrlErr)
	}
	if timedOut {
		return true, errInputReadTimedOut
	}
	if pollErr != nil {
		return true, pollErr
	}
	return true, nil
}
