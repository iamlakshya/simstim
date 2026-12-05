//go:build !windows

package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// legacySSHFIFOPollMS bounds each unix.Poll wait on the FIFO fds so macOS
// still notices reader/writer closure promptly via Read/Write even if poll(2)
// misses a FIFO POLLHUP edge. Close() wakes unix.Poll immediately via wakeW.
const legacySSHFIFOPollMS = 50

type legacySSHCapProxy struct {
	sshCmd    string
	tmpDir    string
	wakeW     *os.File
	closed    atomic.Bool
	exceeded  atomic.Bool
	done      chan struct{}
	closeOnce sync.Once
}

type legacySSHFIFOs struct {
	rawFIFO     string
	cappedFIFO  string
	rawSentinel int
	capSentinel int
	rawFD       int
	capFD       int
	wakeR       *os.File
	wakeW       *os.File
	wakeFD      int32
}

func (f *legacySSHFIFOs) closeAll() {
	for _, fd := range []int{f.capFD, f.rawFD, f.capSentinel, f.rawSentinel} {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}
	if f.wakeR != nil {
		_ = f.wakeR.Close()
	}
	if f.wakeW != nil {
		_ = f.wakeW.Close()
	}
}

func openLegacySSHFIFOs(tmpDir string) (*legacySSHFIFOs, error) {
	f := &legacySSHFIFOs{
		rawFIFO:     filepath.Join(tmpDir, "raw.fifo"),
		cappedFIFO:  filepath.Join(tmpDir, "capped.fifo"),
		rawSentinel: -1,
		capSentinel: -1,
		rawFD:       -1,
		capFD:       -1,
	}
	ok := false
	defer func() {
		if !ok {
			f.closeAll()
		}
	}()

	if err := syscall.Mkfifo(f.rawFIFO, 0o600); err != nil {
		return nil, fmt.Errorf("create raw pull fifo: %w", err)
	}
	if err := syscall.Mkfifo(f.cappedFIFO, 0o600); err != nil {
		return nil, fmt.Errorf("create capped pull fifo: %w", err)
	}

	var err error
	if f.rawSentinel, err = unix.Open(f.rawFIFO, unix.O_RDWR|unix.O_CLOEXEC, 0); err != nil {
		return nil, fmt.Errorf("open raw pull sentinel: %w", err)
	}
	// Open rawFD and capFD with O_NONBLOCK (safe while the O_RDWR sentinels
	// keep both ends alive) and drive them via unix.Poll + wakeR instead of
	// Go's os.File netpoller: on macOS, os.OpenFile disables kqueue polling on
	// FIFOs (Go issue #24164) while leaving O_NONBLOCK set, so (*os.File).Read
	// would fail immediately with EAGAIN.
	if f.rawFD, err = unix.Open(f.rawFIFO, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err != nil {
		return nil, fmt.Errorf("open raw pull reader: %w", err)
	}
	if f.capSentinel, err = unix.Open(f.cappedFIFO, unix.O_RDWR|unix.O_CLOEXEC, 0); err != nil {
		return nil, fmt.Errorf("open capped pull sentinel: %w", err)
	}
	if f.capFD, err = unix.Open(f.cappedFIFO, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err != nil {
		return nil, fmt.Errorf("open capped pull writer: %w", err)
	}
	if f.wakeR, f.wakeW, err = os.Pipe(); err != nil {
		return nil, fmt.Errorf("create legacy pull wake pipe: %w", err)
	}
	rawWakeFD := f.wakeR.Fd()
	if rawWakeFD > math.MaxInt32 {
		return nil, fmt.Errorf("legacy pull wake descriptor %d out of range", rawWakeFD)
	}
	f.wakeFD = int32(rawWakeFD)
	ok = true
	return f, nil
}

func startLegacySSHCapProxy(cancelFetch context.CancelFunc, _ string, sshCmd string, maxBytes int64) (*legacySSHCapProxy, error) {
	tmpDir, err := os.MkdirTemp("", "pull-cap-*")
	if err != nil {
		return nil, fmt.Errorf("create legacy pull cap dir: %w", err)
	}
	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	fifos, err := openLegacySSHFIFOs(tmpDir)
	if err != nil {
		return nil, err
	}

	wrapperPath := filepath.Join(tmpDir, "ssh-cap.sh")
	script := fmt.Sprintf(`#!/bin/sh
set -u
exec 3>%s
exec 4<%s
exec 5<&0
printf 'G' >&3
%s "$@" <&5 5<&- >&3 3>&- 4<&- &
ssh_pid=$!
trap 'kill "$ssh_pid" 2>/dev/null || true' EXIT INT TERM
exec 3>&-
exec 5<&-
cat <&4
cat_rc=$?
exec 4<&-
wait "$ssh_pid"
ssh_rc=$?
trap - EXIT INT TERM
if [ "$ssh_rc" -ne 0 ]; then
  exit "$ssh_rc"
fi
exit "$cat_rc"
`, ShellQuote(fifos.rawFIFO), ShellQuote(fifos.cappedFIFO), sshCmd)
	if err := os.WriteFile(wrapperPath, []byte(script), 0o600); err != nil {
		fifos.closeAll()
		return nil, fmt.Errorf("write legacy pull cap wrapper: %w", err)
	}

	p := &legacySSHCapProxy{
		sshCmd: "sh " + ShellQuote(wrapperPath),
		tmpDir: tmpDir,
		wakeW:  fifos.wakeW,
		done:   make(chan struct{}),
	}
	cleanupDir = false

	go p.runLoop(cancelFetch, fifos, maxBytes)
	return p, nil
}

func (p *legacySSHCapProxy) runLoop(cancelFetch context.CancelFunc, f *legacySSHFIFOs, maxBytes int64) {
	defer close(p.done)
	rawFD, capFD := f.rawFD, f.capFD
	rawSentinel, capSentinel := f.rawSentinel, f.capSentinel
	wakeR, wakeFD := f.wakeR, f.wakeFD
	closeFD := func(fd *int) {
		if *fd >= 0 {
			_ = unix.Close(*fd)
			*fd = -1
		}
	}
	defer func() {
		closeFD(&capFD)
		closeFD(&rawFD)
		closeFD(&rawSentinel)
		closeFD(&capSentinel)
		_ = wakeR.Close()
	}()

	// Wait for the wrapper's 1-byte handshake before dropping sentinels so
	// fake/short-circuited git runs still unblock cleanly on Close().
	var hs [1]byte
	n, rerr := p.readFIFO(rawFD, wakeFD, hs[:])
	closeFD(&rawSentinel)
	closeFD(&capSentinel)
	if rerr != nil || n == 0 || hs[0] != 'G' {
		return
	}

	buf := make([]byte, 32<<10)
	var total int64
	for {
		nr, err := p.readFIFO(rawFD, wakeFD, buf)
		if nr > 0 {
			total += int64(nr)
			if total > maxBytes {
				p.exceeded.Store(true)
				closeFD(&capFD)
				closeFD(&rawFD)
				cancelFetch()
				return
			}
			if werr := p.writeAllFIFO(capFD, wakeFD, buf[:nr]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *legacySSHCapProxy) readFIFO(fd int, wakeFD int32, buf []byte) (int, error) {
	for {
		if p.closed.Load() {
			return 0, os.ErrClosed
		}
		n, err := unix.Read(fd, buf)
		if err == nil {
			if n == 0 {
				return 0, io.EOF
			}
			return n, nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) {
			return 0, fmt.Errorf("read raw pull fifo: %w", err)
		}
		if perr := p.waitFIFO(fd, unix.POLLIN, wakeFD); perr != nil {
			return 0, perr
		}
	}
}

func (p *legacySSHCapProxy) writeAllFIFO(fd int, wakeFD int32, data []byte) error {
	for len(data) > 0 {
		if p.closed.Load() {
			return os.ErrClosed
		}
		n, err := unix.Write(fd, data)
		if n > 0 {
			data = data[n:]
		}
		if err == nil {
			continue
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) {
			return fmt.Errorf("write capped pull fifo: %w", err)
		}
		if perr := p.waitFIFO(fd, unix.POLLOUT, wakeFD); perr != nil {
			return perr
		}
	}
	return nil
}

func (p *legacySSHCapProxy) waitFIFO(fd int, events int16, wakeFD int32) error {
	if fd < 0 || fd > math.MaxInt32 {
		return fmt.Errorf("legacy pull fifo descriptor %d out of range", fd)
	}
	fds := []unix.PollFd{
		{Fd: int32(fd), Events: events},
		{Fd: wakeFD, Events: unix.POLLIN},
	}
	for {
		if p.closed.Load() {
			return os.ErrClosed
		}
		n, err := unix.Poll(fds, legacySSHFIFOPollMS)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("poll legacy pull fifo: %w", err)
		}
		if fds[1].Revents != 0 {
			return os.ErrClosed
		}
		if n == 0 {
			return nil
		}
		if fds[0].Revents&unix.POLLNVAL != 0 {
			return os.ErrClosed
		}
		if events == unix.POLLOUT && fds[0].Revents&(unix.POLLERR|unix.POLLHUP) != 0 {
			return fmt.Errorf("capped pull fifo closed: %w", unix.EPIPE)
		}
		return nil
	}
}

func (p *legacySSHCapProxy) Exceeded() bool {
	return p != nil && p.exceeded.Load()
}

func (p *legacySSHCapProxy) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		_ = p.wakeW.Close()
		<-p.done
		_ = os.RemoveAll(p.tmpDir)
	})
}
