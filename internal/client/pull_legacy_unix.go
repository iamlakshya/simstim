//go:build !windows

package client

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type legacySSHCapProxy struct {
	sshCmd      string
	tmpDir      string
	rawSentinel *os.File
	capSentinel *os.File
	rawR        *os.File
	capW        *os.File
	exceeded    atomic.Bool
	done        chan struct{}
	closeOnce   sync.Once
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

	rawFIFO := filepath.Join(tmpDir, "raw.fifo")
	cappedFIFO := filepath.Join(tmpDir, "capped.fifo")
	if err := syscall.Mkfifo(rawFIFO, 0o600); err != nil {
		return nil, fmt.Errorf("create raw pull fifo: %w", err)
	}
	if err := syscall.Mkfifo(cappedFIFO, 0o600); err != nil {
		return nil, fmt.Errorf("create capped pull fifo: %w", err)
	}

	rawSentinel, err := os.OpenFile(rawFIFO, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open raw pull sentinel: %w", err)
	}
	// Open rawR and capW with O_NONBLOCK (safe while the O_RDWR sentinels keep
	// both ends alive) so Go registers them with the netpoller and Close() can
	// immediately interrupt a blocked Read or Write even if an external process
	// still holds a FIFO endpoint open.
	rawR, err := os.OpenFile(rawFIFO, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		_ = rawSentinel.Close()
		return nil, fmt.Errorf("open raw pull reader: %w", err)
	}
	capSentinel, err := os.OpenFile(cappedFIFO, os.O_RDWR, 0)
	if err != nil {
		_ = rawR.Close()
		_ = rawSentinel.Close()
		return nil, fmt.Errorf("open capped pull sentinel: %w", err)
	}
	capW, err := os.OpenFile(cappedFIFO, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		_ = capSentinel.Close()
		_ = rawR.Close()
		_ = rawSentinel.Close()
		return nil, fmt.Errorf("open capped pull writer: %w", err)
	}

	wrapperPath := filepath.Join(tmpDir, "ssh-cap.sh")
	script := fmt.Sprintf(`#!/bin/sh
set -u
exec 3>%s
exec 4<%s
exec 5<&0
printf 'G' >&3
%s "$@" <&5 >&3 4<&- &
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
`, ShellQuote(rawFIFO), ShellQuote(cappedFIFO), sshCmd)
	if err := os.WriteFile(wrapperPath, []byte(script), 0o600); err != nil {
		_ = capW.Close()
		_ = capSentinel.Close()
		_ = rawR.Close()
		_ = rawSentinel.Close()
		return nil, fmt.Errorf("write legacy pull cap wrapper: %w", err)
	}

	p := &legacySSHCapProxy{
		sshCmd:      "sh " + ShellQuote(wrapperPath),
		tmpDir:      tmpDir,
		rawSentinel: rawSentinel,
		capSentinel: capSentinel,
		rawR:        rawR,
		capW:        capW,
		done:        make(chan struct{}),
	}
	cleanupDir = false

	go func() {
		defer close(p.done)
		defer func() {
			_ = capW.Close()
			_ = rawR.Close()
			_ = p.rawSentinel.Close()
			_ = p.capSentinel.Close()
		}()

		// Wait for the wrapper's 1-byte handshake before dropping sentinels so
		// fake/short-circuited git runs still unblock cleanly on Close().
		var hs [1]byte
		n, rerr := rawR.Read(hs[:])
		_ = p.rawSentinel.Close()
		_ = p.capSentinel.Close()
		if rerr != nil || n == 0 || hs[0] != 'G' {
			return
		}

		buf := make([]byte, 32<<10)
		var total int64
		for {
			nr, err := rawR.Read(buf)
			if nr > 0 {
				total += int64(nr)
				if total > maxBytes {
					p.exceeded.Store(true)
					_ = capW.Close()
					_ = rawR.Close()
					cancelFetch()
					return
				}
				if _, werr := capW.Write(buf[:nr]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	return p, nil
}

func (p *legacySSHCapProxy) Exceeded() bool {
	return p != nil && p.exceeded.Load()
}

func (p *legacySSHCapProxy) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		now := time.Now()
		_ = p.rawR.SetReadDeadline(now)
		_ = p.capW.SetWriteDeadline(now)
		_ = p.rawSentinel.Close()
		_ = p.capSentinel.Close()
		_ = p.rawR.Close()
		_ = p.capW.Close()
		<-p.done
		_ = os.RemoveAll(p.tmpDir)
	})
}
