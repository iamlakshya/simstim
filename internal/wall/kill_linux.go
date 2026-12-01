//go:build linux

package wall

import (
	"errors"
	"syscall"
	"time"
)

// KillProcessTree sends SIGKILL to rootPID, every descendant process, and their
// process groups (excluding the caller's own process group), then waits briefly
// for descendants other than rootPID to disappear. rootPID itself is reaped by
// its parent via cmd.Wait.
func KillProcessTree(rootPID int) {
	if rootPID <= 0 {
		return
	}
	selfPGID := syscall.Getpgrp()
	killed := map[int]bool{}
	for range 6 {
		if !killTreePass(rootPID, selfPGID, killed) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rootPID > 1 && rootPID != selfPGID {
		_ = killProcessFn(-rootPID, syscall.SIGKILL)
	}
	_ = killProcessFn(rootPID, syscall.SIGKILL)

	delete(killed, rootPID)
	waitKilledPIDs(killed, 2*time.Second)
}

func killTreePass(rootPID, selfPGID int, killed map[int]bool) bool {
	pids, _ := descendantPIDsFn(rootPID)
	if len(pids) == 0 {
		return false
	}
	sentNew := false
	pgids := map[int]bool{}
	for _, pid := range pids {
		if !killed[pid] {
			killed[pid] = true
			sentNew = true
		}
		if pgid, err := syscall.Getpgid(pid); err == nil && pgid > 1 && pgid != selfPGID {
			pgids[pgid] = true
		}
	}
	for pgid := range pgids {
		_ = killProcessFn(-pgid, syscall.SIGKILL)
	}
	for _, pid := range pids {
		_ = killProcessFn(pid, syscall.SIGKILL)
	}
	return sentNew
}

func waitKilledPIDs(killed map[int]bool, timeout time.Duration) {
	if len(killed) == 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for len(killed) > 0 && time.Now().Before(deadline) {
		for pid := range killed {
			state, ok, err := procStateByteFn(pid)
			if (err == nil && (!ok || state == 'Z')) || errors.Is(killProcessFn(pid, 0), syscall.ESRCH) {
				delete(killed, pid)
			}
		}
		if len(killed) > 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
}
