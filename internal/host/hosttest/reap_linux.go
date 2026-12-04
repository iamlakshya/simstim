//go:build linux

package hosttest

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// reapEnvChildren waits for and reaps any remaining subprocesses spawned under
// root (identified by XDG_RUNTIME_DIR=<root>/run in /proc/<pid>/environ), such
// as a --rm supervisor finishing its exit after removing its session directory.
// Discovered PIDs are retained across scans so exited or SIGKILLed zombies
// (whose /proc/<pid>/environ is empty) are still reaped before returning.
func reapEnvChildren(root string, timeout time.Duration) {
	if root == "" {
		return
	}
	needle := []byte("XDG_RUNTIME_DIR=" + filepath.Join(root, "run") + "\x00")
	self := os.Getpid()
	deadline := time.Now().Add(timeout)
	tracked := map[int]bool{}
	killed := false
	for {
		for _, pid := range findEnvPIDs(needle, self) {
			tracked[pid] = true
		}
		for pid := range tracked {
			var ws syscall.WaitStatus
			wpid, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
			switch {
			case err == nil && wpid == pid:
				delete(tracked, pid)
			case errors.Is(err, syscall.EINTR):
			case errors.Is(err, syscall.ECHILD):
				if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) || isProcessZombie(pid) {
					delete(tracked, pid)
				}
			case err != nil:
				delete(tracked, pid)
			}
		}
		if len(tracked) == 0 {
			return
		}
		if time.Now().After(deadline) {
			if !killed {
				killed = true
				for pid := range tracked {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
				deadline = time.Now().Add(2 * time.Second)
				continue
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func findEnvPIDs(needle []byte, self int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == self {
			continue
		}
		env, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
		if err != nil {
			continue
		}
		if bytes.Contains(env, needle) {
			out = append(out, pid)
		}
	}
	return out
}
