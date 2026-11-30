//go:build linux

package hosttest

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// reapEnvChildren waits for and reaps any remaining subprocesses spawned under
// root (identified by XDG_RUNTIME_DIR=<root>/run in /proc/<pid>/environ), such
// as a --rm supervisor finishing its exit after removing its session directory.
// This prevents late background writes from recreating ht* after RemoveAll.
func reapEnvChildren(root string, timeout time.Duration) {
	if root == "" {
		return
	}
	needle := []byte("XDG_RUNTIME_DIR=" + filepath.Join(root, "run") + "\x00")
	self := os.Getpid()
	deadline := time.Now().Add(timeout)
	killed := false
	for {
		pids := findEnvPIDs(needle, self)
		if len(pids) == 0 {
			return
		}
		for _, pid := range pids {
			var ws syscall.WaitStatus
			_, _ = syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		}
		if time.Now().After(deadline) {
			if !killed {
				killed = true
				for _, pid := range pids {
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
