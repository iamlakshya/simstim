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
	// A freshly spawned child can return from Start() while still inside execve:
	// either with PF_FORKNOEXEC still set (parent environ) or after exec_mmap()
	// before create_elf_tables() populates /proc/<pid>/environ (empty environ).
	// While any live direct child is in that window, keep rescanning up to a
	// bounded settle deadline instead of concluding nothing under root exists.
	execSettleDeadline := time.Now().Add(min(max(timeout, 2*time.Second), 5*time.Second))
	tracked := map[int]bool{}
	killed := false
	for {
		pids, pendingChildExec := findEnvPIDs(needle, self)
		for _, pid := range pids {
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
			if !pendingChildExec || time.Now().After(execSettleDeadline) {
				return
			}
			time.Sleep(5 * time.Millisecond)
			continue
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

func findEnvPIDs(needle []byte, self int) (pids []int, pendingChildExec bool) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, false
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == self {
			continue
		}
		envPath := filepath.Join(procRoot, strconv.Itoa(pid), "environ")
		env, err := os.ReadFile(envPath)
		if err != nil {
			continue
		}
		if bytes.Contains(env, needle) {
			pids = append(pids, pid)
			continue
		}
		state, ppid, flags, ok := readProcStat(pid)
		if !ok || ppid != self || isDeadState(state) {
			continue
		}
		if flags&pfForkNoExec != 0 || len(env) == 0 {
			pendingChildExec = true
			continue
		}
		// Re-read environ once after confirming PF_FORKNOEXEC is clear so a child
		// that finished execve between the first environ read and readProcStat is
		// not missed.
		env2, err := os.ReadFile(envPath)
		if err != nil {
			continue
		}
		if bytes.Contains(env2, needle) {
			pids = append(pids, pid)
		} else if len(env2) == 0 {
			pendingChildExec = true
		}
	}
	return pids, pendingChildExec
}
