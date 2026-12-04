//go:build !linux

package host

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

func procInfoPS(pid int) (startTok string, args []string, ok bool) {
	if pid <= 1 {
		return "", nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-p", strconv.Itoa(pid), "-o", "lstart=,command=").Output()
	if err != nil {
		return "", nil, false
	}
	fields := strings.Fields(string(out))
	// lstart is 5 whitespace-separated tokens (e.g. "Fri Dec  4 13:45:00 2026").
	if len(fields) < 6 {
		return "", nil, false
	}
	return strings.Join(fields[:5], " "), fields[5:], true
}

func argsMatchHolder(args []string, id, holderBinary string) bool {
	if len(args) == 0 || id == "" || !slices.Contains(args, id) {
		return false
	}
	exe := args[0]
	if versionOf(paths.BinDir(), exe) != "" {
		return true
	}
	if holderBinary != "" && exe == holderBinary {
		return true
	}
	self, err := os.Executable()
	return err == nil && self != "" && exe == self
}

func matchesHolderProc(pid int, id, holderBinary string) bool {
	_, args, ok := procInfoPS(pid)
	return ok && argsMatchHolder(args, id, holderBinary)
}

func waitGoneHolder(pid int, id, holderBinary string, timeout time.Duration) bool {
	startTok, args, ok := procInfoPS(pid)
	if !ok || !argsMatchHolder(args, id, holderBinary) {
		return true
	}
	return waitGonePSToken(pid, startTok, timeout)
}

func killHolderSafe(pid int, id, holderBinary string, checkIdentity bool) (killed, mismatched bool) {
	startTok, args, ok := procInfoPS(pid)
	if !ok {
		return true, false
	}
	if checkIdentity && !argsMatchHolder(args, id, holderBinary) {
		return false, true
	}
	if cur, _, ok := procInfoPS(pid); !ok || cur != startTok {
		return true, false
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
	if waitGonePSToken(pid, startTok, stopWait) {
		return true, false
	}
	if cur, _, ok := procInfoPS(pid); !ok || cur != startTok {
		return true, false
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	return waitGonePSToken(pid, startTok, stopWait), false
}

func waitGonePSToken(pid int, startTok string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	wait := 10 * time.Millisecond
	for {
		var ws syscall.WaitStatus
		if p, _ := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); p == pid {
			return true
		}
		cur, _, ok := procInfoPS(pid)
		if !ok || cur != startTok {
			return true
		}
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(wait)
		if wait < 50*time.Millisecond {
			wait *= 2
		}
	}
}
