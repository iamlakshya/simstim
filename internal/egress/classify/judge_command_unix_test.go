//go:build unix

package classify

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func waitPIDDead(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("descendant pid %d stayed alive after CommandJudge returned", pid)
}

func readChildPID(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil {
			s := strings.TrimSpace(string(raw))
			if pid, perr := strconv.Atoi(s); perr == nil && pid > 1 {
				return pid
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for descendant pid file %s", path)
	return 0
}

func TestCommandJudgeKillsProcessGroupOnTimeoutAndExit(t *testing.T) {
	t.Run("timeout kills descendant in process group", func(t *testing.T) {
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "child.pid")
		script := filepath.Join(dir, "slow-judge.sh")
		src := "#!/bin/sh\nsleep 30 &\necho $! > " + pidFile + ".tmp && mv " + pidFile + ".tmp " + pidFile + "\nwait\n"
		if err := os.WriteFile(script, []byte(src), 0o700); err != nil {
			t.Fatal(err)
		}

		cj, err := NewCommandJudge(script)
		if err != nil {
			t.Fatalf("NewCommandJudge: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		_, jerr := cj.Judge(ctx, JudgeRequest{Host: "slow.example", Port: 443})
		if jerr == nil {
			t.Fatal("expected CommandJudge timeout error")
		}
		pid := readChildPID(t, pidFile)
		waitPIDDead(t, pid, 2*time.Second)
	})

	t.Run("ordinary exit kills surviving descendant in process group", func(t *testing.T) {
		dir := t.TempDir()
		pidFile := filepath.Join(dir, "child.pid")
		script := filepath.Join(dir, "orphan-judge.sh")
		src := "#!/bin/sh\nsleep 30 >/dev/null 2>&1 &\necho $! > " + pidFile + ".tmp && mv " + pidFile + ".tmp " + pidFile + "\n" +
			"printf '{\"decision\":\"allow\",\"reason\":\"ok\",\"scope\":\"once\"}\\n'\n"
		if err := os.WriteFile(script, []byte(src), 0o700); err != nil {
			t.Fatal(err)
		}

		cj, err := NewCommandJudge(script)
		if err != nil {
			t.Fatalf("NewCommandJudge: %v", err)
		}
		ans, jerr := cj.Judge(context.Background(), JudgeRequest{Host: "orphan.example", Port: 443})
		if jerr != nil {
			t.Fatalf("CommandJudge: %v", jerr)
		}
		if ans.Decision != DecisionAllow {
			t.Fatalf("Decision = %q, want allow", ans.Decision)
		}
		pid := readChildPID(t, pidFile)
		waitPIDDead(t, pid, 2*time.Second)
	})
}
