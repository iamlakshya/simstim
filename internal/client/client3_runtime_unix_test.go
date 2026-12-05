//go:build unix

package client

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/schema"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestRunLaptopHooksKillsBackgroundDescendantsUnix(t *testing.T) {
	ev := BuildHookEvent(HookInput{
		Event:   LaptopHookDetach,
		Host:    "dev",
		Session: schema.AlertEventSession{ID: "s1", Name: "w1", Agent: "shell"},
	})
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	cmd := fmt.Sprintf("sleep 30 </dev/null >/dev/null 2>&1 & echo $! > %s", ShellQuote(pidFile))
	fails := RunLaptopHooks(t.Context(), []HookConfig{
		{Run: cmd, Timeout: "5s"},
	}, ev, HookRunOptions{Env: os.Environ()})
	if len(fails) != 0 {
		t.Fatalf("background-child hook failures = %+v, want nil", fails)
	}
	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(rawPID), err)
	}
	if !testhome.WaitProcessGone(pid, 2*time.Second) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("background hook child pid %d survived hook completion", pid)
	}
}
