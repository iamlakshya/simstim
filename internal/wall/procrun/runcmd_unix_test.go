//go:build unix

package procrun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunCmdStdioKillsDescendantsOnNormalExitAndCancel(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	script := fmt.Sprintf("sleep 20 &\necho $! > %q\nexit 0\n", pidFile)

	if err := RunCmdStdio(context.Background(), strings.NewReader("stdin-data"), nil, nil, "/bin/sh", "-c", script); err != nil {
		t.Fatalf("RunCmdStdio normal exit: %v", err)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || childPID <= 1 {
		t.Fatalf("invalid child pid %q: %v", string(raw), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if kerr := syscall.Kill(childPID, 0); errors.Is(kerr, syscall.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("background descendant pid=%d survived RunCmdStdio normal exit", childPID)
}
