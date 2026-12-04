//go:build unix

package client

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunBoundedShellCommandKillsDescendantsOnTimeout(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	script := "sleep 30 & echo $! > " + ShellQuote(pidFile) + "; wait"
	_, _, _, err := runBoundedShellCommand(ctx, script, false, maxSecret)
	if err == nil {
		t.Fatal("expected timeout error from runBoundedShellCommand")
	}
	raw, rerr := os.ReadFile(pidFile)
	if rerr != nil {
		t.Fatalf("read child pid: %v", rerr)
	}
	pid, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if perr != nil || pid <= 0 {
		t.Fatalf("invalid child pid %q: %v", string(raw), perr)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })

	// Poll briefly for kernel process reaping after SIGKILL to the process group.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if kerr := syscall.Kill(pid, 0); kerr != nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("descendant pid %d survived runBoundedShellCommand timeout", pid)
}

func TestSSHConfigValuesCapsOutputAndForwardShellSetWaitDelay(t *testing.T) {
	binDir := t.TempDir()
	fakeSSH := filepath.Join(binDir, "ssh")
	// Emit >8 MiB when -G is passed to prove ConfigValues uses the shared bounded helper.
	script := `#!/bin/sh
for a in "$@"; do
  if [ "$a" = "-G" ]; then
    head -c 9000000 /dev/zero | tr '\0' 'a'
    printf '\n'
    exit 0
  fi
done
exit 0
`
	if err := os.WriteFile(fakeSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	st := NewStore(Roots{ConfigDir: t.TempDir(), CacheDir: t.TempDir(), StateDir: t.TempDir(), HomeDir: t.TempDir()})
	s := &SSH{Host: Host{Name: "bigssh", SSH: "me@example.invalid", Trusted: true}, Store: st}
	if _, err := s.ConfigValues(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("ConfigValues err = %v, want output exceeded error", err)
	}

	// Switch fake ssh to print minimal clean ssh -G output for Forward and Shell checks.
	if err := os.WriteFile(fakeSSH, []byte("#!/bin/sh\necho 'hostname example.invalid'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fwdCmd, err := s.Forward(context.Background(), []ForwardPair{{Local: 12345, RemoteHost: "127.0.0.1", Remote: 8080}})
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}
	if fwdCmd.WaitDelay != sshWaitDelay {
		t.Fatalf("Forward WaitDelay = %v, want %v", fwdCmd.WaitDelay, sshWaitDelay)
	}
	shCmd, err := s.Shell(context.Background())
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if shCmd.WaitDelay != sshWaitDelay {
		t.Fatalf("Shell WaitDelay = %v, want %v", shCmd.WaitDelay, sshWaitDelay)
	}
}

func TestProbeBinaryVersionCapsOutputAndWaitDelay(t *testing.T) {
	t.Run("overflow", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "noisy")
		script := "#!/bin/sh\nhead -c 70000 /dev/zero | tr '\\0' 'x'\n"
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := ProbeBinaryVersion(context.Background(), bin); err == nil || !strings.Contains(err.Error(), "exceeded") {
			t.Fatalf("ProbeBinaryVersion overflow err = %v, want exceeded", err)
		}
	})

	t.Run("inherited-pipe-bounded-by-waitdelay", func(t *testing.T) {
		pidFile := filepath.Join(t.TempDir(), "bg.pid")
		bin := filepath.Join(t.TempDir(), "holder")
		script := "#!/bin/sh\nsleep 30 &\necho $! > " + ShellQuote(pidFile) + "\nexit 0\n"
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if raw, err := os.ReadFile(pidFile); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
			}
		})

		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		_, err := ProbeBinaryVersion(ctx, bin)
		if err == nil {
			t.Fatal("expected WaitDelay/parse error when background child holds stdout")
		}
		if elapsed := time.Since(start); elapsed > 4*time.Second {
			t.Fatalf("ProbeBinaryVersion hung for %v despite %v WaitDelay", elapsed, sshWaitDelay)
		}
	})
}
