//go:build linux

package hosttest

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestIsProcessZombieParsesProcStat(t *testing.T) {
	dir := t.TempDir()
	orig := procRoot
	procRoot = dir
	t.Cleanup(func() { procRoot = orig })

	writeStat := func(pid, body string) {
		t.Helper()
		p := filepath.Join(dir, pid)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "stat"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeStat("123", "123 (foo (bar)) Z 1 2 3\n")
	writeStat("124", "124 (sleep) S 1 2 3\n")
	writeStat("125", "125 (dead) X 1 2 3\n")

	if !isProcessZombie(123) {
		t.Error("isProcessZombie(123) = false, want true for Z state with parens in comm")
	}
	if isProcessZombie(124) {
		t.Error("isProcessZombie(124) = true, want false for S state")
	}
	if !isProcessZombie(125) {
		t.Error("isProcessZombie(125) = false, want true for X state")
	}
}

func TestReapEnvChildrenReapsKilledZombie(t *testing.T) {
	root := t.TempDir()
	runDir := filepath.Join(root, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sleep", "30")
	cmd.Env = append(os.Environ(), "XDG_RUNTIME_DIR="+runDir)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		var ws syscall.WaitStatus
		_, _ = syscall.Wait4(pid, &ws, 0, nil)
	})

	reapEnvChildren(root, 30*time.Millisecond)

	// Kill(pid, 0) succeeds on an unreaped zombie; ESRCH proves Wait4 reaped it.
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("pid %d still present after reapEnvChildren (kill 0 err=%v, zombie=%v)", pid, err, isProcessZombie(pid))
	}
}

func TestFindEnvPIDsDetectsPendingChildExec(t *testing.T) {
	const self = 500
	needle := []byte("XDG_RUNTIME_DIR=/tmp/root/run\x00")

	writeProc := func(t *testing.T, dir, pid, stat, env string) {
		t.Helper()
		p := filepath.Join(dir, pid)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "stat"), []byte(stat), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "environ"), []byte(env), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name        string
		setup       func(t *testing.T, dir string)
		wantPIDs    []int
		wantPending bool
	}{
		{
			name: "live direct child with empty environ",
			setup: func(t *testing.T, dir string) {
				writeProc(t, dir, "501", "501 (sleep) R 500 500 500 0 0 4194304\n", "")
			},
			wantPending: true,
		},
		{
			name: "live direct child with PF_FORKNOEXEC and parent environ",
			setup: func(t *testing.T, dir string) {
				writeProc(t, dir, "502", "502 (test) R 500 500 500 0 0 4194368\n", "XDG_RUNTIME_DIR=/run/user/1000\x00")
			},
			wantPending: true,
		},
		{
			name: "zombie direct child with empty environ is not pending",
			setup: func(t *testing.T, dir string) {
				writeProc(t, dir, "503", "503 (sleep) Z 500 500 500 0 0 4194304\n", "")
			},
			wantPending: false,
		},
		{
			name: "unrelated non-child with empty environ is not pending",
			setup: func(t *testing.T, dir string) {
				writeProc(t, dir, "504", "504 (other) S 1 1 1 0 0 4194304\n", "")
			},
			wantPending: false,
		},
		{
			name: "settled direct child with different environ is not pending",
			setup: func(t *testing.T, dir string) {
				writeProc(t, dir, "505", "505 (other) S 500 500 500 0 0 4194304\n", "XDG_RUNTIME_DIR=/tmp/other/run\x00")
			},
			wantPending: false,
		},
		{
			name: "matching environ returns pid",
			setup: func(t *testing.T, dir string) {
				writeProc(t, dir, "506", "506 (sleep) S 500 500 500 0 0 4194304\n", "FOO=1\x00XDG_RUNTIME_DIR=/tmp/root/run\x00")
			},
			wantPIDs:    []int{506},
			wantPending: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			orig := procRoot
			procRoot = dir
			t.Cleanup(func() { procRoot = orig })
			tc.setup(t, dir)

			pids, pending := findEnvPIDs(needle, self)
			slices.Sort(pids)
			if !slices.Equal(pids, tc.wantPIDs) || pending != tc.wantPending {
				t.Fatalf("findEnvPIDs = (%v, %v), want (%v, %v)", pids, pending, tc.wantPIDs, tc.wantPending)
			}
		})
	}
}
