package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

// When a holder stops before its socket answers, the user reads the last
// line of its log as text: the message and the error, without the time and
// the level.
func TestLogText(t *testing.T) {
	var logs lineLog
	log := logs.logger()
	log.Error("listen failed", "err", errors.New(`listen unix /tmp/s.sock: bind: "address in use"`))
	log.Info("holder starting", "session", "abc", "version", "1.0")
	lines := logs.get()
	for i, want := range []string{`listen failed: listen unix /tmp/s.sock: bind: "address in use"`, "holder starting"} {
		if got := logText(lines[i]); got != want {
			t.Errorf("logText(%q) = %q, want %q", lines[i], got, want)
		}
	}
	// A line an older helper wrote, or one cut short, comes back as it is.
	for _, line := range []string{"2026/10/15 12:00:00.123456 listen: address in use", `time=x msg="cut sho`} {
		if got := logText(line); got != line {
			t.Errorf("logText(%q) = %q, want %q", line, got, line)
		}
	}
}

func TestLaunchFailsClosedOnSystemdProbeFailureAndBoundsSystemdRun(t *testing.T) {
	outsideSessionForTest(t)

	setupFakeSystemd := func(t *testing.T, systemctlScript, systemdRunScript, helperScript string) {
		t.Helper()
		root := t.TempDir()
		rtDir := filepath.Join(root, "run")
		t.Setenv("HOME", root)
		t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
		t.Setenv("XDG_RUNTIME_DIR", rtDir)
		sockDir := filepath.Join(rtDir, "systemd")
		if err := os.MkdirAll(sockDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sockDir, "private"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		binDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctlScript), 0o700); err != nil {
			t.Fatal(err)
		}
		if systemdRunScript != "" {
			if err := os.WriteFile(filepath.Join(binDir, "systemd-run"), []byte(systemdRunScript), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		fakeHelper := filepath.Join(t.TempDir(), "fake-helper")
		if err := os.WriteFile(fakeHelper, []byte(helperScript), 0o700); err != nil {
			t.Fatal(err)
		}
		origExe := holderExecutable
		holderExecutable = func() (string, error) { return fakeHelper, nil }
		t.Cleanup(func() { holderExecutable = origExe })
	}

	const runningSystemctl = "#!/bin/sh\nif [ \"$2\" = \"is-system-running\" ]; then echo running; fi\nexit 0\n"

	t.Run("probe_failure_does_not_fall_back_to_detached", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "detached-ran")
		setupFakeSystemd(t, "#!/bin/sh\necho running\nexit 3\n", "", fmt.Sprintf("#!/bin/sh\ntouch %q\n", marker))

		m := &Manifest{ID: "lnchf001", Name: "launch-fail-closed"}
		err := launchSessionProcessContext(context.Background(), m, "holder", paths.HolderLog(m.ID), 5, 0, 200*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "systemd user manager") {
			t.Fatalf("launchSessionProcessContext err = %v, want systemd probe error", err)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatalf("detached helper ran despite systemd probe failure: statErr=%v", statErr)
		}
	})

	t.Run("systemd_run_bounded_on_background_context", func(t *testing.T) {
		setupFakeSystemd(t, runningSystemctl, "#!/bin/sh\nexec sleep 30\n", "#!/bin/sh\nexit 0\n")

		m := &Manifest{ID: "lnchb002", Name: "launch-bound"}
		start := time.Now()
		err := launchSessionProcessContext(context.Background(), m, "holder", paths.HolderLog(m.ID), 5, 0, 150*time.Millisecond)
		elapsed := time.Since(start)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("launchSessionProcessContext err = %v, want timeout error", err)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("hung systemd-run took %v, want bounded timeout", elapsed)
		}
	})

	t.Run("systemd_run_failure_reports_stderr", func(t *testing.T) {
		setupFakeSystemd(t, runningSystemctl, "#!/bin/sh\necho 'Failed to set property BadProp=1' >&2\nexit 1\n", "#!/bin/sh\nexit 0\n")

		m := &Manifest{ID: "lnche003", Name: "launch-err"}
		err := launchSessionProcessContext(context.Background(), m, "holder", paths.HolderLog(m.ID), 5, 0, 5*time.Second)
		if err == nil || !strings.Contains(err.Error(), "Failed to set property BadProp=1") {
			t.Fatalf("launchSessionProcessContext err = %v, want systemd-run stderr", err)
		}
		if strings.Contains(err.Error(), "timed out") || strings.Contains(err.Error(), "context canceled") {
			t.Fatalf("launchSessionProcessContext err = %v, must not misreport failure as timeout", err)
		}
	})
}

func TestHost2UnitMemoryLimitAndSystemdUserConsistency(t *testing.T) {
	// 1. Nitro normalization: 1500 MiB rounds up via nitro.NormalizeMemoryMiB in both admission and launch.
	raw := int64(1500) << 20
	normMiB, err := nitro.NormalizeMemoryMiB(raw)
	if err != nil {
		t.Fatalf("NormalizeMemoryMiB: %v", err)
	}
	mNitro := &Manifest{
		Limits: Limits{MemoryMax: raw},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: nitro.DriverName},
	}
	wantNitro := sandbox.MicroVMUnitMemoryMax(normMiB << 20)
	if got := unitMemoryLimit(mNitro); got != wantNitro {
		t.Fatalf("unitMemoryLimit(nitro 1500MiB) = %d, want %d (sandboxDeclaredMemory=%d)", got, wantNitro, sandboxDeclaredMemory(mNitro))
	}

	// 2. Explicit m.Limits.Declared is respected by unitMemoryLimit.
	mDeclared := &Manifest{
		Limits: Limits{MemoryMax: 1 << 30, Declared: 3 << 30},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if got := unitMemoryLimit(mDeclared); got != 3<<30 {
		t.Fatalf("unitMemoryLimit(Declared=3GiB) = %d, want %d", got, int64(3<<30))
	}

	// 3. SystemdUser rejects "running" with unexpected exit code 3 (matching userManagerScopeWanted)
	// and respects gitScopeProbeTimeout.
	home := t.TempDir()
	rtDir := filepath.Join(home, "run")
	t.Setenv("XDG_RUNTIME_DIR", rtDir)
	sockDir := filepath.Join(rtDir, "systemd")
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sockDir, "private"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	sc := filepath.Join(binDir, "systemctl")
	if err := os.WriteFile(sc, []byte("#!/bin/sh\necho running\nexit 3\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if SystemdUser() {
		t.Fatal("SystemdUser accepted 'running' with exit code 3, want false")
	}

	// 4. Slow systemctl obeys gitScopeProbeTimeout instead of hanging.
	oldTimeout := gitScopeProbeTimeout
	gitScopeProbeTimeout = 80 * time.Millisecond
	t.Cleanup(func() { gitScopeProbeTimeout = oldTimeout })
	if err := os.WriteFile(sc, []byte("#!/bin/sh\nsleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if SystemdUser() {
		t.Fatal("SystemdUser returned true on hung systemctl")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SystemdUser took %v on hung systemctl, want bounded timeout", elapsed)
	}
}
