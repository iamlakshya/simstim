package host

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
)

func TestLaunchFailsClosedOnSystemdProbeFailureAndBoundsSystemdRun(t *testing.T) {
	outsideSessionForTest(t)

	t.Run("probe_failure_does_not_fall_back_to_detached", func(t *testing.T) {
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
		if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte("#!/bin/sh\necho running\nexit 3\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		marker := filepath.Join(t.TempDir(), "detached-ran")
		fakeHelper := filepath.Join(t.TempDir(), "fake-helper")
		if err := os.WriteFile(fakeHelper, []byte(fmt.Sprintf("#!/bin/sh\ntouch %q\n", marker)), 0o700); err != nil {
			t.Fatal(err)
		}
		origExe := holderExecutable
		holderExecutable = func() (string, error) { return fakeHelper, nil }
		t.Cleanup(func() { holderExecutable = origExe })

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
		if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte("#!/bin/sh\nif [ \"$2\" = \"is-system-running\" ]; then echo running; fi\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "systemd-run"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		fakeHelper := filepath.Join(t.TempDir(), "fake-helper")
		if err := os.WriteFile(fakeHelper, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		origExe := holderExecutable
		holderExecutable = func() (string, error) { return fakeHelper, nil }
		t.Cleanup(func() { holderExecutable = origExe })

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
}
