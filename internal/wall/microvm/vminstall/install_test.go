package vminstall

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

func TestLockRuntimeInstallRejectsEmptyAndDotDirs(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)

	for _, bad := range []string{"", "   ", ".", "..", string(filepath.Separator)} {
		if _, err := LockRuntimeInstall(context.Background(), bad); err == nil {
			t.Errorf("LockRuntimeInstall(%q) succeeded, want error", bad)
		}
		if _, err := InstallRuntimeBundle(
			context.Background(),
			RuntimeInstallOptions{Dir: bad},
			func(context.Context, string, string) error {
				t.Fatalf("ensureFiles called for invalid dir %q", bad)
				return nil
			},
			func(string, string, *microvm.ToolsRecord) any { return map[string]string{} },
			"test",
		); err == nil {
			t.Errorf("InstallRuntimeBundle(Dir=%q) succeeded, want error", bad)
		}
	}

	// Ensure no stray "..lock" or "..json" was created in CWD.
	entries, err := os.ReadDir(cwd)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("unexpected files created in cwd: %v", entries)
	}
}

func TestLockRuntimeInstallTakesStoreLockForRelativePathUnderArtefacts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	artDir := paths.ArtefactsDir()
	rtDir := paths.ArtefactsRuntimeDir()
	if err := os.MkdirAll(rtDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(artDir)

	// Hold an exclusive lock on artefacts/.store.lock (simulating host.PruneRuntime).
	unlockPrune, err := wall.LockFile(context.Background(), filepath.Join(artDir, ".store.lock"), true)
	if err != nil {
		t.Fatalf("LockFile(.store.lock): %v", err)
	}
	defer unlockPrune()

	shortCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	relTarget := filepath.Join("runtime", "chv-test")
	if _, err := LockRuntimeInstall(shortCtx, relTarget); err == nil || !strings.Contains(err.Error(), "lock runtime store") {
		t.Fatalf("LockRuntimeInstall(%q) while .store.lock held = %v, want store lock error", relTarget, err)
	}

	// Once .store.lock is released, relative path install succeeds and writes the sibling receipt.
	unlockPrune()
	out, err := InstallRuntimeBundle(
		context.Background(),
		RuntimeInstallOptions{Dir: relTarget},
		func(_ context.Context, dir, _ string) error {
			return os.MkdirAll(dir, 0o700)
		},
		func(label, arch string, _ *microvm.ToolsRecord) any {
			return map[string]string{"label": label, "arch": arch}
		},
		"test",
	)
	if err != nil {
		t.Fatalf("InstallRuntimeBundle(%q): %v", relTarget, err)
	}
	wantAbs := filepath.Join(rtDir, "chv-test")
	if out.Dir != wantAbs {
		t.Fatalf("out.Dir = %q, want %q", out.Dir, wantAbs)
	}
	raw, err := os.ReadFile(filepath.Join(rtDir, "chv-test.json"))
	if err != nil {
		t.Fatalf("read receipt: %v", err)
	}
	var doc map[string]string
	if err := json.Unmarshal(raw, &doc); err != nil || doc["label"] != "chv-test" {
		t.Fatalf("receipt = %s (%v), want label chv-test", raw, err)
	}
}
