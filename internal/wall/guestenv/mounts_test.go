package guestenv

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/iamlakshya/simstim/internal/wall"
)

func TestPlanHomeSubMountsOrderAndPrecedence(t *testing.T) {
	mounts, statePaths, cachePaths := PlanHomeSubMounts(
		"/host/state",
		[]string{".local/share/opencode", ".claude/projects"},
		"/host/cache",
		[]string{".local/share", ".claude/projects", ".cache/pip"},
		"/home/agent",
	)
	// .claude/projects appears in both; state wins over cache.
	if len(statePaths) != 2 || len(cachePaths) != 2 {
		t.Fatalf("len(statePaths)=%d len(cachePaths)=%d, want 2 and 2", len(statePaths), len(cachePaths))
	}
	if len(mounts) != 4 {
		t.Fatalf("len(mounts)=%d, want 4", len(mounts))
	}
	// Parent .local/share (depth 1) must mount before child .local/share/opencode (depth 2).
	idxParent, idxChild := -1, -1
	for i, m := range mounts {
		switch m.Rel {
		case ".local/share":
			idxParent = i
		case ".local/share/opencode":
			idxChild = i
		case ".claude/projects":
			if m.IsCache {
				t.Fatalf("duplicate .claude/projects should stay state, got cache")
			}
		}
	}
	if idxParent < 0 || idxChild < 0 || idxParent >= idxChild {
		t.Fatalf("expected parent .local/share (%d) before child .local/share/opencode (%d): %+v", idxParent, idxChild, mounts)
	}
}

func TestPrepareSessionDirsExplicitScratchWorkspace(t *testing.T) {
	t.Run("explicit /work/scratch is not overwritten by later /work/* mount", func(t *testing.T) {
		sessDir := filepath.Join(t.TempDir(), "sess1")
		scratchHost := filepath.Join(t.TempDir(), "user-scratch")
		otherHost := filepath.Join(t.TempDir(), "user-other")
		prep, err := PrepareSessionDirs("test wall", wall.Spec{
			ID:         "sess1",
			SessionDir: sessDir,
			Mounts: []wall.Mount{
				{Host: scratchHost, Guest: "/work/scratch", Write: true},
				{Host: otherHost, Guest: "/work/other", Write: true},
			},
		})
		if err != nil {
			t.Fatalf("PrepareSessionDirs: %v", err)
		}
		if prep.WorkspaceGuest != "/work/scratch" || prep.WorkspaceHost != scratchHost {
			t.Fatalf("workspace = (%q, %q), want (%q, %q)", prep.WorkspaceGuest, prep.WorkspaceHost, "/work/scratch", scratchHost)
		}
		if len(prep.ExtraRW) != 1 || prep.ExtraRW[0].Dest != "/work/other" || prep.ExtraRW[0].Source != otherHost {
			t.Fatalf("ExtraRW = %+v, want single /work/other mount", prep.ExtraRW)
		}
	})

	t.Run("standalone /work/scratch does not chmod existing host directory", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX directory permission test")
		}
		sessDir := filepath.Join(t.TempDir(), "sess2")
		userDir := filepath.Join(t.TempDir(), "project")
		if err := os.MkdirAll(userDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(userDir, 0o755); err != nil {
			t.Fatal(err)
		}
		prep, err := PrepareSessionDirs("test wall", wall.Spec{
			ID:         "sess2",
			SessionDir: sessDir,
			Mounts: []wall.Mount{
				{Host: userDir, Guest: "/work/scratch", Write: true},
			},
		})
		if err != nil {
			t.Fatalf("PrepareSessionDirs: %v", err)
		}
		if prep.WorkspaceHost != userDir {
			t.Fatalf("WorkspaceHost = %q, want %q", prep.WorkspaceHost, userDir)
		}
		fi, err := os.Stat(userDir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("existing host dir mode changed to %o, want unchanged 0755", fi.Mode().Perm())
		}
	})

	t.Run("no workspace mount creates private scratch dir", func(t *testing.T) {
		sessDir := filepath.Join(t.TempDir(), "sess3")
		prep, err := PrepareSessionDirs("test wall", wall.Spec{
			ID:         "sess3",
			SessionDir: sessDir,
		})
		if err != nil {
			t.Fatalf("PrepareSessionDirs: %v", err)
		}
		wantHost := filepath.Join(sessDir, "work")
		if prep.WorkspaceGuest != "/work/scratch" || prep.WorkspaceHost != wantHost {
			t.Fatalf("workspace = (%q, %q), want (/work/scratch, %q)", prep.WorkspaceGuest, prep.WorkspaceHost, wantHost)
		}
		if fi, err := os.Stat(wantHost); err != nil || !fi.IsDir() {
			t.Fatalf("scratch dir not created at %s: %v", wantHost, err)
		}
	})
}
