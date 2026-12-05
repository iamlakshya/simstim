package wall

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPublishDirAtomicReplacesAndRollsBack(t *testing.T) {
	tmp := t.TempDir()
	dest := filepath.Join(tmp, "dest")
	if err := os.MkdirAll(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "marker"), []byte("old"), 0o444); err != nil {
		t.Fatal(err)
	}

	// Failure when stage does not exist must fail before moving dest aside.
	origRename := renameDirFn
	renames := 0
	renameDirFn = func(oldpath, newpath string) error {
		renames++
		return origRename(oldpath, newpath)
	}
	if err := PublishDirAtomic(filepath.Join(tmp, "missing-stage"), dest); err == nil {
		renameDirFn = origRename
		t.Fatal("PublishDirAtomic with missing stage = nil, want error")
	}
	renameDirFn = origRename
	if renames != 0 {
		t.Fatalf("PublishDirAtomic called rename %d times when stage was missing, want 0", renames)
	}
	gotOld, err := os.ReadFile(filepath.Join(dest, "marker"))
	if err != nil || string(gotOld) != "old" {
		t.Fatalf("previous dest lost after failed publish: data=%q err=%v", gotOld, err)
	}

	// Normal publish atomically swaps stage into dest over read-only files.
	stage := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "marker"), []byte("new"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := PublishDirAtomic(stage, dest); err != nil {
		t.Fatalf("PublishDirAtomic: %v", err)
	}
	gotNew, err := os.ReadFile(filepath.Join(dest, "marker"))
	if err != nil || string(gotNew) != "new" {
		t.Fatalf("published dest = %q, err=%v; want \"new\"", gotNew, err)
	}
}

func TestPublishDirAtomicRemovesReadOnlyBackupSubdirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permission test")
	}
	tmp := t.TempDir()
	dest := filepath.Join(tmp, "dest")
	roSub := filepath.Join(dest, "readonly")
	if err := os.MkdirAll(roSub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roSub, "file"), []byte("old"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roSub, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roSub, 0o700) })

	stage := filepath.Join(tmp, "stage")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "file"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := PublishDirAtomic(stage, dest); err != nil {
		t.Fatalf("PublishDirAtomic over read-only subdir: %v", err)
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".dest.old-") {
			t.Fatalf("stale backup directory left behind: %s", e.Name())
		}
	}
}

func TestPublishDirAtomicSurfacesRollbackAndCleanupErrors(t *testing.T) {
	t.Run("rollback failure joined with backup path", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "dest")
		stage := filepath.Join(tmp, "stage")
		for _, d := range []string{dest, stage} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		origRename := renameDirFn
		t.Cleanup(func() { renameDirFn = origRename })
		step := 0
		renameDirFn = func(oldpath, newpath string) error {
			step++
			switch step {
			case 1:
				return origRename(oldpath, newpath) // dest -> backup succeeds
			case 2:
				return errors.New("stage rename fault")
			default:
				return errors.New("rollback rename fault")
			}
		}
		err := PublishDirAtomic(stage, dest)
		if err == nil {
			t.Fatal("PublishDirAtomic = nil, want joined publish and rollback error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "stage rename fault") || !strings.Contains(msg, "rollback rename fault") || !strings.Contains(msg, ".dest.old-") {
			t.Fatalf("PublishDirAtomic err = %q, want publish, rollback and backup path", msg)
		}
	})

	t.Run("backup removal failure surfaced after publish", func(t *testing.T) {
		tmp := t.TempDir()
		dest := filepath.Join(tmp, "dest")
		stage := filepath.Join(tmp, "stage")
		for _, d := range []string{dest, stage} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		origRemove := removeAllDirFn
		t.Cleanup(func() { removeAllDirFn = origRemove })
		removeAllDirFn = func(string) error { return errors.New("sticky backup") }

		err := PublishDirAtomic(stage, dest)
		if err == nil {
			t.Fatal("PublishDirAtomic = nil, want backup cleanup error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "published ") || !strings.Contains(msg, ".dest.old-") || !strings.Contains(msg, "sticky backup") {
			t.Fatalf("PublishDirAtomic err = %q, want published notice, backup path and removal error", msg)
		}
	})
}
