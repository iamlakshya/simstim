package guest

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGuestKeepFilesSaveAndRestore(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	runDir := filepath.Join(tmp, "run")
	keepDir := filepath.Join(runDir, "keep")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)

	// Pre-populate kept .bash_history in <runDir>/keep and a refused file.
	if err := os.WriteFile(filepath.Join(keepDir, ".bash_history"), []byte("echo first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, ".bashrc"), []byte("echo evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := &runner{
		runDir:    runDir,
		keepFiles: []string{".bash_history", ".bashrc"},
	}
	if err := r.restoreKeepFiles(); err != nil {
		t.Fatalf("restoreKeepFiles: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(home, ".bash_history"))
	if err != nil || string(got) != "echo first\n" {
		t.Fatalf("restored .bash_history = %q, %v", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(home, ".bashrc")); err == nil {
		t.Fatal(".bashrc was restored despite refusal list")
	}

	// Modify .bash_history in guest home, save on stop, verify persistence.
	if err := os.WriteFile(filepath.Join(home, ".bash_history"), []byte("echo first\necho second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.saveKeepFiles(); err != nil {
		t.Fatalf("saveKeepFiles: %v", err)
	}
	saved, err := os.ReadFile(filepath.Join(keepDir, ".bash_history"))
	if err != nil || string(saved) != "echo first\necho second\n" {
		t.Fatalf("saved .bash_history = %q, %v", string(saved), err)
	}
}

func TestSaveKeepFilesRemovesStaleSidecarsAndUsesGuestHome(t *testing.T) {
	tmp := t.TempDir()
	otherHome := filepath.Join(tmp, "other-home")
	guestHome := filepath.Join(tmp, "guest-home")
	runDir := filepath.Join(tmp, "run")
	keepDir := filepath.Join(runDir, "keep")
	for _, d := range []string{otherHome, guestHome, keepDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", otherHome)

	// Pre-populate keepDir with a SQLite DB + WAL/SHM sidecars from an earlier run.
	if err := os.WriteFile(filepath.Join(keepDir, "state.db"), []byte("old-db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, "state.db-wal"), []byte("stale-wal"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, "state.db-shm"), []byte("stale-shm"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, ".bash_history"), []byte("old-hist\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate SQLite checkpoint: guestHome has updated state.db, no -wal/-shm, and deleted .bash_history.
	if err := os.WriteFile(filepath.Join(guestHome, "state.db"), []byte("checkpointed-db"), 0o600); err != nil {
		t.Fatal(err)
	}

	r := &runner{
		runDir:    runDir,
		guestHome: guestHome,
		keepFiles: []string{"state.db", ".bash_history"},
	}
	if err := r.saveKeepFiles(); err != nil {
		t.Fatalf("saveKeepFiles: %v", err)
	}

	gotDB, err := os.ReadFile(filepath.Join(keepDir, "state.db"))
	if err != nil || string(gotDB) != "checkpointed-db" {
		t.Errorf("saved state.db = %q (%v), want checkpointed-db", string(gotDB), err)
	}
	for _, stale := range []string{"state.db-wal", "state.db-shm", ".bash_history"} {
		if _, err := os.Stat(filepath.Join(keepDir, stale)); !os.IsNotExist(err) {
			t.Errorf("stale persisted file %s still present in keepDir: err=%v", stale, err)
		}
	}

	// Verify no leftover temp files remain in keepDir.
	entries, err := os.ReadDir(keepDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".keep-tmp-") {
			t.Errorf("leftover temp file in keepDir: %s", e.Name())
		}
	}
}

func TestSaveKeepFilesSurfacesErrorsRefusesSymlinksAndPreservesPriorFile(t *testing.T) {
	tmp := t.TempDir()
	guestHome := filepath.Join(tmp, "guest-home")
	runDir := filepath.Join(tmp, "run")
	keepDir := filepath.Join(runDir, "keep")
	for _, d := range []string{guestHome, keepDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Prior persisted history must survive a failed save (symlink or unreadable source).
	if err := os.WriteFile(filepath.Join(keepDir, ".bash_history"), []byte("good-prior-history\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(guestHome, "secret.txt")
	if err := os.WriteFile(secret, []byte("do-not-copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(guestHome, ".bash_history")); err != nil {
		t.Fatal(err)
	}

	r := &runner{
		runDir:    runDir,
		guestHome: guestHome,
		keepFiles: []string{".bash_history"},
	}
	if err := r.saveKeepFiles(); err == nil {
		t.Fatal("saveKeepFiles succeeded on symlink source, want error")
	}
	got, err := os.ReadFile(filepath.Join(keepDir, ".bash_history"))
	if err != nil || string(got) != "good-prior-history\n" {
		t.Fatalf("prior keep file altered after symlink error: %q (%v)", string(got), err)
	}

	// Unreadable source (non-root Unix) must return an error and keep prior persisted content.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		_ = os.Remove(filepath.Join(guestHome, ".bash_history"))
		unreadable := filepath.Join(guestHome, ".bash_history")
		if err := os.WriteFile(unreadable, []byte("cannot-read"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

		if err := r.saveKeepFiles(); err == nil {
			t.Fatal("saveKeepFiles succeeded on unreadable source, want error")
		}
		got, err := os.ReadFile(filepath.Join(keepDir, ".bash_history"))
		if err != nil || string(got) != "good-prior-history\n" {
			t.Fatalf("prior keep file altered after unreadable source: %q (%v)", string(got), err)
		}
	}
}

func TestOpenRootReadOnlyNoFollowRejectsInRootSymlinks(t *testing.T) {
	tmp := t.TempDir()
	secretDir := filepath.Join(tmp, "secret_dir")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(secretDir, "state.db")
	if err := os.WriteFile(target, []byte("secret-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	// In-root leaf symlink pointing to a regular file inside the same root.
	if err := os.Symlink(target, filepath.Join(tmp, "leaf-link.db")); err != nil {
		t.Fatal(err)
	}
	// In-root directory symlink pointing to a directory inside the same root.
	if err := os.Symlink(secretDir, filepath.Join(tmp, "sub")); err != nil {
		t.Fatal(err)
	}
	// Normal nested regular file must still open cleanly.
	realSub := filepath.Join(tmp, "real_sub")
	if err := os.MkdirAll(realSub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realSub, "ok.db"), []byte("ok-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if f, _, err := openRootRegularNoFollow(root, "leaf-link.db"); err == nil {
		_ = f.Close()
		t.Fatal("openRootRegularNoFollow opened in-root leaf symlink, want error")
	}
	if f, _, err := openRootRegularNoFollow(root, "sub/state.db"); err == nil {
		_ = f.Close()
		t.Fatal("openRootRegularNoFollow followed in-root directory symlink parent, want error")
	}
	f, _, err := openRootRegularNoFollow(root, "real_sub/ok.db")
	if err != nil {
		t.Fatalf("openRootRegularNoFollow on real nested file failed: %v", err)
	}
	_ = f.Close()
}

func TestRestoreKeepFilesReturnsErrorAndPreservesPersistedCopy(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires non-root Unix permissions")
	}
	tmp := t.TempDir()
	guestHome := filepath.Join(tmp, "guest-home")
	runDir := filepath.Join(tmp, "run")
	keepDir := filepath.Join(runDir, "keep")
	for _, d := range []string{guestHome, keepDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	persisted := filepath.Join(keepDir, "state.db")
	if err := os.WriteFile(persisted, []byte("precious-db"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(persisted, 0o600) })

	r := &runner{
		runDir:    runDir,
		guestHome: guestHome,
		keepFiles: []string{"state.db"},
	}
	if err := r.restoreKeepFiles(); err == nil {
		t.Fatal("restoreKeepFiles succeeded on unreadable persisted file, want error")
	}

	// Even if permissions recover before shutdown, saveKeepFiles must not delete
	// the persisted copy after a failed restore.
	if err := os.Chmod(persisted, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.saveKeepFiles(); err != nil {
		t.Fatalf("saveKeepFiles after failed restore: %v", err)
	}
	got, err := os.ReadFile(persisted)
	if err != nil || string(got) != "precious-db" {
		t.Fatalf("persisted state.db = (%q, %v), want precious-db preserved", string(got), err)
	}
}

func TestSaveKeepFilesRejectsInRootDirectorySymlinkParent(t *testing.T) {
	tmp := t.TempDir()
	guestHome := filepath.Join(tmp, "guest-home")
	runDir := filepath.Join(tmp, "run")
	keepDir := filepath.Join(runDir, "keep")
	secretDir := filepath.Join(guestHome, "secret_dir")
	for _, d := range []string{guestHome, keepDir, secretDir, filepath.Join(keepDir, "sub")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(secretDir, "state.db"), []byte("secret-state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, "sub", "state.db"), []byte("prior-good-state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretDir, filepath.Join(guestHome, "sub")); err != nil {
		t.Fatal(err)
	}

	r := &runner{
		runDir:    runDir,
		guestHome: guestHome,
		keepFiles: []string{"sub/state.db"},
	}
	if err := r.saveKeepFiles(); err == nil {
		t.Fatal("saveKeepFiles succeeded through in-root directory symlink parent, want error")
	}
	got, err := os.ReadFile(filepath.Join(keepDir, "sub", "state.db"))
	if err != nil || string(got) != "prior-good-state" {
		t.Fatalf("persisted sub/state.db altered after symlink-parent error: %q (%v)", string(got), err)
	}
}
