//go:build !windows

package client

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRegularNoFollowInBaseChecksAncestorsAndSymlinkBase(t *testing.T) {
	home := setHome(t)
	sshSub := filepath.Join(home, ".ssh", "sub")
	mkFile(t, filepath.Join(sshSub, "secret.txt"))
	folders, err := privateFolderInfos()
	if err != nil {
		t.Fatal(err)
	}

	// Direct subdirectory of a private folder must be refused by ancestor walk.
	f, _, why, err := openRegularNoFollowInBase(sshSub, "secret.txt", folders)
	if f != nil {
		_ = f.Close()
	}
	if err != nil {
		t.Fatalf("direct private subdir returned unexpected err: %v", err)
	}
	if why == "" {
		t.Fatal("openRegularNoFollowInBase opened file inside ~/.ssh/sub, want refusal")
	}

	// A base path replaced by a symlink into ~/.ssh/sub must be refused.
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	linkBase := filepath.Join(parent, "work")
	if err := os.Symlink(sshSub, linkBase); err != nil {
		t.Fatal(err)
	}
	f, _, why, err = openRegularNoFollowInBase(linkBase, "secret.txt", folders)
	if f != nil {
		_ = f.Close()
	}
	if err != nil {
		t.Fatalf("symlinked base returned unexpected err: %v", err)
	}
	if why == "" {
		t.Fatal("openRegularNoFollowInBase followed symlinked base into ~/.ssh/sub, want refusal")
	}
}

func TestCheckedBaseDirRetainsVerifiedHandle(t *testing.T) {
	home := setHome(t)
	sshSub := filepath.Join(home, ".ssh", "sub")
	if err := os.MkdirAll(sshSub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshSub, "note.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(parent, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "note.txt"), []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}

	folders, err := privateFolderInfos()
	if err != nil {
		t.Fatal(err)
	}
	base, why, err := openCheckedBaseDir(work, folders)
	if err != nil || why != "" {
		t.Fatalf("openCheckedBaseDir(%s) = %q, %v", work, why, err)
	}
	defer base.Close()

	// Swap work on disk to a symlink pointing into ~/.ssh/sub after base is open.
	if err := os.Rename(work, work+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sshSub, work); err != nil {
		t.Fatal(err)
	}

	f, _, why, err := base.openRegular("note.txt")
	if err != nil || why != "" {
		t.Fatalf("base.openRegular(note.txt) = %q, %v", why, err)
	}
	defer f.Close()
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "safe" {
		t.Fatalf("read %q after base swap, want safe", string(got))
	}
}
