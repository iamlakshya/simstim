package client

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRootRelativeRefusesSymlinkedGitCWD(t *testing.T) {
	remote := t.TempDir()
	if err := os.WriteFile(filepath.Join(remote, "hook.sh"), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(repo, "link")
	if err := os.Symlink(gitDir, linkDir); err != nil {
		t.Fatal(err)
	}

	// Simulate a shell that entered the symlinked path so os.Getwd() returns
	// linkDir via $PWD while the physical directory is repo/.git.
	t.Chdir(linkDir)
	t.Setenv("PWD", linkDir)

	sc := newTestSFTP(t, remote)
	var ue *UserError
	if _, err := CopyFromSFTP(sc, "hook.sh", ".", CopyOptions{Force: true}); !errors.As(err, &ue) || ue.Code != "cp_git" {
		t.Fatalf("CopyFromSFTP into symlinked .git cwd = %v, want cp_git", err)
	}
	if _, err := os.Lstat(filepath.Join(gitDir, "hook.sh")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote into .git via symlinked working directory")
	}
}
