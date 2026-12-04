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

func TestCopyRefusesAncestorSymlinkInAbsoluteDestination(t *testing.T) {
	remote := t.TempDir()
	repo := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(remote, "hook.sh"), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repo, ".git"), filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "outlink")); err != nil {
		t.Fatal(err)
	}

	sc := newTestSFTP(t, remote)
	var ue *UserError

	// 1. Existing directory reached through an ancestor symlink (/repo/link/hooks).
	if _, err := CopyFromSFTP(sc, "hook.sh", filepath.Join(repo, "link", "hooks"), CopyOptions{Force: true}); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("copy into /repo/link/hooks = %v, want cp_path", err)
	}
	if _, err := os.Lstat(filepath.Join(repo, ".git", "hooks", "hook.sh")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote into .git/hooks through ancestor symlink")
	}

	// 2. Named file inside a directory reached through an ancestor symlink (/repo/link/hooks/post-checkout).
	if _, err := CopyFromSFTP(sc, "hook.sh", filepath.Join(repo, "link", "hooks", "post-checkout"), CopyOptions{Force: true}); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("copy to /repo/link/hooks/post-checkout = %v, want cp_path", err)
	}
	if _, err := os.Lstat(filepath.Join(repo, ".git", "hooks", "post-checkout")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote .git/hooks/post-checkout through ancestor symlink")
	}

	// 3. Ancestor symlink pointing outside repo (/repo/outlink/deep).
	if _, err := CopyFromSFTP(sc, "hook.sh", filepath.Join(repo, "outlink", "deep"), CopyOptions{}); !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("copy into /repo/outlink/deep = %v, want cp_path", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "deep", "hook.sh")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote into outside/deep through ancestor symlink")
	}
}

func TestMkdirAllNoSymlinkConcurrentRace(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	// 1. Symlink appears between Lstat and Mkdir: must fail with cp_path and not record as created.
	origHook := beforeMkdirInRoot
	t.Cleanup(func() { beforeMkdirInRoot = origHook })

	beforeMkdirInRoot = func(rel string) {
		if rel == "a/b" {
			_ = os.Symlink(outside, filepath.Join(base, "a", "b"))
		}
	}
	var created []string
	var ue *UserError
	err = mkdirAllNoSymlink(root, "a/b/c", &created)
	if !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("symlink race err = %v, want cp_path", err)
	}
	for _, c := range created {
		if c == "a/b" {
			t.Fatalf("symlink a/b was erroneously recorded in created: %v", created)
		}
	}

	// 2. Regular file appears between Lstat and Mkdir: must fail with cp_path and not record as created.
	beforeMkdirInRoot = func(rel string) {
		if rel == "f" {
			_ = os.WriteFile(filepath.Join(base, "f"), []byte("x"), 0o644)
		}
	}
	created = nil
	err = mkdirAllNoSymlink(root, "f/sub", &created)
	if !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("file race err = %v, want cp_path", err)
	}
	if len(created) != 0 {
		t.Fatalf("file race recorded created=%v, want empty", created)
	}

	// 3. Real directory appears concurrently between Lstat and Mkdir: must succeed and not record as created.
	beforeMkdirInRoot = func(rel string) {
		if rel == "race" {
			_ = os.Mkdir(filepath.Join(base, "race"), 0o755)
		}
	}
	created = nil
	if err := mkdirAllNoSymlink(root, "race/child", &created); err != nil {
		t.Fatalf("concurrent dir race err = %v, want nil", err)
	}
	if len(created) != 1 || created[0] != "race/child" {
		t.Fatalf("concurrent dir created = %v, want [race/child]", created)
	}
}
