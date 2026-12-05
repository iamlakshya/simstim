package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func writeLaptopSandboxFile(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "."+brand.Name, "sandbox.toml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func TestPrepareMirrorFolderReadsRepoSandboxFile(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)

	const body = "[sandbox]\npreset = \"balanced\"\n[network]\ndeny = [\"example.com\"]\n"

	// Git repo: read from repo root even when invoked from a subdirectory.
	repo := filepath.Join(home, "src", "app")
	sub := filepath.Join(repo, "pkg", "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	wantHash := writeLaptopSandboxFile(t, repo, body)
	runClientGit(t, repo, "add", ".")
	runClientGit(t, repo, "commit", "-m", "init")

	pm, err := PrepareMirrorFolder(context.Background(), sub, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder git: %v", err)
	}
	defer pm.Cleanup()
	if pm.SandboxFile == nil || pm.SandboxFile.SHA256 != wantHash || string(pm.SandboxFile.Bytes) != body {
		t.Fatalf("git SandboxFile = %+v, want hash %s", pm.SandboxFile, wantHash)
	}
	if pm.SandboxFile.Repo != filepath.Clean(repo) {
		t.Fatalf("git SandboxFile.Repo = %q, want %q", pm.SandboxFile.Repo, filepath.Clean(repo))
	}
	var args NewArgs
	ApplyMirrorNewArgs(&args, pm)
	if args.RepoSandboxFile == nil || args.RepoSandboxFile.SHA256 != wantHash {
		t.Fatalf("ApplyMirrorNewArgs did not copy RepoSandboxFile: %+v", args.RepoSandboxFile)
	}

	// Non-git folder (MirrorModeCopy): read from folder root.
	plain := filepath.Join(home, "notes")
	if err := os.MkdirAll(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	writeLaptopSandboxFile(t, plain, body)
	pmCopy, err := PrepareMirrorFolder(context.Background(), plain, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder copy: %v", err)
	}
	defer pmCopy.Cleanup()
	if pmCopy.Mode != MirrorModeCopy || pmCopy.SandboxFile == nil || pmCopy.SandboxFile.SHA256 != wantHash {
		t.Fatalf("copy SandboxFile = %+v (mode=%s), want hash %s", pmCopy.SandboxFile, pmCopy.Mode, wantHash)
	}
}

func TestPrepareMirrorAndSeedRefuseInvalidSandboxFile(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)

	t.Run("escaping symlink refused by mirror and seed", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks require elevated privileges on Windows")
		}
		outside := filepath.Join(home, "outside.toml")
		if err := os.WriteFile(outside, []byte("[sandbox]\npreset = \"locked\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		repo := filepath.Join(home, "esc")
		if err := os.MkdirAll(filepath.Join(repo, "."+brand.Name), 0o700); err != nil {
			t.Fatal(err)
		}
		runClientGit(t, repo, "init", "-b", "main")
		if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hi\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runClientGit(t, repo, "add", "a.txt")
		runClientGit(t, repo, "commit", "-m", "init")
		if err := os.Symlink(outside, filepath.Join(repo, "."+brand.Name, "sandbox.toml")); err != nil {
			t.Fatal(err)
		}

		_, err := PrepareMirrorFolder(context.Background(), repo, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != api.CodeSandboxFileInvalid || ue.Kind != KindRefused {
			t.Fatalf("PrepareMirrorFolder symlink err = %#v, want %s", err, api.CodeSandboxFileInvalid)
		}

		_, err = PrepareSeeds(context.Background(), []string{repo}, "", false, DefaultSeedMaxBytes, nil)
		ue = nil
		if !errors.As(err, &ue) || ue.Code != api.CodeSandboxFileInvalid || ue.Kind != KindRefused {
			t.Fatalf("PrepareSeeds symlink err = %#v, want %s", err, api.CodeSandboxFileInvalid)
		}
	})

	t.Run("oversized sandbox.toml refused by mirror and seed", func(t *testing.T) {
		repo := filepath.Join(home, "big")
		if err := os.MkdirAll(filepath.Join(repo, "."+brand.Name), 0o700); err != nil {
			t.Fatal(err)
		}
		runClientGit(t, repo, "init", "-b", "main")
		if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hi\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runClientGit(t, repo, "add", "a.txt")
		runClientGit(t, repo, "commit", "-m", "init")
		if err := os.WriteFile(filepath.Join(repo, "."+brand.Name, "sandbox.toml"), bytes.Repeat([]byte("a"), sandbox.MaxRepoFileBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := PrepareMirrorFolder(context.Background(), repo, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != api.CodeSandboxFileInvalid {
			t.Fatalf("PrepareMirrorFolder oversized err = %#v, want %s", err, api.CodeSandboxFileInvalid)
		}

		_, err = PrepareSeeds(context.Background(), []string{repo}, "", false, DefaultSeedMaxBytes, nil)
		ue = nil
		if !errors.As(err, &ue) || ue.Code != api.CodeSandboxFileInvalid {
			t.Fatalf("PrepareSeeds oversized err = %#v, want %s", err, api.CodeSandboxFileInvalid)
		}
	})
}

func TestPrepareSeedsReadsRepoSandboxFile(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	repo := filepath.Join(home, "seeded")
	sub := filepath.Join(repo, "nested")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	const body = "[sandbox]\npreset = \"balanced\"\n[network]\ndeny = [\"example.com\"]\n"
	wantHash := writeLaptopSandboxFile(t, repo, body)
	runClientGit(t, repo, "add", ".")
	runClientGit(t, repo, "commit", "-m", "init")

	seeds, err := PrepareSeeds(context.Background(), []string{sub}, "", false, DefaultSeedMaxBytes, nil)
	if err != nil {
		t.Fatalf("PrepareSeeds: %v", err)
	}
	defer seeds.Cleanup()
	if len(seeds.Items) != 1 || seeds.Items[0].SandboxFile == nil {
		t.Fatalf("seeds = %+v, want 1 item with SandboxFile", seeds.Items)
	}
	sf := seeds.Items[0].SandboxFile
	if sf.SHA256 != wantHash || string(sf.Bytes) != body {
		t.Fatalf("SandboxFile = %+v, want hash %s", sf, wantHash)
	}
}
