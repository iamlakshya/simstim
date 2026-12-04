package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestMirrorGitSeedLeavesRepoIdentityToHomeGitConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	repo := filepath.Join(home, "src", "demo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	runClientGit(t, repo, "config", "user.name", "Initial Dev")
	runClientGit(t, repo, "config", "user.email", "initial@example.com")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "add", "a.txt")
	runClientGit(t, repo, "commit", "-m", "init")

	pm, err := PrepareMirrorFolder(context.Background(), repo, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder: %v", err)
	}
	defer pm.Cleanup()
	if pm.GitUserName != "Initial Dev" || pm.GitUserEmail != "initial@example.com" {
		t.Fatalf("PreparedMirror git identity = (%q, %q)", pm.GitUserName, pm.GitUserEmail)
	}

	stageDir := t.TempDir()
	sc := newTestSFTP(t, stageDir)
	seeds, wsCopy, err := UploadMirrorStage(sc, pm)
	if err != nil {
		t.Fatalf("UploadMirrorStage: %v", err)
	}
	if wsCopy != nil || len(seeds) != 1 {
		t.Fatalf("got seeds=%+v wsCopy=%+v", seeds, wsCopy)
	}
	if seeds[0].UserName != "" || seeds[0].UserEmail != "" {
		t.Fatalf("mirrored SeedRepoSpec must leave UserName/UserEmail empty so $HOME/.gitconfig refreshes take effect; got (%q, %q)",
			seeds[0].UserName, seeds[0].UserEmail)
	}

	// Updating git identity on the laptop must surface in PrepareMirrorRefresh.
	runClientGit(t, repo, "config", "user.name", "Refreshed Dev")
	runClientGit(t, repo, "config", "user.email", "refreshed@example.com")
	ref, err := PrepareMirrorRefresh(context.Background(), repo, "claude")
	if err != nil {
		t.Fatalf("PrepareMirrorRefresh: %v", err)
	}
	if ref.GitUserName != "Refreshed Dev" || ref.GitUserEmail != "refreshed@example.com" {
		t.Fatalf("PrepareMirrorRefresh git identity = (%q, %q)", ref.GitUserName, ref.GitUserEmail)
	}
}

func TestMirrorGitTypechangePrivateFileSkippedAndRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink typechange test requires Unix symlinks")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	repo := filepath.Join(home, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	runClientGit(t, repo, "config", "user.name", "Dev")
	runClientGit(t, repo, "config", "user.email", "dev@example.com")
	if err := os.Symlink("/dev/null", filepath.Join(repo, ".env")); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "add", ".env")
	runClientGit(t, repo, "commit", "-m", "track env symlink")

	// Replace the tracked symlink with a regular file containing a secret (git status T).
	if err := os.Remove(filepath.Join(repo, ".env")); err != nil {
		t.Fatal(err)
	}
	const secret = "SUPER_SECRET_TYPECHANGE_VALUE=xyz123\n"
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}

	skipSettings := DefaultSettings()
	skipSettings.Sandbox.MirrorPrivate = api.MirrorPrivateSkip
	pm, err := PrepareMirrorFolder(context.Background(), repo, "claude", skipSettings, Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder(skip): %v", err)
	}
	defer pm.Cleanup()
	if !slices.Contains(pm.LeftOnLaptop, ".env") {
		t.Fatalf("LeftOnLaptop = %v, want .env", pm.LeftOnLaptop)
	}
	if pm.Seed != nil && pm.Seed.PatchPath != "" {
		patchBytes, rerr := os.ReadFile(pm.Seed.PatchPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if strings.Contains(string(patchBytes), secret) {
			t.Fatalf("uncommitted.patch leaked typechanged .env secret:\n%s", patchBytes)
		}
	}

	refuseSettings := DefaultSettings()
	refuseSettings.Sandbox.MirrorPrivate = api.MirrorPrivateRefuse
	_, err = PrepareMirrorFolder(context.Background(), repo, "claude", refuseSettings, Host{Name: "vps"}, nil)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "copy_sensitive" || ue.Kind != KindRefused {
		t.Fatalf("PrepareMirrorFolder(refuse) err = %#v, want copy_sensitive/KindRefused", err)
	}
}

func TestStreamGitDiffToFileAndPrepareSeedPreserveCancellation(t *testing.T) {
	repo := t.TempDir()
	dst := filepath.Join(t.TempDir(), "diff.patch")

	// Pre-cancelled context on cmd.Start must return context.Canceled, not seed_failed.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := streamGitDiffToFile(cctx, repo, dst, 1<<20, "diff", "--binary", "HEAD"); !errors.Is(err, context.Canceled) {
		t.Fatalf("streamGitDiffToFile(pre-canceled) = %v, want context.Canceled", err)
	}
	if _, err := prepareMirrorGitSeed(cctx, repo, t.TempDir(), 1<<20, 1<<20, "", "", api.MirrorPrivateSkip, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("prepareMirrorGitSeed(pre-canceled) = %v, want context.Canceled", err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	// Mid-stream cancellation of git diff must return context.DeadlineExceeded, not seed_failed.
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "git"), []byte("#!/bin/sh\nexec sleep 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	tctx, tcancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer tcancel()
	if _, _, err := streamGitDiffToFile(tctx, repo, dst, 1<<20, "diff", "--binary", "HEAD"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("streamGitDiffToFile(mid-stream timeout) = %v, want context.DeadlineExceeded", err)
	}
}
