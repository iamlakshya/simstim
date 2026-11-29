package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func TestPrepareSeedsInspectsHeadVsDirtySetupScripts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable bits are not tested on Windows")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		c := exec.CommandContext(ctx, "git", args...)
		c.Dir = repo
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	setupPath := filepath.Join(repo, "."+brand.Name, "setup")
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	committedBody := []byte("#!/bin/sh\necho committed\n")
	if err := os.WriteFile(setupPath, committedBody, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial")

	// Modify setup script in working tree without committing.
	dirtyBody := []byte("#!/bin/sh\necho dirty\n")
	if err := os.WriteFile(setupPath, dirtyBody, 0o755); err != nil {
		t.Fatal(err)
	}

	// Clean --seed hashes committed HEAD bytes (what the bundle contains).
	cleanSeeds, err := PrepareSeeds(ctx, []string{repo}, "", false, DefaultSeedMaxBytes, io.Discard)
	if err != nil {
		t.Fatalf("PrepareSeeds clean: %v", err)
	}
	defer cleanSeeds.Cleanup()
	cs := cleanSeeds.Items[0].SetupScripts
	committedSum := sha256.Sum256(committedBody)
	wantCommitted := hex.EncodeToString(committedSum[:])
	if cs == nil || !cs.HasSetup || cs.SetupSHA256 != wantCommitted || cs.Hash != sandbox.ComputeSetupHashV2(wantCommitted, "", "") {
		t.Fatalf("clean seed SetupScripts = %+v, want committed sha %s", cs, wantCommitted)
	}

	// --seed-dirty hashes working-tree bytes (what the dirty bundle contains).
	dirtySeeds, err := PrepareSeeds(ctx, []string{repo}, "", true, DefaultSeedMaxBytes, io.Discard)
	if err != nil {
		t.Fatalf("PrepareSeeds dirty: %v", err)
	}
	defer dirtySeeds.Cleanup()
	ds := dirtySeeds.Items[0].SetupScripts
	dirtySum := sha256.Sum256(dirtyBody)
	wantDirty := hex.EncodeToString(dirtySum[:])
	if ds == nil || !ds.HasSetup || ds.SetupSHA256 != wantDirty || ds.Hash != sandbox.ComputeSetupHashV2(wantDirty, "", "") {
		t.Fatalf("dirty seed SetupScripts = %+v, want dirty sha %s", ds, wantDirty)
	}

	// PrepareMirrorFolder also captures working-tree SetupScripts and ApplyMirrorNewArgs propagates them.
	pm, err := PrepareMirrorFolder(ctx, repo, "claude", Settings{}, Host{Name: "box"}, io.Discard)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder: %v", err)
	}
	defer pm.Cleanup()
	if pm.SetupScripts == nil || pm.SetupScripts.SetupSHA256 != wantDirty {
		t.Fatalf("PrepareMirrorFolder SetupScripts = %+v, want dirty sha %s", pm.SetupScripts, wantDirty)
	}
	var na NewArgs
	ApplyMirrorNewArgs(&na, pm)
	if na.RepoSetup == nil || na.RepoSetup.SetupSHA256 != wantDirty {
		t.Fatalf("ApplyMirrorNewArgs RepoSetup = %+v, want dirty sha %s", na.RepoSetup, wantDirty)
	}
}

func TestInspectGitHeadSetupScriptsEscapingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks not tested on Windows")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		c := exec.CommandContext(ctx, "git", args...)
		c.Dir = repo
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	setupPath := filepath.Join(repo, "."+brand.Name, "setup")
	if err := os.MkdirAll(filepath.Dir(setupPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../outside.sh", setupPath); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "escape")

	got := inspectGitHeadSetupScripts(ctx, repo)
	if got == nil || got.ErrorCode != api.CodeSetupOutside {
		t.Fatalf("escaping HEAD symlink = %+v, want %s", got, api.CodeSetupOutside)
	}
}
