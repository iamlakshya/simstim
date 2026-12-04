package client

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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
