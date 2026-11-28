package client

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runClientGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Laptop Dev",
		"GIT_AUTHOR_EMAIL=dev@laptop.example",
		"GIT_COMMITTER_NAME=Laptop Dev",
		"GIT_COMMITTER_EMAIL=dev@laptop.example",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestCollectAgentSettingsNeverCopiesCredentialsOrSymlinks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Claude Code settings + secrets + symlink trap.
	for _, p := range []struct {
		rel  string
		body string
	}{
		{".claude/settings.json", `{"theme":"dark"}`},
		{".claude/CLAUDE.md", "# Personal instructions\n"},
		{".claude/commands/review.md", "review prompt"},
		{".claude/agents/planner.md", "planner prompt"},
		{".claude/.credentials.json", `{"oauth":"SECRET"}`},
		{".claude/commands/.env", "API_KEY=SECRET"},
		{".codex/config.toml", "model = \"o3\"\n"},
		{".codex/auth.json", `{"access_token":"SECRET"}`},
		{".ssh/id_ed25519", "PRIVATE KEY"},
	} {
		full := filepath.Join(home, filepath.FromSlash(p.rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(p.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(home, ".ssh", "id_ed25519"), filepath.Join(home, ".claude", "commands", "link.md")); err != nil {
		t.Fatal(err)
	}

	claudeFiles, claudeClean, err := CollectAgentSettings(home, "claude")
	if err != nil {
		t.Fatalf("CollectAgentSettings(claude): %v", err)
	}
	gotClaude := map[string]string{}
	for _, f := range claudeFiles {
		gotClaude[f.RelPath] = string(f.Data)
	}
	for _, want := range []string{".claude/settings.json", ".claude/CLAUDE.md", ".claude/commands/review.md", ".claude/agents/planner.md"} {
		if _, ok := gotClaude[want]; !ok {
			t.Errorf("missing expected claude setting %s (got %v)", want, gotClaude)
		}
	}
	for _, forbidden := range []string{".claude/.credentials.json", ".claude/commands/.env", ".claude/commands/link.md"} {
		if _, ok := gotClaude[forbidden]; ok {
			t.Errorf("forbidden file %s was copied!", forbidden)
		}
	}
	if len(claudeClean) != 2 || claudeClean[0] != ".claude/agents" || claudeClean[1] != ".claude/commands" {
		t.Fatalf("claudeClean = %v, want [.claude/agents .claude/commands]", claudeClean)
	}

	codexFiles, _, err := CollectAgentSettings(home, "codex")
	if err != nil {
		t.Fatalf("CollectAgentSettings(codex): %v", err)
	}
	if len(codexFiles) != 1 || codexFiles[0].RelPath != ".codex/config.toml" {
		t.Fatalf("codexFiles = %+v, want only .codex/config.toml", codexFiles)
	}
}

func TestPrepareMirrorFolderGitRepoDirtySubdirAndDetached(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", "CLAUDE.md"), []byte("# Hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(home, "src", "demo")
	sub := filepath.Join(repo, "pkg", "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	runClientGit(t, repo, "config", "user.name", "Repo Author")
	runClientGit(t, repo, "config", "user.email", "author@repo.example")
	runClientGit(t, repo, "remote", "add", "origin", "git@github.com:org/demo.git")
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("ignored.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "add", ".")
	runClientGit(t, repo, "commit", "-m", "init")

	// Dirty tracked edit + untracked file + ignored file.
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n// dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "extra.txt"), []byte("untracked\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "ignored.log"), []byte("ignore me\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var notice bytes.Buffer
	pm, err := PrepareMirrorFolder(context.Background(), sub, "claude", DefaultSettings(), Host{Name: "vps"}, &notice)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder: %v", err)
	}
	defer pm.Cleanup()

	if pm.Mode != MirrorModeGit {
		t.Fatalf("Mode = %q, want git", pm.Mode)
	}
	if pm.GuestHome != filepath.ToSlash(filepath.Clean(home)) {
		t.Fatalf("GuestHome = %q, want %q", pm.GuestHome, home)
	}
	if pm.WorkspaceGuest != filepath.ToSlash(filepath.Clean(repo)) {
		t.Fatalf("WorkspaceGuest = %q, want %q", pm.WorkspaceGuest, repo)
	}
	if pm.GuestCwd != filepath.ToSlash(filepath.Clean(sub)) {
		t.Fatalf("GuestCwd = %q, want %q", pm.GuestCwd, sub)
	}
	if pm.RepoOrigin != "github.com/org/demo" {
		t.Fatalf("RepoOrigin = %q, want github.com/org/demo", pm.RepoOrigin)
	}
	if pm.GitUserName != "Repo Author" || pm.GitUserEmail != "author@repo.example" {
		t.Fatalf("Git identity = (%q, %q)", pm.GitUserName, pm.GitUserEmail)
	}
	if pm.Seed == nil || pm.Seed.Detached || pm.Seed.Branch != "main" || pm.Seed.PatchPath == "" {
		t.Fatalf("unexpected Seed: %+v", pm.Seed)
	}
	if len(pm.Seed.UntrackedFiles) != 1 || pm.Seed.UntrackedFiles[0] != "pkg/sub/extra.txt" {
		t.Fatalf("UntrackedFiles = %v, want [pkg/sub/extra.txt] (ignored.log excluded)", pm.Seed.UntrackedFiles)
	}
	if len(pm.HomeFiles) != 1 || pm.HomeFiles[0].RelPath != ".claude/CLAUDE.md" {
		t.Fatalf("HomeFiles = %+v", pm.HomeFiles)
	}

	// Detached HEAD should also succeed cleanly.
	head := runClientGit(t, repo, "rev-parse", "HEAD")
	runClientGit(t, repo, "checkout", "--detach", head)
	pmDet, err := PrepareMirrorFolder(context.Background(), repo, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder detached: %v", err)
	}
	defer pmDet.Cleanup()
	if pmDet.Seed == nil || !pmDet.Seed.Detached {
		t.Fatalf("expected Detached=true, got %+v", pmDet.Seed)
	}
}

func TestPrepareMirrorFolderRefusesSensitiveAndEnforcesCPMax(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)

	// Running directly in $HOME is refused.
	if _, err := PrepareMirrorFolder(context.Background(), home, "claude", DefaultSettings(), Host{Name: "vps"}, nil); err == nil {
		t.Fatal("expected PrepareMirrorFolder($HOME) to fail")
	}

	// Untracked .env in a git repo is refused with copy_sensitive.
	repo := filepath.Join(home, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runClientGit(t, repo, "add", "ok.txt")
	runClientGit(t, repo, "commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := PrepareMirrorFolder(context.Background(), repo, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
		t.Fatalf("expected copy_sensitive for untracked .env, got %v", err)
	}

	// Non-git folder over sandbox.cp_max is refused with cp_too_big.
	plain := filepath.Join(home, "notes")
	if err := os.MkdirAll(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, "big.dat"), bytes.Repeat([]byte("a"), 2048), 0o644); err != nil {
		t.Fatal(err)
	}
	s := DefaultSettings()
	s.Sandbox.CPMax = "1K"
	_, err = PrepareMirrorFolder(context.Background(), plain, "claude", s, Host{Name: "vps"}, nil)
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("expected cp_too_big for non-git folder above cp_max, got %v", err)
	}

	// Non-git folder within cp_max succeeds and uses MirrorModeCopy.
	s.Sandbox.CPMax = "1M"
	pm, err := PrepareMirrorFolder(context.Background(), plain, "claude", s, Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder non-git: %v", err)
	}
	defer pm.Cleanup()
	if pm.Mode != MirrorModeCopy || pm.WorkspaceGuest != filepath.ToSlash(filepath.Clean(plain)) {
		t.Fatalf("unexpected non-git PreparedMirror: mode=%q ws=%q", pm.Mode, pm.WorkspaceGuest)
	}
}

func TestUploadMirrorStageRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	plain := filepath.Join(home, "docs")
	if err := os.MkdirAll(filepath.Join(plain, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, "sub", "run.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	pm, err := PrepareMirrorFolder(context.Background(), plain, "claude", DefaultSettings(), Host{Name: "vps"}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolder: %v", err)
	}
	defer pm.Cleanup()

	stageDir := t.TempDir()
	sc := newTestSFTP(t, stageDir)
	seeds, wsCopy, err := UploadMirrorStage(sc, pm)
	if err != nil {
		t.Fatalf("UploadMirrorStage: %v", err)
	}
	if len(seeds) != 0 || wsCopy == nil || wsCopy.StageRel != "workspace" {
		t.Fatalf("got seeds=%v wsCopy=%+v", seeds, wsCopy)
	}
	uploaded := filepath.Join(stageDir, "workspace", "sub", "run.sh")
	fi, err := os.Stat(uploaded)
	if err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("uploaded run.sh stat=(%v, %v), want executable", fi, err)
	}
}

func TestMirrorAgentsWithoutSettingsMirrorDoNotPanic(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	plain := filepath.Join(home, "work")
	if err := os.MkdirAll(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(plain, "hi.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, kind := range []string{"opencode", "gemini"} {
		files, cleanDirs, err := CollectAgentSettings(home, kind)
		if err != nil {
			t.Fatalf("CollectAgentSettings(%q): %v", kind, err)
		}
		if len(files) != 0 || len(cleanDirs) != 0 {
			t.Fatalf("CollectAgentSettings(%q) = (%v, %v), want empty", kind, files, cleanDirs)
		}
		pm, err := PrepareMirrorFolder(context.Background(), plain, kind, DefaultSettings(), Host{Name: "vps"}, nil)
		if err != nil {
			t.Fatalf("PrepareMirrorFolder(%q): %v", kind, err)
		}
		pm.Cleanup()
		ref, err := PrepareMirrorRefresh(context.Background(), plain, kind)
		if err != nil {
			t.Fatalf("PrepareMirrorRefresh(%q): %v", kind, err)
		}
		if len(ref.HomeFiles) != 0 || len(ref.HomeCleanDirs) != 0 {
			t.Fatalf("PrepareMirrorRefresh(%q) = %+v, want empty home files", kind, ref)
		}
	}
}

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

func TestCollectAgentSettingsStripsCodexInlineCredentialsBeforeUpload(t *testing.T) {
	home := t.TempDir()
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := `
model = "o3"
openai_api_key = "sk-laptop-top-secret"

[model_providers.custom]
name = "custom"
api_key = "sk-laptop-nested-secret"

[[mcp_servers]]
name = "tools"
experimental_bearer_token = "bt-laptop-array-secret"
`
	if err := os.WriteFile(filepath.Join(codexDir, "config.toml"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexDir, "auth.json"), []byte(`{"access_token":"sk-auth-json"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	files, _, err := CollectAgentSettings(home, "codex")
	if err != nil {
		t.Fatalf("CollectAgentSettings(codex): %v", err)
	}
	if len(files) != 1 || files[0].RelPath != ".codex/config.toml" {
		t.Fatalf("expected only .codex/config.toml, got %+v", files)
	}
	body := string(files[0].Data)
	for _, secret := range []string{"sk-laptop-top-secret", "sk-laptop-nested-secret", "bt-laptop-array-secret", "sk-auth-json"} {
		if strings.Contains(body, secret) {
			t.Errorf("CollectAgentSettings leaked %q before leaving laptop:\n%s", secret, body)
		}
	}
	if !strings.Contains(body, "o3") || !strings.Contains(body, "tools") {
		t.Errorf("CollectAgentSettings dropped non-secret preferences:\n%s", body)
	}
}
