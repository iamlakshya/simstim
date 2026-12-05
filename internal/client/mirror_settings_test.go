package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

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

func TestCollectAgentSettingsRefusesPrivateHomeWithoutCleanDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix openCheckedBaseDir private ancestor check")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshSub := filepath.Join(home, ".ssh", "sub")
	if err := os.MkdirAll(sshSub, 0o700); err != nil {
		t.Fatal(err)
	}
	files, cleanDirs, err := CollectAgentSettings(sshSub, "claude")
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "copy_sensitive" || ue.Kind != KindRefused {
		t.Fatalf("CollectAgentSettings(private home) err = %#v, want copy_sensitive/KindRefused", err)
	}
	if len(files) != 0 || len(cleanDirs) != 0 {
		t.Fatalf("CollectAgentSettings(private home) returned files=%v cleanDirs=%v, want nil/nil", files, cleanDirs)
	}
}

func TestPrepareMirrorFolderUsesStoreHomeAndPreservesEmptyStoreHome(t *testing.T) {
	procHome := t.TempDir()
	storeHome := t.TempDir()
	t.Setenv("HOME", procHome)

	writeFile := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(filepath.Join(procHome, ".claude", "CLAUDE.md"), "FROM_PROCESS_HOME\n")
	writeFile(filepath.Join(storeHome, ".claude", "CLAUDE.md"), "FROM_STORE_HOME\n")
	projDir := filepath.Join(storeHome, "proj")
	writeFile(filepath.Join(projDir, "hello.txt"), "hi\n")

	// 1. Explicit Store with custom HomeDir: both PrepareMirrorFolderWithOptions and PrepareMirrorRefresh use storeHome.
	st := NewStore(Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   storeHome,
	})
	ctx := WithStore(context.Background(), st)
	pm, err := PrepareMirrorFolderWithOptions(ctx, "~/proj", "claude", DefaultSettings(), Host{Name: "vps"}, MirrorOptions{}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolderWithOptions(storeHome): %v", err)
	}
	defer pm.Cleanup()
	ref, err := PrepareMirrorRefresh(ctx, projDir, "claude")
	if err != nil {
		t.Fatalf("PrepareMirrorRefresh(storeHome): %v", err)
	}
	if len(pm.HomeFiles) != 1 || string(pm.HomeFiles[0].Data) != "FROM_STORE_HOME\n" {
		t.Fatalf("PrepareMirrorFolderWithOptions HomeFiles = %+v, want FROM_STORE_HOME", pm.HomeFiles)
	}
	if len(ref.HomeFiles) != 1 || string(ref.HomeFiles[0].Data) != "FROM_STORE_HOME\n" {
		t.Fatalf("PrepareMirrorRefresh HomeFiles = %+v, want FROM_STORE_HOME", ref.HomeFiles)
	}

	// Private folder under storeHome is refused when mirroring it.
	storeSSH := filepath.Join(storeHome, ".ssh")
	writeFile(filepath.Join(storeSSH, "id_ed25519"), "key")
	if _, err := PrepareMirrorFolderWithOptions(ctx, storeSSH, "claude", DefaultSettings(), Host{Name: "vps"}, MirrorOptions{}, nil); err == nil {
		t.Fatal("PrepareMirrorFolderWithOptions allowed storeHome/.ssh, want refusal")
	}

	// 2. Explicit Store with empty HomeDir must not fall back to os.UserHomeDir().
	emptyHomeStore := NewStore(Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
		HomeDir:   "",
	})
	emptyCtx := WithStore(context.Background(), emptyHomeStore)
	pmEmpty, err := PrepareMirrorFolderWithOptions(emptyCtx, projDir, "claude", DefaultSettings(), Host{Name: "vps"}, MirrorOptions{}, nil)
	if err != nil {
		t.Fatalf("PrepareMirrorFolderWithOptions(empty home): %v", err)
	}
	defer pmEmpty.Cleanup()
	if len(pmEmpty.HomeFiles) != 0 {
		t.Fatalf("PrepareMirrorFolderWithOptions(empty home) leaked process HomeFiles = %+v", pmEmpty.HomeFiles)
	}
	refEmpty, err := PrepareMirrorRefresh(emptyCtx, projDir, "claude")
	if err != nil {
		t.Fatalf("PrepareMirrorRefresh(empty home): %v", err)
	}
	if len(refEmpty.HomeFiles) != 0 {
		t.Fatalf("PrepareMirrorRefresh(empty home) leaked process HomeFiles = %+v", refEmpty.HomeFiles)
	}
	if _, err := PrepareMirrorFolderWithOptions(emptyCtx, projDir, "claude", DefaultSettings(), Host{Name: "vps"}, MirrorOptions{Continue: true}, nil); err == nil {
		t.Fatal("PrepareMirrorFolderWithOptions(empty home, Continue:true) unexpectedly fell back to process home")
	}
}
