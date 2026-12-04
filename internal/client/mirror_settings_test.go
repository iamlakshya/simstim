package client

import (
	"os"
	"path/filepath"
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
