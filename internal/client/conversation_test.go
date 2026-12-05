package client

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
)

func TestCollectProjectConversationsSlugDirAndJSONLCWD(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(t.TempDir(), "my-app")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)

	t.Run("claude slug_dir collects files and skips symlinks", func(t *testing.T) {
		projConv := filepath.Join(home, ".claude", "projects", slug)
		if err := os.MkdirAll(filepath.Join(projConv, "memory"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projConv, "sess-1.jsonl"), []byte(`{"type":"user","text":"hi"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projConv, "memory", "notes.md"), []byte("# notes\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/passwd", filepath.Join(projConv, "leak.jsonl")); err != nil {
			t.Fatal(err)
		}
		// Another project's conversation must never be collected.
		otherConv := filepath.Join(home, ".claude", "projects", "-other-project")
		if err := os.MkdirAll(otherConv, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(otherConv, "other.jsonl"), []byte(`{"type":"user"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		got, err := CollectProjectConversations(home, canonProject, canonProject, "claude", DefaultCPMaxBytes, nil)
		if err != nil {
			t.Fatalf("CollectProjectConversations claude: %v", err)
		}
		defer got.Cleanup()
		if len(got.Files) != 2 {
			t.Fatalf("Files = %+v, want 2", got.Files)
		}
		var dests []string
		for _, f := range got.Files {
			dests = append(dests, f.DestRel)
		}
		wantDests := []string{
			".claude/projects/" + slug + "/memory/notes.md",
			".claude/projects/" + slug + "/sess-1.jsonl",
		}
		if !slices.Equal(dests, wantDests) {
			t.Errorf("DestRels = %q, want %q", dests, wantDests)
		}
		if len(got.Skipped) != 1 || !strings.Contains(got.Skipped[0], "symbolic link") {
			t.Errorf("Skipped = %q, want 1 skipped symlink", got.Skipped)
		}
		if len(got.Findings) != 0 {
			t.Errorf("unexpected findings: %+v", got.Findings)
		}
	})

	t.Run("claude refuses sensitive private file in project conversation dir", func(t *testing.T) {
		sensHome := t.TempDir()
		projConv := filepath.Join(sensHome, ".claude", "projects", slug)
		if err := os.MkdirAll(projConv, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projConv, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := CollectProjectConversations(sensHome, canonProject, canonProject, "claude", DefaultCPMaxBytes, nil)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
			t.Fatalf("sensitive file err = %v, want copy_sensitive", err)
		}
	})

	t.Run("codex jsonl_cwd selects only transcripts matching cwd", func(t *testing.T) {
		sessDir := filepath.Join(home, ".codex", "sessions", "2026", "11", "29")
		if err := os.MkdirAll(sessDir, 0o700); err != nil {
			t.Fatal(err)
		}
		matchLine := marshalJSONLine(t, map[string]any{
			"type":    "session_meta",
			"payload": map[string]string{"id": "s1", "cwd": canonProject},
		})
		winLine := marshalJSONLine(t, map[string]any{
			"type":    "session_meta",
			"payload": map[string]string{"id": "s2", "cwd": `\\?\` + canonProject},
		})
		otherLine := `{"type":"session_meta","payload":{"id":"s3","cwd":"/tmp/somewhere-else"}}` + "\n"
		if err := os.WriteFile(filepath.Join(sessDir, "rollout-match.jsonl"), []byte(matchLine), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sessDir, "rollout-win.jsonl"), []byte(winLine), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sessDir, "rollout-other.jsonl"), []byte(otherLine), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sessDir, "ignore.txt"), []byte(matchLine), 0o600); err != nil {
			t.Fatal(err)
		}

		got, err := CollectProjectConversations(home, canonProject, canonProject, "codex", DefaultCPMaxBytes, nil)
		if err != nil {
			t.Fatalf("CollectProjectConversations codex: %v", err)
		}
		defer got.Cleanup()
		if len(got.Files) != 2 {
			t.Fatalf("codex Files = %+v, want 2", got.Files)
		}
		for _, f := range got.Files {
			if strings.Contains(f.DestRel, "other") || strings.Contains(f.DestRel, "ignore") {
				t.Errorf("unexpected file collected: %+v", f)
			}
		}
	})

	t.Run("unsupported agent, missing conversation, and cp_max limit", func(t *testing.T) {
		var ue *UserError
		if _, err := CollectProjectConversations(home, canonProject, canonProject, "shell", DefaultCPMaxBytes, nil); !errors.As(err, &ue) || ue.Code != "continue_unsupported" {
			t.Fatalf("shell err = %v, want continue_unsupported", err)
		}
		if _, err := CollectProjectConversations(t.TempDir(), canonProject, canonProject, "claude", DefaultCPMaxBytes, nil); !errors.As(err, &ue) || ue.Code != "conversation_not_found" {
			t.Fatalf("empty home err = %v, want conversation_not_found", err)
		}
		if _, err := CollectProjectConversations(home, canonProject, canonProject, "claude", 10, nil); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
			t.Fatalf("tiny cap err = %v, want cp_too_big", err)
		}
	})
}

func TestNormalizeMatchedCWDAndCandidatePathsWindows(t *testing.T) {
	if got := normalizeMatchedCWD(`C:\Work\dev\my-app`); got != "C:/Work/dev/my-app" {
		t.Fatalf("normalizeMatchedCWD(win) = %q, want C:/Work/dev/my-app", got)
	}
	if got := normalizeMatchedCWD(`\\?\C:\Work\dev\my-app\`); got != "C:/Work/dev/my-app" {
		t.Fatalf("normalizeMatchedCWD(win extended) = %q, want C:/Work/dev/my-app", got)
	}
	if got := normalizeMatchedCWD("/work/my-app/"); got != "/work/my-app" {
		t.Fatalf("normalizeMatchedCWD(posix) = %q, want /work/my-app", got)
	}
	cands := remoteCandidateDirs(&Session{
		Cwd:  "/work/my-app/",
		Wall: &api.WallInfo{WorkspaceGuest: "/work/my-app"},
	}, "/work/my-app", `C:\Work\dev\my-app`)
	want := []string{"/work/my-app", "C:/Work/dev/my-app"}
	if !slices.Equal(cands, want) {
		t.Fatalf("remoteCandidateDirs = %q, want %q", cands, want)
	}
}
