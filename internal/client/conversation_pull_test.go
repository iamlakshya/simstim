package client

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
)

func TestUploadConversationStageUploadsScannedSnapshotNotAppendedLiveBytes(t *testing.T) {
	laptopHome := t.TempDir()
	project := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)
	localSlugDir := filepath.Join(laptopHome, ".claude", "projects", slug)
	if err := os.MkdirAll(localSlugDir, 0o700); err != nil {
		t.Fatal(err)
	}
	livePath := filepath.Join(localSlugDir, "conv.jsonl")
	cleanContent := `{"type":"user","text":"clean turn"}` + "\n"
	if err := os.WriteFile(livePath, []byte(cleanContent), 0o600); err != nil {
		t.Fatal(err)
	}

	prep, err := CollectProjectConversations(laptopHome, canonProject, canonProject, "claude", DefaultCPMaxBytes, map[string]string{
		"API_KEY": "sk-live-secret-value-12345678",
	})
	if err != nil {
		t.Fatalf("CollectProjectConversations: %v", err)
	}
	defer prep.Cleanup()
	if len(prep.Findings) != 0 {
		t.Fatalf("expected 0 findings on clean transcript, got %+v", prep.Findings)
	}

	// Simulate an active local agent appending a secret AFTER scanning and confirmation.
	appended := cleanContent + `{"type":"user","text":"sk-live-secret-value-12345678"}` + "\n"
	if err := os.WriteFile(livePath, []byte(appended), 0o600); err != nil {
		t.Fatal(err)
	}

	stageRoot := t.TempDir()
	stageSFTP := newTestSFTP(t, stageRoot)
	if _, err := UploadConversationStage(stageSFTP, prep, DefaultCPMaxBytes); err != nil {
		t.Fatalf("UploadConversationStage: %v", err)
	}
	stagedPath := filepath.Join(stageRoot, "conversations", ".claude", "projects", slug, "conv.jsonl")
	got, err := os.ReadFile(stagedPath)
	if err != nil {
		t.Fatalf("read staged conversation: %v", err)
	}
	if string(got) != cleanContent {
		t.Fatalf("uploaded live appended bytes %q, want scanned snapshot %q", string(got), cleanContent)
	}
}

func TestStageRemoteConversationsMultiFileByteCapReportsAggregateBytes(t *testing.T) {
	remoteRoot := t.TempDir()
	laptopHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(remoteRoot, "a.jsonl"), make([]byte, 60), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteRoot, "b.jsonl"), make([]byte, 60), 0o600); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(laptopHome)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	sc := newTestSFTP(t, remoteRoot)
	files := []remoteConvFile{
		{remotePath: remoteRoot + "/a.jsonl", destRel: ".claude/projects/p/a.jsonl", size: 60},
		{remotePath: remoteRoot + "/b.jsonl", destRel: ".claude/projects/p/b.jsonl", size: 20}, // grew after listing
	}
	opt := PullConversationOptions{HomeDir: laptopHome, MaxBytes: 100, MaxEntries: 10}
	var ue *UserError
	_, _, _, _, _, err = stageRemoteConversations(t.Context(), sc, root, files, opt.MaxBytes, opt)
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("stageRemoteConversations over aggregate cap = %v, want cp_too_big", err)
	}
	if !strings.Contains(ue.Msg, "120 bytes") || !strings.Contains(ue.Msg, "at most 100 bytes") {
		t.Fatalf("error message = %q, want aggregate total (120 bytes) and limit (100 bytes)", ue.Msg)
	}
}
