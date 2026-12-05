package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestPickAgentContinueCommand(t *testing.T) {
	argv, kind, _, known, err := pickAgent(NewArgs{Agent: "claude", Continue: true})
	if err != nil || !known || kind != "claude" {
		t.Fatalf("pickAgent(claude, continue) = (%q, %q, %v, %v)", argv, kind, known, err)
	}
	if !slices.Equal(argv, []string{"claude", "--continue"}) {
		t.Errorf("claude continue argv = %q, want [claude --continue]", argv)
	}

	argv, kind, _, known, err = pickAgent(NewArgs{Agent: "codex", Continue: true})
	if err != nil || !known || kind != "codex" {
		t.Fatalf("pickAgent(codex, continue) = (%q, %q, %v, %v)", argv, kind, known, err)
	}
	if !slices.Equal(argv, []string{"codex", "--no-daemon", "resume", "--last"}) {
		t.Errorf("codex continue argv = %q, want [codex --no-daemon resume --last]", argv)
	}

	_, _, _, _, err = pickAgent(NewArgs{Agent: "shell", Continue: true})
	var pe *proto.Error
	if !errors.As(err, &pe) || pe.Code != "continue_unsupported" {
		t.Fatalf("pickAgent(shell, continue) err = %v, want continue_unsupported", err)
	}
}

func TestApplyMirrorConversationCopyAndSecurityChecks(t *testing.T) {
	setupSeedTestEnv(t)

	const id = "mcpy2345"
	m := &Manifest{
		ID: id,
		Wall: &WallRecord{
			Level:     api.LevelProcess,
			Driver:    "process",
			StateDirs: []string{".claude/projects"},
		},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}

	stageDir := t.TempDir()
	convFile := filepath.Join(stageDir, "conversations", ".claude", "projects", "-Users-me-app", "chat.jsonl")
	if err := os.MkdirAll(filepath.Dir(convFile), 0o700); err != nil {
		t.Fatal(err)
	}
	wantBody := `{"type":"user","text":"hello"}` + "\n"
	// Stage with 0755 to prove host strips execute bits down to 0600.
	if err := os.WriteFile(convFile, []byte(wantBody), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := applyMirrorConversationCopy(m, stageDir, &api.ConversationCopySpec{StageRel: "conversations"}); err != nil {
		t.Fatalf("applyMirrorConversationCopy: %v", err)
	}

	dst := filepath.Join(paths.SessionStateDir(id), ".claude", "projects", "-Users-me-app", "chat.jsonl")
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != wantBody {
		t.Fatalf("copied file = (%q, %v), want %q", got, err, wantBody)
	}
	st, err := os.Stat(dst)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("copied mode = %v (%v), want 0600", st, err)
	}
	auditBytes, err := os.ReadFile(paths.AuditLog(id))
	if err != nil || !strings.Contains(string(auditBytes), `"event":"conversation_in"`) || !strings.Contains(string(auditBytes), `files=1`) {
		t.Fatalf("audit.jsonl = (%q, %v), want conversation_in files=1", auditBytes, err)
	}

	// Unwalled session is refused with continue_wall.
	var pe *proto.Error
	err = applyMirrorConversationCopy(&Manifest{ID: id}, stageDir, &api.ConversationCopySpec{StageRel: "conversations"})
	if !errors.As(err, &pe) || pe.Code != "continue_wall" {
		t.Fatalf("unwalled err = %v, want continue_wall", err)
	}

	// File outside StateDirs is refused with cp_path.
	badStage := t.TempDir()
	outsideFile := filepath.Join(badStage, "conversations", ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(outsideFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err = applyMirrorConversationCopy(m, badStage, &api.ConversationCopySpec{StageRel: "conversations"})
	if !errors.As(err, &pe) || pe.Code != "cp_path" {
		t.Fatalf("outside StateDirs err = %v, want cp_path", err)
	}

	// Credential file inside StateDirs is refused by CheckMirrorHomeRelPath.
	credStage := t.TempDir()
	credFile := filepath.Join(credStage, "conversations", ".claude", "projects", "-Users-me-app", "auth.json")
	if err := os.MkdirAll(filepath.Dir(credFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credFile, []byte(`{"token":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err = applyMirrorConversationCopy(m, credStage, &api.ConversationCopySpec{StageRel: "conversations"})
	if !errors.As(err, &pe) || pe.Code != "bad_path" {
		t.Fatalf("credential file err = %v, want bad_path", err)
	}

	// Symlink in stage is refused with cp_path.
	symStage := t.TempDir()
	symDir := filepath.Join(symStage, "conversations", ".claude", "projects", "-Users-me-app")
	if err := os.MkdirAll(symDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(symDir, "link.jsonl")); err != nil {
		t.Fatal(err)
	}
	err = applyMirrorConversationCopy(m, symStage, &api.ConversationCopySpec{StageRel: "conversations"})
	if !errors.As(err, &pe) || pe.Code != "cp_path" {
		t.Fatalf("symlink stage err = %v, want cp_path", err)
	}
}

func TestSeedMicroVMDiskPopulatesConversationStateDir(t *testing.T) {
	setupSeedTestEnv(t)

	const id = "mvmc2345"
	m := &Manifest{
		ID: id,
		Wall: &WallRecord{
			Level:          api.LevelMicroVM,
			Driver:         "chv",
			GuestHome:      "/Users/me",
			WorkspaceGuest: "/Users/me/app",
			StateDirs:      []string{".codex/sessions"},
		},
	}

	stageDir := t.TempDir()
	srcFile := filepath.Join(stageDir, "conversations", ".codex", "sessions", "2026", "11", "29", "rollout.jsonl")
	if err := os.MkdirAll(filepath.Dir(srcFile), 0o700); err != nil {
		t.Fatal(err)
	}
	want := `{"type":"session_meta","payload":{"cwd":"/Users/me/app"}}` + "\n"
	if err := os.WriteFile(srcFile, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}

	origMakeDisk := ensureMicroVMDiskFromDir
	var gotBody string
	var gotMode os.FileMode
	ensureMicroVMDiskFromDir = func(_ context.Context, _ string, _ int64, sourceDir string) error {
		p := filepath.Join(sourceDir, "state", ".codex", "sessions", "2026", "11", "29", "rollout.jsonl")
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		gotBody = string(b)
		gotMode = st.Mode().Perm()
		return nil
	}
	t.Cleanup(func() { ensureMicroVMDiskFromDir = origMakeDisk })

	if err := seedMicroVMDisk(m, stageDir, nil, nil, &api.ConversationCopySpec{StageRel: "conversations"}); err != nil {
		t.Fatalf("seedMicroVMDisk: %v", err)
	}
	if gotBody != want || gotMode != 0o600 {
		t.Fatalf("microvm state file = (%q, %o), want (%q, 0600)", gotBody, gotMode, want)
	}
}

func TestApplyMirrorConversationCopyRespectsCustomMaxBytes(t *testing.T) {
	setupSeedTestEnv(t)

	if got := effectiveConversationMaxBytes(0); got != api.DefaultCPMaxBytes {
		t.Fatalf("effectiveConversationMaxBytes(0) = %d, want %d", got, api.DefaultCPMaxBytes)
	}
	const raised = int64(512 << 20)
	if got := effectiveConversationMaxBytes(raised); got != raised {
		t.Fatalf("effectiveConversationMaxBytes(512MiB) = %d, want %d", got, raised)
	}

	const id = "mcap2345"
	m := &Manifest{
		ID: id,
		Wall: &WallRecord{
			Level:     api.LevelProcess,
			Driver:    "process",
			StateDirs: []string{".claude/projects"},
		},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}

	stageDir := t.TempDir()
	convFile := filepath.Join(stageDir, "conversations", ".claude", "projects", "-Users-me-app", "big.jsonl")
	if err := os.MkdirAll(filepath.Dir(convFile), 0o700); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("a", 1024)
	if err := os.WriteFile(convFile, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	var pe *proto.Error
	err := applyMirrorConversationCopy(m, stageDir, &api.ConversationCopySpec{StageRel: "conversations", MaxBytes: 512})
	if !errors.As(err, &pe) || pe.Code != "cp_too_big" {
		t.Fatalf("over custom MaxBytes err = %v, want cp_too_big", err)
	}

	if err := applyMirrorConversationCopy(m, stageDir, &api.ConversationCopySpec{StageRel: "conversations", MaxBytes: 2048}); err != nil {
		t.Fatalf("within custom MaxBytes: %v", err)
	}
	dst := filepath.Join(paths.SessionStateDir(id), ".claude", "projects", "-Users-me-app", "big.jsonl")
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != body {
		t.Fatalf("copied custom-cap file = (%d bytes, %v), want 1024", len(got), err)
	}
}
