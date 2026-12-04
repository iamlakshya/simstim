package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client/review"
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
		matchLine := `{"type":"session_meta","payload":{"id":"s1","cwd":"` + canonProject + `"}}` + "\n"
		winLine := `{"type":"session_meta","payload":{"id":"s2","cwd":"\\\\?\\` + canonProject + `"}}` + "\n"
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

func TestConversationSecretScanningAndNoLeak(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)
	projConv := filepath.Join(home, ".claude", "projects", slug)
	if err := os.MkdirAll(projConv, 0o700); err != nil {
		t.Fatal(err)
	}

	// Build fake tokens programmatically so private-check scanners stay clean.
	antKey := "sk-ant-" + "api03-" + strings.Repeat("a", 90)
	ghTok := "gh" + "p_" + strings.Repeat("B", 36)
	glTok := "gl" + "pat-" + strings.Repeat("c", 24)
	npmTok := "np" + "m_" + strings.Repeat("d", 36)
	awsKey := "AK" + "IA" + "IOSFODNN7EXAMPLE"
	cfgSecret := "my-configured-secret-value-987654"
	pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY-----"

	// Put one secret across the 64 KiB chunk boundary to verify overlap scanning.
	pad := strings.Repeat("x", (64<<10)-13) + " "
	body := pad + antKey + "\n" + ghTok + "\n" + glTok + "\n" + npmTok + "\n" + awsKey + "\n" + pemHeader + "\n" + cfgSecret + "\n"
	if err := os.WriteFile(filepath.Join(projConv, "chat.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := CollectProjectConversations(home, canonProject, canonProject, "claude", DefaultCPMaxBytes, map[string]string{
		"MY_API_KEY": cfgSecret,
	})
	if err != nil {
		t.Fatalf("CollectProjectConversations: %v", err)
	}
	defer got.Cleanup()
	summary := got.FindingSummary()
	for _, wantKind := range []string{
		"Anthropic API key",
		"GitHub personal access token",
		"GitLab personal access token",
		"npm access token",
		"AWS access key",
		"private key",
		"secret MY_API_KEY",
	} {
		if !strings.Contains(summary, wantKind) {
			t.Errorf("FindingSummary() = %q, missing %q", summary, wantKind)
		}
	}
	for _, leaked := range []string{antKey, ghTok, glTok, npmTok, awsKey, cfgSecret} {
		if strings.Contains(summary, leaked) {
			t.Errorf("FindingSummary() leaked secret material %q", leaked)
		}
	}

	// Pre-dial check skips secret byte-scanning while still validating files and caps.
	if err := CheckProjectConversations(home, canonProject, canonProject, "claude", DefaultCPMaxBytes); err != nil {
		t.Fatalf("CheckProjectConversations: %v", err)
	}
	if err := CheckProjectConversations(home, canonProject, canonProject, "claude", 10); err == nil {
		t.Fatalf("CheckProjectConversations with tiny cap succeeded, want error")
	}
}

func TestConversationSecretScanningLongBoundaryJSONEscapedAndBudget(t *testing.T) {
	home := t.TempDir()
	project := filepath.Join(t.TempDir(), "longproj")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)
	projConv := filepath.Join(home, ".claude", "projects", slug)
	if err := os.MkdirAll(projConv, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. 700-byte secret starting 350 bytes before the 64 KiB chunk boundary,
	// plus a JSON-escaped multiline secret inside a JSONL record.
	longSecret := "LONG_" + strings.Repeat("Z", 690) + "_END"
	multilineSecret := "first-line-alpha\nsecond\"line\\beta"
	jsonEscaped := `{"msg":"first-line-alpha\nsecond\"line\\beta"}` + "\n"
	content := strings.Repeat("a", (64<<10)-350) + longSecret + "\n" + jsonEscaped
	chatPath := filepath.Join(projConv, "chat.jsonl")
	if err := os.WriteFile(chatPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets := map[string]string{
		"LONG_TOKEN":      longSecret,
		"MULTILINE_TOKEN": multilineSecret,
	}

	got, err := CollectProjectConversations(home, canonProject, canonProject, "claude", DefaultCPMaxBytes, secrets)
	if err != nil {
		t.Fatalf("CollectProjectConversations: %v", err)
	}
	defer got.Cleanup()
	summary := got.FindingSummary()
	for _, want := range []string{"secret LONG_TOKEN", "secret MULTILINE_TOKEN"} {
		if !strings.Contains(summary, want) {
			t.Errorf("FindingSummary() = %q, missing %q", summary, want)
		}
	}

	// Verify the pull-side streaming reviewer catches the exact same boundary + JSON-escaped secrets.
	var dst bytes.Buffer
	reviewFindings, _, err := copyAndReviewConvStream(context.Background(), &dst, strings.NewReader(content), "chat.jsonl", DefaultCPMaxBytes, secrets)
	if err != nil {
		t.Fatalf("copyAndReviewConvStream: %v", err)
	}
	reviewSummary := (review.Result{Findings: reviewFindings}).Summary()
	for _, want := range []string{"secret LONG_TOKEN", "secret MULTILINE_TOKEN"} {
		if !strings.Contains(reviewSummary, want) {
			t.Errorf("review summary = %q, missing %q", reviewSummary, want)
		}
	}

	// 2. Context cancellation stops scanning promptly.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CollectProjectConversationsContext(cctx, home, canonProject, canonProject, "claude", DefaultCPMaxBytes, secrets); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled CollectProjectConversationsContext = %v, want context.Canceled", err)
	}

	// 3. File growing past maxBytes between collection and scanning fails with cp_too_big.
	smallPath := filepath.Join(projConv, "chat.jsonl")
	if err := os.WriteFile(smallPath, []byte(`{"ok":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	origHook := beforeScanConversationFile
	beforeScanConversationFile = func(_ string) {
		_ = os.WriteFile(smallPath, bytes.Repeat([]byte("x"), 4096), 0o600)
	}
	t.Cleanup(func() { beforeScanConversationFile = origHook })

	var ue *UserError
	if _, err := CollectProjectConversations(home, canonProject, canonProject, "claude", 1024, nil); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("growing transcript during scan = %v, want cp_too_big", err)
	}
}

func TestUploadAndPullConversationOverSFTP(t *testing.T) {
	laptopHome := t.TempDir()
	remoteRoot := t.TempDir()
	project := filepath.Join(t.TempDir(), "webapp")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)

	// 1. Seed laptop conversation and upload to SFTP staging.
	localSlugDir := filepath.Join(laptopHome, ".claude", "projects", slug)
	if err := os.MkdirAll(localSlugDir, 0o700); err != nil {
		t.Fatal(err)
	}
	turn1 := `{"type":"user","text":"turn 1"}` + "\n"
	if err := os.WriteFile(filepath.Join(localSlugDir, "conv-a.jsonl"), []byte(turn1), 0o600); err != nil {
		t.Fatal(err)
	}
	prep, err := CollectProjectConversations(laptopHome, canonProject, canonProject, "claude", DefaultCPMaxBytes, nil)
	if err != nil {
		t.Fatalf("CollectProjectConversations: %v", err)
	}
	defer prep.Cleanup()

	stageRoot := t.TempDir()
	stageSFTP := newTestSFTP(t, stageRoot)
	spec, err := UploadConversationStage(stageSFTP, prep, DefaultCPMaxBytes)
	if err != nil {
		t.Fatalf("UploadConversationStage: %v", err)
	}
	if spec == nil || spec.StageRel != "conversations" {
		t.Fatalf("spec = %+v, want StageRel=conversations", spec)
	}
	stagedPath := filepath.Join(stageRoot, "conversations", ".claude", "projects", slug, "conv-a.jsonl")
	if got, err := os.ReadFile(stagedPath); err != nil || string(got) != turn1 {
		t.Fatalf("staged file = (%q, %v), want %q", got, err, turn1)
	}

	// 2. Simulate remote sandbox HOME with appended conv-a.jsonl, a new conv-b.jsonl,
	// an unchanged conv-same.jsonl, a diverged conv-div.jsonl, and a symlink (skipped).
	remoteHome := filepath.Join(remoteRoot, "guest-home")
	remoteSlugDir := filepath.Join(remoteHome, ".claude", "projects", slug)
	if err := os.MkdirAll(remoteSlugDir, 0o700); err != nil {
		t.Fatal(err)
	}
	turn1And2 := turn1 + `{"type":"assistant","text":"turn 2"}` + "\n"
	if err := os.WriteFile(filepath.Join(remoteSlugDir, "conv-a.jsonl"), []byte(turn1And2), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteSlugDir, "conv-b.jsonl"), []byte(`{"type":"user","text":"new"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localSlugDir, "conv-same.jsonl"), []byte("same\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteSlugDir, "conv-same.jsonl"), []byte("same\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localSlugDir, "conv-div.jsonl"), []byte(`{"local":"diverged"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteSlugDir, "conv-div.jsonl"), []byte(`{"remote":"different"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(remoteSlugDir, "bad-link.jsonl")); err != nil {
		t.Fatal(err)
	}
	// Private filename inside remote dir is skipped rather than copied.
	if err := os.WriteFile(filepath.Join(remoteSlugDir, "auth.json"), []byte(`{"token":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	sc := newTestSFTP(t, remoteRoot)
	sess := &Session{
		ID:    "conv2345",
		Name:  "webapp",
		Agent: "claude",
		Cwd:   canonProject,
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      remoteHome,
			WorkspaceGuest: canonProject,
		},
	}

	probe, err := ProbeSessionConversationOn(sc, sess, canonProject, laptopHome)
	if err != nil {
		t.Fatalf("ProbeSessionConversationOn: %v", err)
	}
	if probe.TotalFiles != 4 || probe.NewFiles < 3 {
		t.Fatalf("probe = %+v, want TotalFiles=4 NewFiles>=3", probe)
	}

	res, err := PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{
		HomeDir: laptopHome,
	})
	if err != nil {
		t.Fatalf("PullSessionConversationOn: %v", err)
	}
	if res.Files != 2 || res.Unchanged != 1 || len(res.Diverged) != 1 {
		t.Fatalf("pull res = %+v, want Files=2 Unchanged=1 Diverged=1", res)
	}
	if len(res.Skipped) != 2 {
		t.Fatalf("pull skipped = %q, want 2 (symlink + auth.json)", res.Skipped)
	}
	// conv-a.jsonl was cleanly extended (prefix match) and has mode 0600.
	gotA, err := os.ReadFile(filepath.Join(localSlugDir, "conv-a.jsonl"))
	if err != nil || string(gotA) != turn1And2 {
		t.Fatalf("conv-a.jsonl = (%q, %v), want %q", gotA, err, turn1And2)
	}
	if st, err := os.Stat(filepath.Join(localSlugDir, "conv-a.jsonl")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("conv-a.jsonl mode = %v (%v), want 0600", st, err)
	}
	// Diverged file was preserved without --force.
	if gotDiv, err := os.ReadFile(filepath.Join(localSlugDir, "conv-div.jsonl")); err != nil || string(gotDiv) != `{"local":"diverged"}`+"\n" {
		t.Fatalf("conv-div.jsonl overwritten without Force: %q, %v", gotDiv, err)
	}
	// With Force, diverged file is replaced.
	resForce, err := PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{
		HomeDir: laptopHome,
		Force:   true,
	})
	if err != nil {
		t.Fatalf("PullSessionConversationOn Force: %v", err)
	}
	if resForce.Files != 1 || len(resForce.Diverged) != 0 {
		t.Fatalf("force res = %+v, want Files=1 Diverged=0", resForce)
	}
	if gotDiv, err := os.ReadFile(filepath.Join(localSlugDir, "conv-div.jsonl")); err != nil || string(gotDiv) != `{"remote":"different"}`+"\n" {
		t.Fatalf("conv-div.jsonl after Force = (%q, %v)", gotDiv, err)
	}
}

func TestPullConversationFlagsSentinelsSecretsAndBlocksSymlinkEscape(t *testing.T) {
	laptopHome := t.TempDir()
	remoteRoot := t.TempDir()
	outside := t.TempDir()
	project := filepath.Join(t.TempDir(), "secproj")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)

	remoteHome := filepath.Join(remoteRoot, "guest-home")
	remoteSlugDir := filepath.Join(remoteHome, ".claude", "projects", slug)
	if err := os.MkdirAll(remoteSlugDir, 0o700); err != nil {
		t.Fatal(err)
	}
	leakedVal := "super-secret-session-token-1234"
	sentinelText := review.DefaultSentinelPrefix + "deadbeef1234\n" + leakedVal + "\n"
	if err := os.WriteFile(filepath.Join(remoteSlugDir, "flagged.jsonl"), []byte(sentinelText), 0o600); err != nil {
		t.Fatal(err)
	}

	sc := newTestSFTP(t, remoteRoot)
	sess := &Session{
		ID:    "sec12345",
		Name:  "secproj",
		Agent: "claude",
		Cwd:   canonProject,
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      remoteHome,
			WorkspaceGuest: canonProject,
		},
	}

	// Refused by default when sentinel or session secret appears.
	var ue *UserError
	_, err := PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{
		HomeDir: laptopHome,
		Secrets: map[string]string{"API_TOKEN": leakedVal},
	})
	if !errors.As(err, &ue) || ue.Code != "cp_flagged" {
		t.Fatalf("flagged pull = %v, want cp_flagged", err)
	}
	if _, err := os.Lstat(filepath.Join(laptopHome, ".claude", "projects", slug, "flagged.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("flagged file was installed despite refusal")
	}

	// ConfirmFlagged callback receives both findings and can allow installation.
	var gotSummary string
	res, err := PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{
		HomeDir: laptopHome,
		Secrets: map[string]string{"API_TOKEN": leakedVal},
		ConfirmFlagged: func(r review.Result) (bool, error) {
			gotSummary = r.Summary()
			return true, nil
		},
	})
	if err != nil || res.Files != 1 {
		t.Fatalf("confirmed flagged pull = (%+v, %v)", res, err)
	}
	if !strings.Contains(gotSummary, "session sentinel") || !strings.Contains(gotSummary, "secret API_TOKEN") {
		t.Errorf("ConfirmFlagged summary = %q", gotSummary)
	}

	// Planted local symlink escape under ~/.claude/projects/<slug> is refused.
	escHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(escHome, ".claude", "projects"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(escHome, ".claude", "projects", slug)); err != nil {
		t.Fatal(err)
	}
	_, err = PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{
		HomeDir:      escHome,
		AllowFlagged: true,
	})
	if !errors.As(err, &ue) || ue.Code != "cp_path" {
		t.Fatalf("symlink escape pull = %v, want cp_path", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "flagged.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote outside laptop home via symlink!")
	}
}

func TestPullCodexJSONLCWDSelective(t *testing.T) {
	laptopHome := t.TempDir()
	remoteRoot := t.TempDir()
	project := filepath.Join(t.TempDir(), "codex-app")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)

	remoteHome := filepath.Join(remoteRoot, "guest-home")
	remoteSessDir := filepath.Join(remoteHome, ".codex", "sessions", "2026", "11", "29")
	if err := os.MkdirAll(remoteSessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantBody := `{"type":"session_meta","payload":{"cwd":"` + canonProject + `"}}` + "\n" + `{"type":"turn","text":"done"}` + "\n"
	otherBody := `{"type":"session_meta","payload":{"cwd":"/tmp/other"}}` + "\n"
	if err := os.WriteFile(filepath.Join(remoteSessDir, "rollout-1.jsonl"), []byte(wantBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteSessDir, "rollout-other.jsonl"), []byte(otherBody), 0o600); err != nil {
		t.Fatal(err)
	}

	sc := newTestSFTP(t, remoteRoot)
	sess := &Session{
		ID:    "cdx12345",
		Name:  "codex-app",
		Agent: "codex",
		Cwd:   canonProject,
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      remoteHome,
			WorkspaceGuest: canonProject,
		},
	}
	res, err := PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{HomeDir: laptopHome})
	if err != nil {
		t.Fatalf("PullSessionConversationOn codex: %v", err)
	}
	if res.Files != 1 {
		t.Fatalf("codex pull res = %+v, want Files=1", res)
	}
	pulled := filepath.Join(laptopHome, ".codex", "sessions", "2026", "11", "29", "rollout-1.jsonl")
	if got, err := os.ReadFile(pulled); err != nil || string(got) != wantBody {
		t.Fatalf("pulled codex file = (%q, %v)", got, err)
	}
	if _, err := os.Stat(filepath.Join(laptopHome, ".codex", "sessions", "2026", "11", "29", "rollout-other.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pulled non-matching codex conversation")
	}
}

func TestProbeConversationUnchangedNewerMtimeSkipsPromptLoop(t *testing.T) {
	laptopHome := t.TempDir()
	remoteRoot := t.TempDir()
	project := filepath.Join(t.TempDir(), "mtime-app")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)

	localDir := filepath.Join(laptopHome, ".claude", "projects", slug)
	remoteHome := filepath.Join(remoteRoot, "guest-home")
	remoteDir := filepath.Join(remoteHome, ".claude", "projects", slug)
	if err := os.MkdirAll(localDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(remoteDir, 0o700); err != nil {
		t.Fatal(err)
	}

	localFile := filepath.Join(localDir, "same.jsonl")
	remoteFile := filepath.Join(remoteDir, "same.jsonl")
	if err := os.WriteFile(localFile, []byte(`{"turn":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(remoteFile, []byte(`{"turn":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Remote copy has a newer mtime (as happens when copied into the sandbox)
	// but identical bytes: probe must report NewFiles=0 so re-detaching does
	// not keep prompting to pull unchanged files.
	baseTime := time.Now().Truncate(time.Second)
	if err := os.Chtimes(localFile, baseTime, baseTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(remoteFile, baseTime.Add(15*time.Second), baseTime.Add(15*time.Second)); err != nil {
		t.Fatal(err)
	}

	sc := newTestSFTP(t, remoteRoot)
	sess := &Session{
		ID:    "mtim2345",
		Name:  "mtime-app",
		Agent: "claude",
		Cwd:   canonProject,
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      remoteHome,
			WorkspaceGuest: canonProject,
		},
	}

	probe, err := ProbeSessionConversationOn(sc, sess, canonProject, laptopHome)
	if err != nil {
		t.Fatalf("ProbeSessionConversationOn unchanged newer mtime: %v", err)
	}
	if probe.TotalFiles != 1 || probe.NewFiles != 0 {
		t.Fatalf("probe (identical bytes, newer mtime) = %+v, want TotalFiles=1 NewFiles=0", probe)
	}

	// Same byte length, different content, newer mtime -> must be reported as updated.
	if err := os.WriteFile(remoteFile, []byte(`{"turn":2}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(remoteFile, baseTime.Add(30*time.Second), baseTime.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	probe2, err := ProbeSessionConversationOn(sc, sess, canonProject, laptopHome)
	if err != nil {
		t.Fatalf("ProbeSessionConversationOn modified same size: %v", err)
	}
	if probe2.TotalFiles != 1 || probe2.NewFiles != 1 {
		t.Fatalf("probe2 (same size, 1 byte modified) = %+v, want TotalFiles=1 NewFiles=1", probe2)
	}

	// Same byte length, different content, OLDER remote mtime -> must still report updated (no timestamp shortcut).
	if err := os.Chtimes(remoteFile, baseTime.Add(-10*time.Second), baseTime.Add(-10*time.Second)); err != nil {
		t.Fatal(err)
	}
	probe3, err := ProbeSessionConversationOn(sc, sess, canonProject, laptopHome)
	if err != nil {
		t.Fatalf("ProbeSessionConversationOn modified older mtime: %v", err)
	}
	if probe3.TotalFiles != 1 || probe3.NewFiles != 1 {
		t.Fatalf("probe3 (same size, older mtime, modified bytes) = %+v, want TotalFiles=1 NewFiles=1", probe3)
	}
}

func TestPullConversationPreservesConcurrentLocalCreationAndModification(t *testing.T) {
	project := filepath.Join(t.TempDir(), "race-app")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)

	remoteRoot := t.TempDir()
	remoteHome := filepath.Join(remoteRoot, "guest-home")
	remoteDir := filepath.Join(remoteHome, ".claude", "projects", slug)
	if err := os.MkdirAll(remoteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sc := newTestSFTP(t, remoteRoot)
	sess := &Session{
		ID:    "race2345",
		Name:  "race-app",
		Agent: "claude",
		Cwd:   canonProject,
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      remoteHome,
			WorkspaceGuest: canonProject,
		},
	}

	t.Run("initially absent file created concurrently is not overwritten", func(t *testing.T) {
		laptopHome := t.TempDir()
		localDir := filepath.Join(laptopHome, ".claude", "projects", slug)
		if err := os.WriteFile(filepath.Join(remoteDir, "new.jsonl"), []byte(`{"remote":1}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		origHook := beforeCommitConvHook
		beforeCommitConvHook = func(destRel string) {
			if strings.HasSuffix(destRel, "new.jsonl") {
				_ = os.WriteFile(filepath.Join(localDir, "new.jsonl"), []byte(`{"local":"created-concurrently"}`+"\n"), 0o600)
			}
		}
		t.Cleanup(func() { beforeCommitConvHook = origHook })

		res, err := PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{HomeDir: laptopHome})
		if err != nil {
			t.Fatalf("PullSessionConversationOn: %v", err)
		}
		if res.Files != 0 || len(res.Diverged) != 1 {
			t.Fatalf("res = %+v, want Files=0 Diverged=1", res)
		}
		got, err := os.ReadFile(filepath.Join(localDir, "new.jsonl"))
		if err != nil || string(got) != `{"local":"created-concurrently"}`+"\n" {
			t.Fatalf("concurrently created file = (%q, %v), want preserved", got, err)
		}
	})

	t.Run("initially existing prefix file modified concurrently is not overwritten", func(t *testing.T) {
		laptopHome := t.TempDir()
		localDir := filepath.Join(laptopHome, ".claude", "projects", slug)
		if err := os.MkdirAll(localDir, 0o700); err != nil {
			t.Fatal(err)
		}
		turn1 := `{"turn":1}` + "\n"
		if err := os.WriteFile(filepath.Join(localDir, "new.jsonl"), []byte(turn1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(remoteDir, "new.jsonl"), []byte(turn1+`{"turn":"remote"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		localEdited := turn1 + `{"turn":"local-race"}` + "\n"
		origHook := beforeCommitConvHook
		beforeCommitConvHook = func(destRel string) {
			if strings.HasSuffix(destRel, "new.jsonl") {
				_ = os.WriteFile(filepath.Join(localDir, "new.jsonl"), []byte(localEdited), 0o600)
			}
		}
		t.Cleanup(func() { beforeCommitConvHook = origHook })

		res, err := PullSessionConversationOn(sc, sess, canonProject, PullConversationOptions{HomeDir: laptopHome})
		if err != nil {
			t.Fatalf("PullSessionConversationOn: %v", err)
		}
		if res.Files != 0 || len(res.Diverged) != 1 {
			t.Fatalf("res = %+v, want Files=0 Diverged=1", res)
		}
		got, err := os.ReadFile(filepath.Join(localDir, "new.jsonl"))
		if err != nil || string(got) != localEdited {
			t.Fatalf("concurrently edited file = (%q, %v), want %q", got, err, localEdited)
		}
	})
}

func TestProbeConversationRespectsConfiguredMaxBytesAndWalkBudgets(t *testing.T) {
	laptopHome := t.TempDir()
	remoteRoot := t.TempDir()
	project := filepath.Join(t.TempDir(), "cap-app")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slug := agents.ConversationSlug(canonProject)

	remoteHome := filepath.Join(remoteRoot, "guest-home")
	remoteDir := filepath.Join(remoteHome, ".claude", "projects", slug)
	if err := os.MkdirAll(remoteDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteDir, "big.jsonl"), bytes.Repeat([]byte("a"), 200), 0o600); err != nil {
		t.Fatal(err)
	}
	sc := newTestSFTP(t, remoteRoot)
	sess := &Session{
		ID:    "cap12345",
		Name:  "cap-app",
		Agent: "claude",
		Cwd:   canonProject,
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      remoteHome,
			WorkspaceGuest: canonProject,
		},
	}

	var ue *UserError
	if _, err := ProbeSessionConversationOnWithOptions(sc, sess, canonProject, ProbeConversationOptions{
		HomeDir:  laptopHome,
		MaxBytes: 100,
	}); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("probe with MaxBytes=100 = %v, want cp_too_big", err)
	}
	probe, err := ProbeSessionConversationOnWithOptions(sc, sess, canonProject, ProbeConversationOptions{
		HomeDir:  laptopHome,
		MaxBytes: 500,
	})
	if err != nil || probe.TotalFiles != 1 {
		t.Fatalf("probe with MaxBytes=500 = (%+v, %v), want TotalFiles=1", probe, err)
	}

	// Empty subdirectories and unmatched JSONL files count against MaxEntries traversal budget.
	for i := range 6 {
		if err := os.MkdirAll(filepath.Join(remoteDir, fmt.Sprintf("empty-%d", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ProbeSessionConversationOnWithOptions(sc, sess, canonProject, ProbeConversationOptions{
		HomeDir:    laptopHome,
		MaxBytes:   500,
		MaxEntries: 4,
	}); !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("probe over MaxEntries empty dirs = %v, want cp_too_big", err)
	}
}

type failAfterReader struct {
	data []byte
	err  error
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	return 0, r.err
}

func TestCompareReadersPropagatesTrailingReadError(t *testing.T) {
	boom := errors.New("boom-io")
	_, _, err := compareReaders(strings.NewReader("abc"), &failAfterReader{data: []byte("abc"), err: boom}, "a", "b")
	if !errors.Is(err, boom) {
		t.Fatalf("compareReaders trailing read err = %v, want %v", err, boom)
	}
	eq, pref, err := compareReaders(strings.NewReader("abc"), io.NopCloser(strings.NewReader("abcd")), "a", "b")
	if err != nil || eq || !pref {
		t.Fatalf("compareReaders prefix = (eq=%v, pref=%v, err=%v), want (false, true, nil)", eq, pref, err)
	}
}
