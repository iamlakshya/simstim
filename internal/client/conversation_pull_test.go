package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client/review"
)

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
			GuestHome:      testSFTPPath(remoteHome),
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
	if st, err := os.Stat(filepath.Join(localSlugDir, "conv-a.jsonl")); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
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
			GuestHome:      testSFTPPath(remoteHome),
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
	wantBody := marshalJSONLine(t, map[string]any{"type": "session_meta", "payload": map[string]string{"cwd": canonProject}}) + `{"type":"turn","text":"done"}` + "\n"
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
			GuestHome:      testSFTPPath(remoteHome),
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
			GuestHome:      testSFTPPath(remoteHome),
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
	remoteRootSFTP := testSFTPPath(remoteRoot)
	files := []remoteConvFile{
		{remotePath: remoteRootSFTP + "/a.jsonl", destRel: ".claude/projects/p/a.jsonl", size: 60},
		{remotePath: remoteRootSFTP + "/b.jsonl", destRel: ".claude/projects/p/b.jsonl", size: 20}, // grew after listing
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

func TestPullConversationTransferTimeoutDoesNotExpireDuringConfirmFlagged(t *testing.T) {
	laptopHome := t.TempDir()
	remoteRoot := t.TempDir()
	project := filepath.Join(t.TempDir(), "slow-prompt")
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
	secretVal := "top-secret-token-for-review-123456"
	body := `{"type":"assistant","text":"leaked ` + secretVal + `"}` + "\n"
	if err := os.WriteFile(filepath.Join(remoteDir, "s1.jsonl"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	sc := newTestSFTP(t, remoteRoot)
	sess := &Session{
		ID:    "tmo12345",
		Name:  "slow-prompt",
		Agent: "claude",
		Cwd:   canonProject,
		Wall: &api.WallInfo{
			Level:          api.LevelProcess,
			GuestHome:      testSFTPPath(remoteHome),
			WorkspaceGuest: canonProject,
		},
	}

	confirmed := false
	res, err := PullSessionConversationOnContext(context.Background(), sc, sess, canonProject, PullConversationOptions{
		HomeDir:         laptopHome,
		TransferTimeout: 35 * time.Millisecond,
		Secrets:         map[string]string{"API_KEY": secretVal},
		ConfirmFlagged: func(review.Result) (bool, error) {
			confirmed = true
			// Wait past TransferTimeout to verify interactive confirmation and
			// final local commit are not bound by the remote transfer deadline.
			time.Sleep(90 * time.Millisecond)
			return true, nil
		},
	})
	if err != nil {
		t.Fatalf("PullSessionConversationOnContext err = %v, want nil", err)
	}
	if !confirmed {
		t.Fatal("ConfirmFlagged was not called")
	}
	if res.Files != 1 {
		t.Fatalf("res.Files = %d, want 1", res.Files)
	}
	got, err := os.ReadFile(filepath.Join(laptopHome, ".claude", "projects", slug, "s1.jsonl"))
	if err != nil || string(got) != body {
		t.Fatalf("committed file = (%q, %v), want %q", string(got), err, body)
	}

	// PullSessionConversationOnCloser must release its stage closer timer before
	// ConfirmFlagged so declining after TransferTimeout returns cp_flagged, not
	// context.DeadlineExceeded, and never closes the shared closer after staging.
	var closed atomic.Bool
	closer := closeFunc(func() error { closed.Store(true); return nil })
	_, err = PullSessionConversationOnCloser(context.Background(), sc, closer, sess, canonProject, PullConversationOptions{
		HomeDir:         t.TempDir(),
		TransferTimeout: 35 * time.Millisecond,
		Secrets:         map[string]string{"API_KEY": secretVal},
		ConfirmFlagged: func(review.Result) (bool, error) {
			time.Sleep(70 * time.Millisecond)
			return false, nil
		},
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "cp_flagged" {
		t.Fatalf("PullSessionConversationOnCloser decline err = %#v, want cp_flagged", err)
	}
	if closed.Load() {
		t.Fatal("PullSessionConversationOnCloser closed shared closer after staging completed")
	}
}

func TestHashRootFileAndConvOverlapRespectLimitsAndCancel(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	bigLocal := make([]byte, 128<<10)
	for i := range bigLocal {
		bigLocal[i] = 'a'
	}
	if err := os.WriteFile(filepath.Join(dir, "conv.jsonl"), bigLocal, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "conv.tmp"), []byte("diverged-remote\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. hashRootFile stops at maxBytes and honours ctx cancellation.
	_, tooBig, err := hashRootFile(context.Background(), root, "conv.jsonl", 4096)
	if err != nil || !tooBig {
		t.Fatalf("hashRootFile(over cap) = (tooBig=%v, err=%v), want (true, nil)", tooBig, err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := hashRootFile(cctx, root, "conv.jsonl", 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("hashRootFile(cancelled) err = %v, want context.Canceled", err)
	}

	// 2. Diverged .jsonl skips hashing and succeeds even when local file exceeds maxBytes.
	skip, snap, err := classifyLocalConvOverlap(context.Background(), root, "conv.jsonl", "conv.tmp", 16, 4096, false)
	if err != nil || skip != convSkipDiverged || snap.existed {
		t.Fatalf("classifyLocalConvOverlap(diverged big jsonl) = (%v, %+v, %v), want convSkipDiverged with empty snap", skip, snap, err)
	}

	// 3. Non-.jsonl file exceeding maxBytes fails with cp_too_big instead of unbounded hashing.
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), bigLocal, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = classifyLocalConvOverlap(context.Background(), root, "meta.json", "conv.tmp", 16, 4096, false)
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "cp_too_big" {
		t.Fatalf("classifyLocalConvOverlap(big non-jsonl) err = %v, want cp_too_big", err)
	}

	// 4. commitOneConvNoForce checks Lstat size/mtime before hashing and detects concurrent growth.
	item := stagedConvFile{
		stagedFile: stagedFile{tmpRel: "conv.tmp", destRel: "conv.jsonl"},
		written:    16,
		snap:       convLocalSnapshot{existed: true, size: 10},
	}
	outcome, err := commitOneConvNoForce(cctx, root, item)
	if err != nil || outcome != convSkipDiverged {
		t.Fatalf("commitOneConvNoForce(grew, cancelled ctx) = (%v, %v), want (convSkipDiverged, nil) without hashing", outcome, err)
	}
}
