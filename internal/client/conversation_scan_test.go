package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/client/review"
)

func TestConversationScanDetectsLongEscapedSecretBeyondWindow(t *testing.T) {
	// A 50,011-byte secret is permitted by MaxSecretBytes (64 KiB), while its
	// URL-escaped form is 150,033 bytes — larger than a 128 KiB sliding window.
	secret := strings.Repeat("+", 50011)
	if len(secret) > MaxSecretBytes {
		t.Fatalf("test secret length %d exceeds MaxSecretBytes %d", len(secret), MaxSecretBytes)
	}
	escaped := strings.Repeat("%2B", 50011)
	secrets := map[string]string{"BIG_SECRET": secret}

	// 1. Upload scan (CollectProjectConversations).
	home := t.TempDir()
	project := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	canonProject := CanonicalFolder(project)
	slugDir := filepath.Join(home, ".claude", "projects", agents.ConversationSlug(canonProject))
	if err := os.MkdirAll(slugDir, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := "prefix " + escaped + " suffix\n"
	if err := os.WriteFile(filepath.Join(slugDir, "session.jsonl"), []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	prep, err := CollectProjectConversations(home, canonProject, canonProject, "claude", DefaultCPMaxBytes, secrets)
	if err != nil {
		t.Fatalf("CollectProjectConversations: %v", err)
	}
	defer prep.Cleanup()
	foundUpload := false
	for _, f := range prep.Findings {
		if f.Kind == "secret BIG_SECRET" {
			foundUpload = true
		}
	}
	if !foundUpload {
		t.Fatalf("upload scan missed 150 KiB URL-escaped secret; findings = %+v", prep.Findings)
	}

	// 2. Pull review stream (copyAndReviewConvStream), including tiny read chunks.
	var dst bytes.Buffer
	findings, written, err := copyAndReviewConvStream(context.Background(), &dst, &tinyChunkReader{data: []byte(payload), step: 13}, "session.jsonl", DefaultCPMaxBytes, secrets)
	if err != nil {
		t.Fatalf("copyAndReviewConvStream: %v", err)
	}
	if written != int64(len(payload)) {
		t.Fatalf("written = %d, want %d", written, len(payload))
	}
	foundPull := false
	for _, f := range findings {
		if strings.Contains(f.Detail, "BIG_SECRET") {
			foundPull = true
		}
	}
	if !foundPull {
		t.Fatalf("pull scan missed 150 KiB URL-escaped secret; findings = %+v", findings)
	}
}

type tinyChunkReader struct {
	data []byte
	step int
}

func (r *tinyChunkReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.step, len(r.data))
	copy(p[:n], r.data[:n])
	r.data = r.data[n:]
	return n, nil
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

	// 4. Symlink swapped between walk and scan pointing at an in-home private file
	// must be refused with copy_sensitive instead of snapshotting the target.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_ed25519"), []byte("PRIVATE-SSH-KEY-DATA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(smallPath, []byte(`{"ok":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeScanConversationFile = func(_ string) {
		_ = os.Remove(smallPath)
		_ = os.Symlink(filepath.Join("..", "..", "..", ".ssh", "id_ed25519"), smallPath)
	}
	if _, err := CollectProjectConversations(home, canonProject, canonProject, "claude", DefaultCPMaxBytes, nil); !errors.As(err, &ue) || ue.Code != "copy_sensitive" {
		t.Fatalf("in-home symlink swap during scan = %v, want copy_sensitive", err)
	}
}
