package client

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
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
