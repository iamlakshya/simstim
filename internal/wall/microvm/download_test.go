package microvm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestDownloadVerifiedRejectsOversizedPinAndContentLength(t *testing.T) {
	payload := []byte("verified-microvm-payload")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write(payload)
		case "/big":
			_, _ = w.Write(bytes.Repeat([]byte("z"), 64))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	ctx := context.Background()

	// Pin larger than maxBytes is rejected before any HTTP call.
	if _, err := DownloadVerified(ctx, srv.Client(), dir, srv.URL+"/ok", 1024, 512, wantSHA); err == nil {
		t.Fatal("DownloadVerified with wantSize > maxBytes succeeded, want error")
	}
	if hits != 0 {
		t.Fatalf("oversized pin made %d HTTP requests, want 0", hits)
	}

	// Response with Content-Length > wantSize fails before creating a temp file.
	if _, err := DownloadVerified(ctx, srv.Client(), dir, srv.URL+"/big", int64(len(payload)), 1024, wantSHA); err == nil || !strings.Contains(err.Error(), "Content-Length") {
		t.Fatalf("DownloadVerified with Content-Length > wantSize = %v, want Content-Length error", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no temp files after Content-Length refusal, got %v", entries)
	}

	// Valid download succeeds and returns the temp file with exact bytes.
	tmpPath, err := DownloadVerified(ctx, srv.Client(), dir, srv.URL+"/ok", int64(len(payload)), 1024, wantSHA)
	if err != nil {
		t.Fatalf("DownloadVerified valid payload: %v", err)
	}
	got, err := os.ReadFile(tmpPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("downloaded payload = %q, want %q", got, payload)
	}
}
