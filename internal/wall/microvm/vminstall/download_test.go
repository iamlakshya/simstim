package vminstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wallpins"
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
	_, err := DownloadVerified(ctx, srv.Client(), dir, srv.URL+"/big", int64(len(payload)), 1024, wantSHA)
	var sizeErr *supply.ArchiveSizeError
	if !errors.As(err, &sizeErr) || sizeErr.Got != 64 || sizeErr.Want != int64(len(payload)) {
		t.Fatalf("DownloadVerified with Content-Length > wantSize = %v, want *supply.ArchiveSizeError", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no temp files after Content-Length refusal, got %v", entries)
	}

	// Response with Content-Length > maxBytes (when wantSize == 0) also fails before creating a temp file.
	_, err = DownloadVerified(ctx, srv.Client(), dir, srv.URL+"/big", 0, 32, wantSHA)
	var tooLarge *supply.ArchiveTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.MaxBytes != 32 {
		t.Fatalf("DownloadVerified with Content-Length > maxBytes = %v, want *supply.ArchiveTooLargeError", err)
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no temp files after maxBytes Content-Length refusal, got %v", entries)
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

func TestDefaultHTTPClientRejectsPlaintextInitialURL(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	_, err := DownloadVerified(context.Background(), nil, t.TempDir(), srv.URL+"/file", 2, 1024, strings.Repeat("a", 64))
	if err == nil || !strings.Contains(err.Error(), "non-HTTPS") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("DownloadVerified(http:// with default client) = %v, want non-HTTPS error with Try hint", err)
	}
	if called {
		t.Fatal("DefaultHTTPClient sent an HTTP request to plaintext http:// URL")
	}
}

func TestDownloadVerifiedDelegatesToSupplyAndPreservesTypedErrors(t *testing.T) {
	payload := []byte("verified-microvm-artefact")
	wantSHA := sha256HexBytes(payload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write(payload)
		case "/status":
			http.Error(w, "nope", http.StatusNotFound)
		default:
			_, _ = w.Write([]byte("corrupt-bytes"))
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	gotPath, err := DownloadVerified(context.Background(), srv.Client(), dir, srv.URL+"/ok", int64(len(payload)), 4096, wantSHA)
	if err != nil {
		t.Fatalf("DownloadVerified(/ok): %v", err)
	}
	defer os.Remove(gotPath)

	_, err = DownloadVerified(context.Background(), srv.Client(), dir, srv.URL+"/status", 0, 4096, wantSHA)
	var httpErr *supply.HTTPStatusError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusNotFound || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("DownloadVerified(/status) = %v, want wrapped *supply.HTTPStatusError(404) with Try hint", err)
	}

	_, err = DownloadVerified(context.Background(), srv.Client(), dir, srv.URL+"/ok", int64(len(payload)+5), 4096, wantSHA)
	var sizeErr *supply.ArchiveSizeError
	if !errors.As(err, &sizeErr) || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("DownloadVerified(wrong size) = %v, want wrapped *supply.ArchiveSizeError with Try hint", err)
	}

	_, err = DownloadVerified(context.Background(), srv.Client(), dir, srv.URL+"/corrupt", 0, 4096, wantSHA)
	var digestErr *supply.ArchiveDigestError
	if !errors.As(err, &digestErr) || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("DownloadVerified(/corrupt) = %v, want wrapped *supply.ArchiveDigestError with Try hint", err)
	}
}

func TestCopyFileAtomicEnforcesCapAndPreRenameDigestAndLocksKernelInstall(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	data := []byte("kernel-content-0123456789")
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}

	dstTooBig := filepath.Join(dir, "too-big.bin")
	if err := copyFileAtomicBounded(src, dstTooBig, 0o444, 4, ""); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("copyFileAtomicBounded(cap=4) = %v, want cap error", err)
	}
	if _, err := os.Stat(dstTooBig); !os.IsNotExist(err) {
		t.Fatalf("dstTooBig unexpectedly created: %v", err)
	}

	dstBadSHA := filepath.Join(dir, "bad-sha.bin")
	if err := copyFileAtomicBounded(src, dstBadSHA, 0o444, 1024, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("copyFileAtomicBounded(bad SHA) = %v, want SHA-256 error", err)
	}
	if _, err := os.Stat(dstBadSHA); !os.IsNotExist(err) {
		t.Fatalf("dstBadSHA unexpectedly published despite bad SHA: %v", err)
	}

	dstOK := filepath.Join(dir, "ok.bin")
	if err := CopyFileAtomic(src, dstOK, 0o444); err != nil {
		t.Fatalf("CopyFileAtomic: %v", err)
	}
	fi, err := os.Stat(dstOK)
	if err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("dstOK mode = (%v, %v), want 0444", fi, err)
	}

	lockedDst := filepath.Join(dir, "vmlinux")
	unlock, err := wall.LockFile(context.Background(), lockedDst+".lock", true)
	if err != nil {
		t.Fatalf("LockFile: %v", err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	err = EnsurePinnedKernel(ctx, nil, lockedDst, wallpins.KernelPin{
		KernelSHA256: sha256HexBytes(data),
	})
	if err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("EnsurePinnedKernel while locked = %v, want lock error", err)
	}
}

func TestDownloadVerifiedCancellationOmitsGitHubNetworkHint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := DownloadVerified(ctx, srv.Client(), t.TempDir(), srv.URL+"/file", 10, 1024, strings.Repeat("a", 64))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DownloadVerified(cancelled) = %v, want context.Canceled", err)
	}
	if strings.Contains(err.Error(), "GitHub") || strings.Contains(err.Error(), "Try:") {
		t.Fatalf("DownloadVerified(cancelled) = %q, must not carry GitHub network hint", err.Error())
	}
}
