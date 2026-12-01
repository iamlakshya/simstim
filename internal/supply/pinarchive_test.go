package supply

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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
)

func buildTestPinTarGz(t *testing.T, entries []tar.Header, bodies []string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i, hdr := range entries {
		h := hdr
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		body := ""
		if i < len(bodies) {
			body = bodies[i]
		}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg && len(body) > 0 {
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestDownloadChecked(t *testing.T) {
	payload := []byte("verified-archive-payload")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	status := http.StatusOK
	body := payload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	dir := t.TempDir()
	path, err := DownloadChecked(context.Background(), srv.Client(), DownloadOptions{
		URL:         srv.URL + "/ok.tgz",
		Dir:         dir,
		TempPattern: "test-*.part",
		WantSHA256:  wantSHA,
		MaxBytes:    1024,
	})
	if err != nil {
		t.Fatalf("DownloadChecked valid: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded = (%q, %v), want %q", got, err, payload)
	}

	// Oversize payload returns ArchiveTooLargeError and leaves no temp file.
	_, err = DownloadChecked(context.Background(), srv.Client(), DownloadOptions{
		URL:        srv.URL + "/big.tgz",
		Dir:        dir,
		WantSHA256: wantSHA,
		MaxBytes:   4,
	})
	var tooLarge *ArchiveTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("oversize err = %v, want ArchiveTooLargeError", err)
	}

	// Bad digest returns DigestMismatchError.
	_, err = DownloadChecked(context.Background(), srv.Client(), DownloadOptions{
		URL:        srv.URL + "/badsha.tgz",
		Dir:        dir,
		WantSHA256: strings.Repeat("0", 64),
		MaxBytes:   1024,
	})
	var badDigest *ArchiveDigestError
	if !errors.As(err, &badDigest) {
		t.Fatalf("bad digest err = %v, want ArchiveDigestError", err)
	}

	// Non-200 status returns HTTPStatusError.
	status = http.StatusNotFound
	_, err = DownloadChecked(context.Background(), srv.Client(), DownloadOptions{
		URL:        srv.URL + "/missing.tgz",
		Dir:        dir,
		WantSHA256: wantSHA,
		MaxBytes:   1024,
	})
	var httpErr *HTTPStatusError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusNotFound {
		t.Fatalf("404 err = %v, want HTTPStatusError(404)", err)
	}
}

func TestExtractTarGzDirOptionsAndContainment(t *testing.T) {
	raw, _ := buildTestPinTarGz(t, []tar.Header{
		{Name: "bin/tool", Typeflag: tar.TypeReg, Mode: 0o755},
		{Name: "bin/alias", Typeflag: tar.TypeSymlink, Linkname: "tool", Mode: 0o777},
	}, []string{"hello"})
	tgz := filepath.Join(t.TempDir(), "ok.tar.gz")
	if err := os.WriteFile(tgz, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// With AllowSymlinks=false (mutagen), symlink entry is rejected.
	if err := ExtractTarGzDir(tgz, t.TempDir(), ExtractTarGzOptions{
		MaxEntries:    10,
		MaxBytes:      1024,
		AllowSymlinks: false,
	}); err == nil {
		t.Fatal("expected symlink to be rejected when AllowSymlinks=false")
	}

	// With AllowSymlinks=true (lima), valid relative symlink succeeds.
	dst := t.TempDir()
	if err := ExtractTarGzDir(tgz, dst, ExtractTarGzOptions{
		MaxEntries:    10,
		MaxBytes:      1024,
		AllowSymlinks: true,
	}); err != nil {
		t.Fatalf("ExtractTarGzDir(AllowSymlinks=true): %v", err)
	}
	if target, err := os.Readlink(filepath.Join(dst, "bin", "alias")); err != nil || target != "tool" {
		t.Fatalf("symlink = (%q, %v), want tool", target, err)
	}

	// Entry count and extracted byte limits are enforced.
	if err := ExtractTarGzDir(tgz, t.TempDir(), ExtractTarGzOptions{
		MaxEntries:    1,
		MaxBytes:      1024,
		AllowSymlinks: true,
	}); err == nil {
		t.Fatal("expected MaxEntries limit failure")
	}
	if err := ExtractTarGzDir(tgz, t.TempDir(), ExtractTarGzOptions{
		MaxEntries:    10,
		MaxBytes:      2,
		AllowSymlinks: true,
	}); err == nil {
		t.Fatal("expected MaxBytes limit failure")
	}
}
