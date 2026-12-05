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

func buildTestPinTarGz(t *testing.T, entries []tar.Header, bodies []string) []byte {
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
	return buf.Bytes()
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
	raw := buildTestPinTarGz(t, []tar.Header{
		{Name: "bin/tool", Typeflag: tar.TypeReg, Mode: 0o755},
		{Name: "bin/alias", Typeflag: tar.TypeSymlink, Linkname: "tool", Mode: 0o777},
	}, []string{"hello"})
	tgz := filepath.Join(t.TempDir(), "ok.tar.gz")
	if err := os.WriteFile(tgz, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// With AllowSymlinks=false (mutagen), symlink entry is rejected.
	if err := ExtractTarGzDir(context.Background(), tgz, t.TempDir(), ExtractTarGzOptions{
		MaxEntries:    10,
		MaxBytes:      1024,
		AllowSymlinks: false,
	}); err == nil {
		t.Fatal("expected symlink to be rejected when AllowSymlinks=false")
	}

	// With AllowSymlinks=true (lima), valid relative symlink succeeds.
	dst := t.TempDir()
	if err := ExtractTarGzDir(context.Background(), tgz, dst, ExtractTarGzOptions{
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
	if err := ExtractTarGzDir(context.Background(), tgz, t.TempDir(), ExtractTarGzOptions{
		MaxEntries:    1,
		MaxBytes:      1024,
		AllowSymlinks: true,
	}); err == nil {
		t.Fatal("expected MaxEntries limit failure")
	}
	if err := ExtractTarGzDir(context.Background(), tgz, t.TempDir(), ExtractTarGzOptions{
		MaxEntries:    10,
		MaxBytes:      2,
		AllowSymlinks: true,
	}); err == nil || strings.Contains(err.Error(), "0 MiB") {
		t.Fatalf("expected MaxBytes limit failure without '0 MiB', got %v", err)
	}
}

func TestDownloadCheckedPreValidationAndByteLimitFormat(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Invalid WantSHA256 must fail before sending any HTTP request.
	if _, err := DownloadChecked(context.Background(), srv.Client(), DownloadOptions{
		URL:        srv.URL + "/a.tgz",
		Dir:        t.TempDir(),
		WantSHA256: "not-a-sha256",
		MaxBytes:   1024,
	}); err == nil {
		t.Fatal("DownloadChecked accepted invalid WantSHA256")
	}
	// Non-positive MaxBytes must fail before sending any HTTP request.
	if _, err := DownloadChecked(context.Background(), srv.Client(), DownloadOptions{
		URL:        srv.URL + "/a.tgz",
		Dir:        t.TempDir(),
		WantSHA256: strings.Repeat("a", 64),
		MaxBytes:   0,
	}); err == nil {
		t.Fatal("DownloadChecked accepted MaxBytes=0")
	}
	if hits != 0 {
		t.Fatalf("HTTP server was hit %d times despite pre-download validation failure", hits)
	}

	if got := (&ArchiveTooLargeError{MaxBytes: 512}).Error(); !strings.Contains(got, "512 bytes") || strings.Contains(got, "0 MiB") {
		t.Errorf("ArchiveTooLargeError(512) = %q, want bytes unit", got)
	}
	if got := (&ArchiveTooLargeError{MaxBytes: 4096}).Error(); !strings.Contains(got, "4 KiB") {
		t.Errorf("ArchiveTooLargeError(4096) = %q, want 4 KiB", got)
	}
	if got := (&ArchiveTooLargeError{MaxBytes: 2 << 20}).Error(); !strings.Contains(got, "2 MiB") {
		t.Errorf("ArchiveTooLargeError(2 MiB) = %q, want 2 MiB", got)
	}
}

func TestExtractTarGzDirBoundsPAXExpansionCancelDuplicatesAndModes(t *testing.T) {
	// Large PAX extended headers (~200 KiB expanded) attached to one tiny file
	// must trip the expanded-stream budget rather than slipping past MaxBytes.
	var paxBuf bytes.Buffer
	gz := gzip.NewWriter(&paxBuf)
	tw := tar.NewWriter(gz)
	paxRecords := make(map[string]string, 50)
	bigVal := strings.Repeat("x", 4000)
	for i := range 50 {
		paxRecords["SCHILY.xattr.user.pad"+strings.Repeat("a", i+1)] = bigVal
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:       "tiny.txt",
		Typeflag:   tar.TypeReg,
		Mode:       0o644,
		Size:       2,
		PAXRecords: paxRecords,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	paxPath := filepath.Join(t.TempDir(), "pax.tar.gz")
	if err := os.WriteFile(paxPath, paxBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ExtractTarGzDir(context.Background(), paxPath, t.TempDir(), ExtractTarGzOptions{
		MaxEntries: 5,
		MaxBytes:   1024,
	}); err == nil || !strings.Contains(err.Error(), "expanded") {
		t.Fatalf("PAX expansion bomb err = %v, want expanded-data limit error", err)
	}

	// Cancelled context must fail extraction immediately.
	validRaw := buildTestPinTarGz(t, []tar.Header{
		{Name: "exec-only", Typeflag: tar.TypeReg, Mode: 0o111},
	}, []string{"ok"})
	validPath := filepath.Join(t.TempDir(), "valid.tar.gz")
	if err := os.WriteFile(validPath, validRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ExtractTarGzDir(cctx, validPath, t.TempDir(), ExtractTarGzOptions{
		MaxEntries: 5,
		MaxBytes:   1024,
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled extraction err = %v, want context.Canceled", err)
	}

	// Mode 0o111 in tar header must be normalised to owner-readable/writable 0o755.
	modeDst := t.TempDir()
	if err := ExtractTarGzDir(context.Background(), validPath, modeDst, ExtractTarGzOptions{
		MaxEntries: 5,
		MaxBytes:   1024,
	}); err != nil {
		t.Fatalf("extract mode 0o111: %v", err)
	}
	fi, err := os.Stat(filepath.Join(modeDst, "exec-only"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o700 != 0o700 {
		t.Fatalf("extracted exec-only mode = %04o, want owner rwx", fi.Mode().Perm())
	}

	// Duplicate regular-file entries must fail via O_EXCL instead of clobbering.
	dupRaw := buildTestPinTarGz(t, []tar.Header{
		{Name: "bin/tool", Typeflag: tar.TypeReg, Mode: 0o755},
		{Name: "bin/tool", Typeflag: tar.TypeReg, Mode: 0o755},
	}, []string{"first", "second"})
	dupPath := filepath.Join(t.TempDir(), "dup.tar.gz")
	if err := os.WriteFile(dupPath, dupRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ExtractTarGzDir(context.Background(), dupPath, t.TempDir(), ExtractTarGzOptions{
		MaxEntries: 5,
		MaxBytes:   1024,
	}); err == nil {
		t.Fatal("duplicate regular entry succeeded, want O_EXCL error")
	}
}

func TestDownloadCheckedEnforcesWantSize(t *testing.T) {
	payload := []byte("exact-size-payload")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	_, err := DownloadChecked(context.Background(), srv.Client(), DownloadOptions{
		URL:        srv.URL,
		Dir:        t.TempDir(),
		WantSHA256: wantHex,
		WantSize:   int64(len(payload) + 1),
		MaxBytes:   1024,
	})
	var sizeErr *ArchiveSizeError
	if !errors.As(err, &sizeErr) || sizeErr.Got != int64(len(payload)) || sizeErr.Want != int64(len(payload)+1) {
		t.Fatalf("DownloadChecked(wrong WantSize) = %v, want *ArchiveSizeError", err)
	}

	_, err = DownloadChecked(context.Background(), srv.Client(), DownloadOptions{
		URL:        srv.URL,
		Dir:        t.TempDir(),
		WantSHA256: wantHex,
		WantSize:   2048,
		MaxBytes:   1024,
	})
	var tooLarge *ArchiveTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("DownloadChecked(WantSize > MaxBytes) = %v, want *ArchiveTooLargeError", err)
	}

	gotPath, err := DownloadChecked(context.Background(), srv.Client(), DownloadOptions{
		URL:        srv.URL,
		Dir:        t.TempDir(),
		WantSHA256: wantHex,
		WantSize:   int64(len(payload)),
		MaxBytes:   1024,
	})
	if err != nil {
		t.Fatalf("DownloadChecked(exact WantSize): %v", err)
	}
	_ = os.Remove(gotPath)
}
