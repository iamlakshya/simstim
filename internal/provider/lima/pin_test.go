package lima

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
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

func makeTarGz(t *testing.T, entries []struct {
	name     string
	typeflag byte
	body     string
	linkname string
	mode     int64
}) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
			Mode:     mode,
		}
		if e.typeflag == tar.TypeDir || e.typeflag == tar.TypeSymlink {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if e.typeflag == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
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

func TestEnsurePinnedDownloadAndVerify(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake limactl requires POSIX")
	}
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	raw, digest := makeTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
		mode     int64
	}{
		{name: "bin/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "bin/limactl", typeflag: tar.TypeReg, body: "#!/bin/sh\necho 'limactl version " + PinnedVersion + "'\n", mode: 0o755},
		{name: "share/lima/ok.txt", typeflag: tar.TypeReg, body: "ok\n", mode: 0o644},
		{name: "bin/lima-link", typeflag: tar.TypeSymlink, linkname: "limactl", mode: 0o777},
	})

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/lima-test.tar.gz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	origURL, origClient := pinnedBaseURL, pinnedClient
	origOS, origArch := goos, goarch
	origArchives := pinnedArchives
	t.Cleanup(func() {
		pinnedBaseURL, pinnedClient = origURL, origClient
		goos, goarch = origOS, origArch
		pinnedArchives = origArchives
	})
	goos, goarch = "darwin", "arm64"
	pinnedBaseURL = srv.URL
	pinnedClient = srv.Client()
	pinnedArchives = map[string]pinnedArchive{
		"darwin/arm64": {file: "lima-test.tar.gz", sha256: digest},
	}

	var out bytes.Buffer
	bin, err := EnsurePinned(context.Background(), &out)
	if err != nil {
		t.Fatalf("EnsurePinned: %v", err)
	}
	if bin != PinnedBinary() || limaCommand() != bin {
		t.Fatalf("bin=%q PinnedBinary=%q limaCommand=%q", bin, PinnedBinary(), limaCommand())
	}
	if hits.Load() != 1 {
		t.Fatalf("download hits = %d, want 1", hits.Load())
	}
	if !strings.Contains(out.String(), "SHA-256 verified") {
		t.Errorf("progress output lacks verification note: %q", out.String())
	}

	// Second call reuses the installed binary without hitting HTTP again.
	bin2, err := EnsurePinned(context.Background(), &out)
	if err != nil || bin2 != bin || hits.Load() != 1 {
		t.Fatalf("second EnsurePinned = %q, %v (hits=%d)", bin2, err, hits.Load())
	}
}

func TestEnsurePinnedRejectsDigestMismatch(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	raw, _ := makeTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
		mode     int64
	}{
		{name: "bin/limactl", typeflag: tar.TypeReg, body: "tampered", mode: 0o755},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	origURL, origClient := pinnedBaseURL, pinnedClient
	origOS, origArch := goos, goarch
	origArchives := pinnedArchives
	t.Cleanup(func() {
		pinnedBaseURL, pinnedClient = origURL, origClient
		goos, goarch = origOS, origArch
		pinnedArchives = origArchives
	})
	goos, goarch = "darwin", "arm64"
	pinnedBaseURL = srv.URL
	pinnedClient = srv.Client()
	pinnedArchives = map[string]pinnedArchive{
		"darwin/arm64": {file: "lima-test.tar.gz", sha256: strings.Repeat("0", 64)},
	}

	_, err := EnsurePinned(context.Background(), nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "lima_digest" {
		t.Fatalf("EnsurePinned bad digest = %+v, want lima_digest", err)
	}
	if _, statErr := os.Stat(PinnedDir()); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("PinnedDir was created on digest mismatch: %v", statErr)
	}
}

func TestExtractTarGzRejectsTraversalAndSymlinkEscape(t *testing.T) {
	cases := []struct {
		name    string
		entries []struct {
			name     string
			typeflag byte
			body     string
			linkname string
			mode     int64
		}
	}{
		{
			name: "dotdot",
			entries: []struct {
				name     string
				typeflag byte
				body     string
				linkname string
				mode     int64
			}{{name: "../evil", typeflag: tar.TypeReg, body: "x", mode: 0o644}},
		},
		{
			name: "absolute",
			entries: []struct {
				name     string
				typeflag byte
				body     string
				linkname string
				mode     int64
			}{{name: "/etc/evil", typeflag: tar.TypeReg, body: "x", mode: 0o644}},
		},
		{
			name: "symlink-escape",
			entries: []struct {
				name     string
				typeflag byte
				body     string
				linkname string
				mode     int64
			}{{name: "bin/escape", typeflag: tar.TypeSymlink, linkname: "../../outside", mode: 0o777}},
		},
		{
			name: "symlink-abs",
			entries: []struct {
				name     string
				typeflag byte
				body     string
				linkname string
				mode     int64
			}{{name: "bin/abs", typeflag: tar.TypeSymlink, linkname: "/etc/passwd", mode: 0o777}},
		},
		{
			name: "chained-symlink-escape",
			entries: []struct {
				name     string
				typeflag byte
				body     string
				linkname string
				mode     int64
			}{
				{name: "a/b", typeflag: tar.TypeSymlink, linkname: "..", mode: 0o777},
				{name: "a/b/esc", typeflag: tar.TypeSymlink, linkname: "..", mode: 0o777},
				{name: "a/b/esc/evil", typeflag: tar.TypeReg, body: "escaped", mode: 0o644},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := makeTarGz(t, tc.entries)
			outer := t.TempDir()
			dst := filepath.Join(outer, "stage")
			if err := os.MkdirAll(dst, 0o750); err != nil {
				t.Fatal(err)
			}
			tgz := filepath.Join(outer, "bad.tar.gz")
			if err := os.WriteFile(tgz, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := extractTarGz(context.Background(), tgz, dst); err == nil {
				t.Fatalf("extractTarGz(%s) succeeded, want error", tc.name)
			}
			if _, err := os.Stat(filepath.Join(outer, "evil")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("extractTarGz(%s) wrote outside staging folder: %v", tc.name, err)
			}
		})
	}
}

func TestEnsurePinnedVerifiesBeforePublish(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake limactl requires POSIX")
	}
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	// Fake limactl reports an older version than MinVersion, and also checks
	// that PinnedDir does not exist while --version runs.
	script := "#!/bin/sh\nif [ -e \"$CHECK_DST\" ]; then echo PUBLISHED_EARLY >&2; exit 9; fi\necho 'limactl version 1.0.0'\n"
	raw, digest := makeTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
		mode     int64
	}{
		{name: "bin/limactl", typeflag: tar.TypeReg, body: script, mode: 0o755},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	origURL, origClient := pinnedBaseURL, pinnedClient
	origOS, origArch := goos, goarch
	origArchives := pinnedArchives
	t.Cleanup(func() {
		pinnedBaseURL, pinnedClient = origURL, origClient
		goos, goarch = origOS, origArch
		pinnedArchives = origArchives
	})
	goos, goarch = "darwin", "arm64"
	pinnedBaseURL = srv.URL
	pinnedClient = srv.Client()
	pinnedArchives = map[string]pinnedArchive{
		"darwin/arm64": {file: "lima-old.tar.gz", sha256: digest},
	}
	t.Setenv("CHECK_DST", PinnedDir())

	_, err := EnsurePinned(context.Background(), nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "lima_version" {
		t.Fatalf("EnsurePinned old version = %+v, want lima_version (and not published early)", err)
	}
	if _, statErr := os.Stat(PinnedDir()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("PinnedDir exists after failed verification: %v", statErr)
	}
}

func TestDownloadCheckedTimeoutAndCancel(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(block)
		srv.Close()
	}()

	origClient := pinnedClient
	t.Cleanup(func() { pinnedClient = origClient })
	pinnedClient = srv.Client()

	// Deadline exceeded yields lima_download UserError with a Try: hint.
	tctx, cancelTimeout := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelTimeout()
	_, err := downloadChecked(tctx, t.TempDir(), srv.URL+"/lima.tgz", strings.Repeat("0", 64))
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "lima_download" || ue.Hint == "" {
		t.Fatalf("downloadChecked timeout = %+v, want lima_download UserError with hint", err)
	}

	// Explicit cancellation yields context.Canceled (not lima_download).
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = downloadChecked(cctx, t.TempDir(), srv.URL+"/lima.tgz", strings.Repeat("0", 64))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("downloadChecked canceled = %v, want context.Canceled", err)
	}
}
