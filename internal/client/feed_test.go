//go:build !windows

// These tests run the real host side over a local /bin/sh transport, which runs
// on Linux and macOS only.

package client

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/feed"
)

func buildTestOSVZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestSyncFeedDownloadsOnlyMALRecordsAndInstallsOnHost(t *testing.T) {
	npmZip := buildTestOSVZip(t, map[string]string{
		"MAL-2026-1001.json":  `{"id":"MAL-2026-1001","affected":[{"package":{"ecosystem":"npm","name":"evil-npm"},"versions":["1.0.0","1.0.1"]}]}`,
		"GHSA-xxxx-yyyy.json": `{"id":"GHSA-xxxx-yyyy","affected":[{"package":{"ecosystem":"npm","name":"benign-cve"},"versions":["2.0.0"]}]}`,
	})
	pypiZip := buildTestOSVZip(t, map[string]string{
		"MAL-2026-2002.json": `{"id":"MAL-2026-2002","affected":[{"package":{"ecosystem":"PyPI","name":"Evil_Py"},"ranges":[{"events":[{"introduced":"0"}]}]}]}`,
	})
	cratesZip := buildTestOSVZip(t, map[string]string{
		"MAL-2026-3003.json": `{"id":"MAL-2026-3003","affected":[{"package":{"ecosystem":"crates.io","name":"evil-crate"},"versions":["0.1.0"]}]}`,
	})
	goZip := buildTestOSVZip(t, map[string]string{
		"MAL-2026-4004.json": `{"id":"MAL-2026-4004","affected":[{"package":{"ecosystem":"Go","name":"example.com/evilmod"},"ranges":[{"events":[{"introduced":"0"}]}]}]}`,
	})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/all.zip":
			_, _ = w.Write(npmZip)
		case "/PyPI/all.zip":
			_, _ = w.Write(pypiZip)
		case "/crates.io/all.zip":
			_, _ = w.Write(cratesZip)
		case "/Go/all.zip":
			_, _ = w.Write(goZip)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	conn, tr := dialLocalBridge(t)

	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, err := SyncFeed(ctx, conn, SyncFeedOptions{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Transport:  tr,
		CacheDir:   t.TempDir(),
		Out:        &out,
		Now:        func() time.Time { return time.Date(2026, 11, 28, 17, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("SyncFeed: %v", err)
	}
	if res.Count != 4 {
		t.Fatalf("SyncFeed installed count = %d, want 4 (GHSA record must be excluded)", res.Count)
	}
	wantPath := filepath.Join(tr.dataDir, brand.Name, "artefacts", "feed", "malicious.json.gz")
	if res.Path != wantPath {
		t.Fatalf("installed path = %q, want %q", res.Path, wantPath)
	}
	raw, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatalf("read installed feed: %v", err)
	}
	doc, err := feed.ParseBytes(raw)
	if err != nil {
		t.Fatalf("ParseFeedBytes: %v", err)
	}
	if len(doc.Records) != 4 {
		t.Fatalf("records = %+v, want 4", doc.Records)
	}
	for _, rec := range doc.Records {
		if !strings.HasPrefix(rec.ID, "MAL-") {
			t.Errorf("non-MAL record leaked into installed feed: %+v", rec)
		}
	}
}

func TestSyncFeedUnavailableReturnsSpecError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	conn, tr := dialLocalBridge(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := SyncFeed(ctx, conn, SyncFeedOptions{
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Transport:  tr,
		CacheDir:   t.TempDir(),
	})
	var ue *UserError
	if !errors.As(err, &ue) {
		t.Fatalf("expected *UserError, got %T: %v", err, err)
	}
	if ue.Code != "feed_unavailable" {
		t.Errorf("code = %q, want feed_unavailable", ue.Code)
	}
	if !strings.Contains(ue.Msg, "The copy from the release stays in use") {
		t.Errorf("msg = %q, want spec 7.11 release-copy fallback text", ue.Msg)
	}
	wantHint := brand.Name + " host upgrade box --feed (try again later)"
	if ue.Hint != wantHint {
		t.Errorf("hint = %q, want %q", ue.Hint, wantHint)
	}
}

func TestSyncFeedAbortsOnMalformedMALEntryAndEnforcesBudgets(t *testing.T) {
	goodZip := buildTestOSVZip(t, map[string]string{
		"nested/MAL-2026-1001.json": `{"id":"MAL-2026-1001","affected":[{"package":{"ecosystem":"npm","name":"evil-one"},"versions":["1.0.0"]}]}`,
	})
	badZip := buildTestOSVZip(t, map[string]string{
		"MAL-2026-1001.json": `{"id":"MAL-2026-1001","affected":[{"package":{"ecosystem":"npm","name":"evil-one"},"versions":["1.0.0"]}]}`,
		"MAL-2026-9999.json": `{not valid json`,
	})

	serveBad := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/npm/all.zip" {
			if serveBad {
				_, _ = w.Write(badZip)
			} else {
				_, _ = w.Write(goodZip)
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	conn, tr := dialLocalBridge(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Install a valid feed first (including nested ZIP entry path).
	res, err := SyncFeed(ctx, conn, SyncFeedOptions{
		BaseURL:    srv.URL,
		Ecosystems: []string{"npm"},
		HTTPClient: srv.Client(),
		Transport:  tr,
		CacheDir:   t.TempDir(),
	})
	if err != nil || res.Count != 1 {
		t.Fatalf("initial SyncFeed = (%+v, %v), want Count=1", res, err)
	}
	origBytes, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatal(err)
	}

	// 2. A broken MAL-* entry must fail SyncFeed and leave the existing feed untouched.
	serveBad = true
	_, err = SyncFeed(ctx, conn, SyncFeedOptions{
		BaseURL:    srv.URL,
		Ecosystems: []string{"npm"},
		HTTPClient: srv.Client(),
		Transport:  tr,
		CacheDir:   t.TempDir(),
	})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "feed_unavailable" {
		t.Fatalf("malformed MAL entry SyncFeed = %v, want feed_unavailable", err)
	}
	afterBytes, err := os.ReadFile(res.Path)
	if err != nil || !bytes.Equal(afterBytes, origBytes) {
		t.Fatal("existing installed feed was modified after malformed MAL entry failure")
	}

	// 3. Aggregate decoded-byte and record budgets fail closed during extraction.
	zipPath := filepath.Join(t.TempDir(), "multi.zip")
	multiZip := buildTestOSVZip(t, map[string]string{
		"MAL-2026-0001.json": `{"id":"MAL-2026-0001","affected":[{"package":{"ecosystem":"npm","name":"pkg-a"},"versions":["1.0.0"]}]}`,
		"MAL-2026-0002.json": `{"id":"MAL-2026-0002","affected":[{"package":{"ecosystem":"npm","name":"pkg-b"},"versions":["2.0.0"]}]}`,
	})
	if err := os.WriteFile(zipPath, multiZip, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := extractMALFromOSVZipWithBudget(context.Background(), zipPath, "npm", &feedExtractBudget{
		maxRawBytes:     maxOSVTotalRawBytes,
		maxDecodedBytes: feed.MaxDecodedBytes,
		maxRecords:      1,
	}); err == nil || !strings.Contains(err.Error(), "record cap") {
		t.Fatalf("record cap err = %v, want record cap error", err)
	}
	if _, err := extractMALFromOSVZipWithBudget(context.Background(), zipPath, "npm", &feedExtractBudget{
		maxRawBytes:     maxOSVTotalRawBytes,
		maxDecodedBytes: 100,
		maxRecords:      100,
	}); err == nil || !strings.Contains(err.Error(), "decoded feed exceeds") {
		t.Fatalf("decoded byte cap err = %v, want decoded feed cap error", err)
	}

	// 4. Context cancellation stops zip extraction and SyncFeed cleanly with context.Canceled,
	// and normalizeOSVVersions deduplicates sorted versions.
	cctx, cancelExtract := context.WithCancel(context.Background())
	cancelExtract()
	if _, err := extractMALFromOSVZipWithBudget(cctx, zipPath, "npm", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled extractMALFromOSVZipWithBudget = %v, want context.Canceled", err)
	}
	if _, err := SyncFeed(cctx, conn, SyncFeedOptions{
		BaseURL:    srv.URL,
		Ecosystems: []string{"npm"},
		HTTPClient: srv.Client(),
		Transport:  tr,
		CacheDir:   t.TempDir(),
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled SyncFeed = %v, want context.Canceled", err)
	}
	gotVers := normalizeOSVVersions([]string{" 2.0.0 ", "", "1.0.0", "2.0.0", "1.0.0", "3.0.0"})
	wantVers := []string{"1.0.0", "2.0.0", "3.0.0"}
	if strings.Join(gotVers, ",") != strings.Join(wantVers, ",") {
		t.Fatalf("normalizeOSVVersions = %v, want %v", gotVers, wantVers)
	}
}
