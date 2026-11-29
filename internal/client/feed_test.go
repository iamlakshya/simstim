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

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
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
	doc, err := api.ParseFeedBytes(raw)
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
	wantHint := brand.Name + " host upgrade box --feed again later"
	if ue.Hint != wantHint {
		t.Errorf("hint = %q, want %q", ue.Hint, wantHint)
	}
}
