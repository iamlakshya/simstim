package egress

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestParseAndGateNPMPercentEncodedPackages(t *testing.T) {
	cases := []struct {
		name      string
		canonPath string
		rawPath   string
		wantOK    bool
		wantPkg   string
		wantVer   string
	}{
		{
			name:      "encoded @ and %2F scoped tarball",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/%40scope%2Fpkg/-/pkg-1.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "encoded @ and %2f lowercase with encoded version",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/%40scope%2fpkg/-/pkg-%31.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "encoded hyphen in unscoped package",
			canonPath: "/left-pad/-/left-pad-1.4.0.tgz",
			rawPath:   "/left%2dpad/-/left-pad-1.4.0.tgz",
			wantOK:    true,
			wantPkg:   "left-pad",
			wantVer:   "1.4.0",
		},
		{
			name:      "scoped tarball with %2d separator",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/@scope%2Fpkg/%2d/pkg-1.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "encoded @ and %2F with uppercase %2D separator",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/%40scope%2Fpkg/%2D/pkg-1.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "scoped tarball with %2F-%2F separator",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/@scope%2Fpkg%2F-%2Fpkg-1.0.0.tgz",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "scoped tarball with %2d separator and query string",
			canonPath: "/@scope/pkg/-/pkg-1.0.0.tgz",
			rawPath:   "/@scope%2Fpkg/%2d/pkg-1.0.0.tgz?dl=1",
			wantOK:    true,
			wantPkg:   "@scope/pkg",
			wantVer:   "1.0.0",
		},
		{
			name:      "encoded traversal rejected",
			canonPath: "/@scope/.. /-/..-1.0.0.tgz",
			rawPath:   "/%40scope%2f%2e%2e/-/..-1.0.0.tgz",
			wantOK:    false,
		},
		{
			name:      "unscoped slash via %2f rejected",
			canonPath: "/foo/bar/-/bar-1.0.0.tgz",
			rawPath:   "/foo%2fbar/-/bar-1.0.0.tgz",
			wantOK:    false,
		},
		{
			name:      "malformed percent escape rejected",
			canonPath: "/bad/-/bad-1.0.0.tgz",
			rawPath:   "/%zz/-/bad-1.0.0.tgz",
			wantOK:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dl, ok := ParsePackageDownload("registry.npmjs.org", tc.canonPath, tc.rawPath)
			if ok != tc.wantOK {
				t.Fatalf("ParsePackageDownload(%q, %q) ok=%v (dl=%+v), want %v", tc.canonPath, tc.rawPath, ok, dl, tc.wantOK)
			}
			if tc.wantOK && (dl.Ecosystem != "npm" || dl.Name != tc.wantPkg || dl.Version != tc.wantVer) {
				t.Fatalf("got %+v, want npm %s@%s", dl, tc.wantPkg, tc.wantVer)
			}
		})
	}

	// End-to-end proxy test verifying /%40scope%2Fpkg/-/pkg-1.0.0.tgz hits gate:feed
	// and /left%2dpad/-/left-pad-1.4.0.tgz hits gate:age.
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	feedIdx := BuildFeedIndex(api.FeedDocument{
		Records: []api.FeedRecord{
			{ID: "MAL-2026-4040", Ecosystem: "npm", Package: "@scope/pkg", Versions: []string{"1.0.0"}},
		},
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "registry.npmjs.org" && r.URL.Path == "/left-pad" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"name":"left-pad","time":{"1.4.0":"%s"}}`, now.Add(-24*time.Hour).Format(time.RFC3339))
			return
		}
		if r.Host == "registry.npmjs.org" && r.URL.Path == "/@scope/fresh" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"name":"@scope/fresh","time":{"1.0.0":"%s"}}`, now.Add(-24*time.Hour).Format(time.RFC3339))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "tarball-ok")
	})
	h := newRegistryTestHarness(t, Config{
		Session: "devbox/enc",
		Sandbox: SandboxConfig{Preset: PresetBalanced},
		Network: NetworkConfig{MinReleaseAge: "7d"},
	}, &RegistryGateOptions{
		Now:  func() time.Time { return now },
		Feed: feedIdx,
	}, handler)
	hc := h.client(t)

	for _, rawURL := range []string{
		"https://registry.npmjs.org/%40scope%2Fpkg/-/pkg-1.0.0.tgz",
		"https://registry.npmjs.org/@scope%2Fpkg/%2d/pkg-1.0.0.tgz",
		"https://registry.npmjs.org/%40scope%2Fpkg/%2D/pkg-1.0.0.tgz",
		"https://registry.npmjs.org/@scope%2Fpkg%2F-%2Fpkg-1.0.0.tgz",
	} {
		code, body := doProxyReq(t, hc, http.MethodGet, rawURL, "npm/11.0.0")
		if code != http.StatusForbidden || !strings.Contains(body, "MAL-2026-4040") {
			t.Fatalf("%s = %d %q, want 403 MAL-2026-4040", rawURL, code, body)
		}
		if ev := h.lastAudit(); ev.Rule != "gate:feed" {
			t.Errorf("%s audit rule = %q, want gate:feed", rawURL, ev.Rule)
		}
	}

	code, body := doProxyReq(t, hc, http.MethodGet, "https://registry.npmjs.org/@scope%2Ffresh/%2d/fresh-1.0.0.tgz", "npm/11.0.0")
	if code != http.StatusForbidden || !strings.Contains(body, "@scope/fresh 1.0.0 is 1 day old") {
		t.Fatalf("encoded @scope/fresh with %%2d = %d %q, want 403 gate:age", code, body)
	}
	if ev := h.lastAudit(); ev.Rule != "gate:age" {
		t.Errorf("encoded @scope/fresh with %%2d audit rule = %q, want gate:age", ev.Rule)
	}

	code, body = doProxyReq(t, hc, http.MethodGet, "https://registry.npmjs.org/left%2dpad/-/left-pad-1.4.0.tgz", "npm/11.0.0")
	if code != http.StatusForbidden || !strings.Contains(body, "left-pad 1.4.0 is 1 day old") {
		t.Fatalf("encoded left-pad = %d %q, want 403 gate:age", code, body)
	}
	if ev := h.lastAudit(); ev.Rule != "gate:age" {
		t.Errorf("encoded left-pad audit rule = %q, want gate:age", ev.Rule)
	}
}

func FuzzParsePackageDownload(f *testing.F) {
	seeds := []struct {
		host, canon, raw, ua string
	}{
		{"registry.npmjs.org", "/left-pad/-/left-pad-1.4.0.tgz", "", "npm/11.0.0"},
		{"registry.npmjs.org", "/@scope/pkg/-/pkg-2.1.0-beta.1.tgz", "/@scope%2fpkg/-/pkg-2.1.0-beta.1.tgz", "pnpm/11.0.0"},
		{"registry.npmjs.org", "/@scope/pkg/-/pkg-1.0.0.tgz", "/%40scope%2Fpkg/-/pkg-1.0.0.tgz", "npm/11.0.0"},
		{"registry.npmjs.org", "/left-pad/-/left-pad-1.4.0.tgz", "/left%2dpad/-/left-pad-1.4.0.tgz", "npm/11.0.0"},
		{"registry.npmjs.org", "/left-pad", "", "npm/11.0.0"},
		{"files.pythonhosted.org", "/packages/aa/bb/requests-2.32.3-py3-none-any.whl", "", "pip/26.0"},
		{"files.pythonhosted.org", "/packages/aa/bb/my-pkg-1.2.3-1.tar.gz", "", "uv/0.9.17"},
		{"static.crates.io", "/crates/serde/serde-1.0.215.crate", "", "cargo/1.85.0"},
		{"crates.io", "/api/v1/crates/serde/1.0.215/download", "", "cargo/1.85.0"},
		{"proxy.golang.org", "/github.com/!azure/go-autorest/@v/v14.2.0+incompatible.zip", "", "Go-http-client/2.0"},
		{"proxy.golang.org", "/github.com/bad/!/@v/v1.0.0.zip", "", "Go-http-client/2.0"},
		{"codeload.github.com", "/acme/lib/tar.gz/main", "", "yarn/4.10.0"},
		{"github.com", "/acme/lib/../../etc/passwd.tgz", "", "bun/1.3.0"},
	}
	for _, s := range seeds {
		f.Add(s.host, s.canon, s.raw, s.ua)
	}
	f.Fuzz(func(t *testing.T, host, canon, raw, ua string) {
		dl, ok := ParsePackageDownload(host, canon, raw)
		if ok {
			if dl.Ecosystem == "" || dl.Name == "" || dl.Version == "" {
				t.Fatalf("incomplete PackageDownload for (%q, %q, %q): %+v", host, canon, raw, dl)
			}
			if strings.ContainsAny(dl.Version, "/\\") {
				t.Fatalf("unsafe version %q from (%q, %q, %q)", dl.Version, host, canon, raw)
			}
		}
		_, _ = DetectPackageManagerUA(ua)
		_ = IsArchivePath(canon)
		_ = IsRegistryDownloadHost(host)
	})
}
