package client

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/version"
)

func upgradeHTTPClient(base *http.Client) *http.Client {
	var transport http.RoundTripper
	if base != nil {
		transport = base.Transport
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			origin := via[0].URL
			if origin.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("refused redirect from HTTPS to HTTP")
			}
			if !strings.EqualFold(req.URL.Host, origin.Host) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

// shouldAttachGitHubToken reports whether rawURL is allowed to receive
// GITHUB_TOKEN as an Authorization header: only HTTPS GitHub endpoints
// (api.github.com and github.com), or loopback test endpoints when
// allowLoopback is true (never arbitrary <NAME>_RELEASES_URL mirrors or
// non-loopback plaintext HTTP).
func shouldAttachGitHubToken(rawURL string, allowLoopback bool) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if scheme == "https" && (host == "api.github.com" || host == "github.com") && (port == "" || port == "443") {
		return true
	}
	if !allowLoopback {
		return false
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func upgradeHTTPGet(ctx context.Context, hc *http.Client, rawURL, token string, limit int64, accept string) ([]byte, error) {
	tctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(tctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("request %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", brand.Name+"/"+version.Version)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: %s", rawURL, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rawURL, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response from %s exceeds limit of %d bytes", rawURL, limit)
	}
	return data, nil
}

func extractClientBinary(archive []byte, name string) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("open gzip archive: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg || strings.Contains(h.Name, `\`) {
			continue
		}
		clean := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if clean != name || !filepath.IsLocal(clean) {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxReleaseBinaryBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read %s from archive: %w", name, err)
		}
		if int64(len(data)) > maxReleaseBinaryBytes {
			return nil, fmt.Errorf("%s exceeds maximum binary size", name)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("%s in archive is empty", name)
		}
		return data, nil
	}
	return nil, fmt.Errorf("archive does not contain %s", name)
}

// NormalizeReleaseTag validates a release version or tag (with or without a
// leading "v") and returns both the canonical tag ("vX.Y.Z") and bare version
// ("X.Y.Z").
func NormalizeReleaseTag(raw string) (tag, ver string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, "/\\?# \t\r\n") || strings.Contains(s, "..") {
		return "", "", &UserError{
			Msg:  fmt.Sprintf("invalid release version %q", raw),
			Hint: "Pass a semantic version such as v0.2.0 or 0.2.0.",
			Code: "bad_version",
			Kind: KindUsage,
		}
	}
	ver = strings.TrimPrefix(s, "v")
	if _, err := launch.ParseSemver(ver); err != nil {
		return "", "", &UserError{
			Msg:  fmt.Sprintf("invalid release version %q", raw),
			Hint: "Pass a semantic version such as v0.2.0 or 0.2.0.",
			Code: "bad_version",
			Kind: KindUsage,
		}
	}
	return "v" + ver, ver, nil
}

// CompareSemver compares two semantic versions (with optional leading "v"). It
// returns (-1/0/+1, true) when both parse as SemVer 2.0, or (0, false) when
// either is a development or non-semver string.
func CompareSemver(a, b string) (int, bool) {
	va := strings.TrimPrefix(strings.TrimSpace(a), "v")
	vb := strings.TrimPrefix(strings.TrimSpace(b), "v")
	c, err := launch.CompareSemver(va, vb)
	if err != nil {
		return 0, false
	}
	return c, true
}
