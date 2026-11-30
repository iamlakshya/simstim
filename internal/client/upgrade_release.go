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
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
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

type semver struct {
	major, minor, patch int
	prerelease          string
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
	if _, ok := parseSemver(ver); !ok {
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
	sa, okA := parseSemver(strings.TrimPrefix(strings.TrimSpace(a), "v"))
	sb, okB := parseSemver(strings.TrimPrefix(strings.TrimSpace(b), "v"))
	if !okA || !okB {
		return 0, false
	}
	if sa.major != sb.major {
		return cmpInt(sa.major, sb.major), true
	}
	if sa.minor != sb.minor {
		return cmpInt(sa.minor, sb.minor), true
	}
	if sa.patch != sb.patch {
		return cmpInt(sa.patch, sb.patch), true
	}
	return comparePrerelease(sa.prerelease, sb.prerelease), true
}

func parseSemver(s string) (semver, bool) {
	if s == "" {
		return semver{}, false
	}
	core, build, hasBuild := strings.Cut(s, "+")
	if hasBuild && !validSemverIdent(build) {
		return semver{}, false
	}
	core, pre, hasPre := strings.Cut(core, "-")
	if hasPre && !validSemverIdent(pre) {
		return semver{}, false
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return semver{}, false
	}
	nums := [3]int{}
	for i, p := range parts {
		if !validSemverNum(p) {
			return semver{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return semver{}, false
		}
		nums[i] = n
	}
	return semver{major: nums[0], minor: nums[1], patch: nums[2], prerelease: pre}, true
}

func validSemverNum(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validSemverIdent(s string) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return false
		}
		for i := range len(part) {
			c := part[i]
			isAlnum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-'
			if !isAlnum {
				return false
			}
		}
	}
	return true
}

func comparePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] == pb[i] {
			continue
		}
		numA := isDigitsOnly(pa[i])
		numB := isDigitsOnly(pb[i])
		switch {
		case numA && numB:
			na, errA := strconv.Atoi(pa[i])
			nb, errB := strconv.Atoi(pb[i])
			if errA == nil && errB == nil {
				return cmpInt(na, nb)
			}
			return strings.Compare(pa[i], pb[i])
		case numA:
			return -1
		case numB:
			return 1
		default:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return cmpInt(len(pa), len(pb))
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
