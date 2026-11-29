package client

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	defaultOSVFeedBaseURL = "https://osv-vulnerabilities.storage.googleapis.com"
	maxOSVZipBytes        = 512 << 20
	maxOSVRecordBytes     = 2 << 20
)

var defaultOSVEcosystems = []string{"npm", "PyPI", "crates.io", "Go"}

// SyncFeedOptions configures SyncFeed (`host upgrade --feed`, spec 7.11).
type SyncFeedOptions struct {
	BaseURL     string       // default: https://osv-vulnerabilities.storage.googleapis.com
	Ecosystems  []string     // default: npm, PyPI, crates.io, Go
	HTTPClient  *http.Client // optional override for tests
	Transport   Transport    // host transport for uploading the compact feed part
	Interactive bool
	Out         io.Writer // optional progress output
	CacheDir    string    // temp storage dir off /tmp; defaults to CacheDir()
	Now         func() time.Time
}

// FeedInstall asks the host helper to verify an uploaded malicious-package
// feed part in artefacts/incoming/ and install it atomically (spec 7.11).
func (c *Conn) FeedInstall(ctx context.Context, args api.FeedInstallArgs) (api.FeedInstallResult, error) {
	if !c.HasFeature("feed") {
		return api.FeedInstallResult{}, &UserError{
			Msg:  "the helper on " + c.Host.Name + " is too old for feed updates",
			Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name),
			Code: "wall_helper_old",
		}
	}
	var out api.FeedInstallResult
	err := c.Call(ctx, api.OpFeedInstall, args, &out)
	return out, err
}

// SyncFeed downloads OSV malicious-package records (MAL-* IDs) for npm, PyPI,
// crates.io and Go on the laptop, compacts them into a gzipped FeedDocument,
// copies it to the host, and installs it atomically via `feed.install`
// (spec 7.11). Nothing calls SyncFeed automatically; only `host upgrade --feed`
// invokes it.
func SyncFeed(ctx context.Context, conn *Conn, opts SyncFeedOptions) (api.FeedInstallResult, error) {
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultOSVFeedBaseURL
	}
	ecosystems := opts.Ecosystems
	if len(ecosystems) == 0 {
		ecosystems = defaultOSVEcosystems
	}
	hc := opts.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: 5 * time.Minute,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if !allowInsecureClientRuntimeURL && !strings.EqualFold(req.URL.Scheme, "https") {
					return fmt.Errorf("refusing non-HTTPS redirect to %s", req.URL)
				}
				if len(via) >= 10 {
					return errors.New("too many redirects while downloading malicious-package feed")
				}
				return nil
			},
		}
	}
	tmpBase := opts.CacheDir
	if tmpBase == "" {
		tmpBase = filepath.Join(CacheDir(), "feed")
	}
	if err := os.MkdirAll(tmpBase, 0o700); err != nil {
		return api.FeedInstallResult{}, fmt.Errorf("create feed cache directory: %w", err)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var allRecords []api.FeedRecord
	for _, eco := range ecosystems {
		recs, err := downloadOSVEcosystemMAL(ctx, hc, baseURL, eco, tmpBase)
		if err != nil {
			return api.FeedInstallResult{}, feedUnavailableErr(conn.Host.Name, err)
		}
		allRecords = append(allRecords, recs...)
		if opts.Out != nil {
			fmt.Fprintf(opts.Out, "  ✓ OSV %s (%d malicious-package records)\n", eco, len(recs))
		}
	}

	doc := api.FeedDocument{
		Source:      "https://github.com/ossf/malicious-packages",
		Licence:     "Apache-2.0",
		GeneratedAt: nowFn().UTC(),
		Records:     allRecords,
	}
	gz, err := api.EncodeFeedGzip(doc)
	if err != nil {
		return api.FeedInstallResult{}, feedUnavailableErr(conn.Host.Name, err)
	}
	sum := sha256.Sum256(gz)
	shaHex := hex.EncodeToString(sum[:])

	tr := opts.Transport
	if tr == nil {
		tr, err = HostTransport(ctx, conn.Host, opts.Interactive)
		if err != nil {
			return api.FeedInstallResult{}, err
		}
	}
	partName, err := uploadFeedPart(ctx, tr, gz, shaHex)
	if err != nil {
		return api.FeedInstallResult{}, err
	}
	return conn.FeedInstall(ctx, api.FeedInstallArgs{
		Part:   partName,
		SHA256: shaHex,
		Size:   int64(len(gz)),
		Count:  len(allRecords),
	})
}

func feedUnavailableErr(hostName string, cause error) *UserError {
	return &UserError{
		Msg:  fmt.Sprintf("the malicious-package feed could not be downloaded: %v. The copy from the release stays in use", cause),
		Hint: fmt.Sprintf("%s host upgrade %s --feed again later", brand.Name, ShellQuote(hostName)),
		Code: "feed_unavailable",
		Kind: KindFailed,
	}
}

func downloadOSVEcosystemMAL(ctx context.Context, hc *http.Client, baseURL, ecosystem, tmpDir string) ([]api.FeedRecord, error) {
	url := fmt.Sprintf("%s/%s/all.zip", baseURL, ecosystem)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build OSV %s request: %w", ecosystem, err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download OSV %s archive: %w", ecosystem, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV %s returned HTTP %d", ecosystem, resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp(tmpDir, "osv-*.zip")
	if err != nil {
		return nil, fmt.Errorf("create temp zip for OSV %s: %w", ecosystem, err)
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	n, copyErr := io.Copy(tmpFile, io.LimitReader(resp.Body, maxOSVZipBytes+1))
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return nil, fmt.Errorf("save OSV %s archive: %w", ecosystem, copyErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close OSV %s archive: %w", ecosystem, closeErr)
	}
	if n > maxOSVZipBytes {
		return nil, fmt.Errorf("OSV %s archive exceeds %d byte cap", ecosystem, maxOSVZipBytes)
	}
	return extractMALFromOSVZip(tmpPath, ecosystem)
}

type osvAffectedRange struct {
	Events []map[string]string `json:"events"`
}

type osvAffectedEntry struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Versions []string           `json:"versions"`
	Ranges   []osvAffectedRange `json:"ranges"`
}

type osvVulnDoc struct {
	ID       string             `json:"id"`
	Affected []osvAffectedEntry `json:"affected"`
}

func extractMALFromOSVZip(zipPath, defaultEcosystem string) ([]api.FeedRecord, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open OSV zip: %w", err)
	}
	defer zr.Close()

	var out []api.FeedRecord
	for _, f := range zr.File {
		out = append(out, parseOSVZipEntry(f, defaultEcosystem)...)
	}
	return out, nil
}

func parseOSVZipEntry(f *zip.File, defaultEcosystem string) []api.FeedRecord {
	base := filepath.Base(f.Name)
	if !strings.HasPrefix(base, "MAL-") || !strings.HasSuffix(base, ".json") {
		return nil
	}
	rc, err := f.Open()
	if err != nil {
		return nil
	}
	raw, rerr := io.ReadAll(io.LimitReader(rc, maxOSVRecordBytes+1))
	_ = rc.Close()
	if rerr != nil || len(raw) > maxOSVRecordBytes {
		return nil
	}
	var doc osvVulnDoc
	if err := json.Unmarshal(raw, &doc); err != nil || !strings.HasPrefix(doc.ID, "MAL-") {
		return nil
	}
	out := make([]api.FeedRecord, 0, len(doc.Affected))
	for _, aff := range doc.Affected {
		if rec, ok := buildOSVFeedRecord(doc.ID, aff, defaultEcosystem); ok {
			out = append(out, rec)
		}
	}
	return out
}

func buildOSVFeedRecord(id string, aff osvAffectedEntry, defaultEcosystem string) (api.FeedRecord, bool) {
	eco := api.NormalizeFeedEcosystem(aff.Package.Ecosystem)
	if eco == "" {
		eco = api.NormalizeFeedEcosystem(defaultEcosystem)
	}
	name := strings.TrimSpace(aff.Package.Name)
	if eco == "" || name == "" {
		return api.FeedRecord{}, false
	}
	allVer := osvRangesAffectAllVersions(aff.Ranges)
	vers := normalizeOSVVersions(aff.Versions)
	if !allVer && len(vers) == 0 {
		return api.FeedRecord{}, false
	}
	return api.FeedRecord{
		ID:          id,
		Ecosystem:   eco,
		Package:     name,
		Versions:    vers,
		AllVersions: allVer,
	}, true
}

func osvRangesAffectAllVersions(ranges []osvAffectedRange) bool {
	for _, rng := range ranges {
		hasIntro0 := false
		hasEnd := false
		for _, ev := range rng.Events {
			if ev["introduced"] == "0" {
				hasIntro0 = true
			}
			if ev["fixed"] != "" || ev["last_affected"] != "" {
				hasEnd = true
			}
		}
		if hasIntro0 && !hasEnd {
			return true
		}
	}
	return false
}

func normalizeOSVVersions(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	vers := make([]string, 0, len(raw))
	for _, v := range raw {
		v = strings.TrimSpace(v)
		if v != "" && !slices.Contains(vers, v) {
			vers = append(vers, v)
		}
	}
	slices.Sort(vers)
	return vers
}

func uploadFeedPart(ctx context.Context, tr Transport, data []byte, shaHex string) (string, error) {
	partName := "feed-" + shaHex[:16] + "." + randomRuntimeHex() + ".part"
	steps := []string{
		"set -e",
		"umask 077",
		`case "${XDG_DATA_HOME:-}" in /*) base="$XDG_DATA_HOME" ;; *) base="$HOME/.local/share" ;; esac`,
		fmt.Sprintf(`d="$base/%s/artefacts/incoming"`, brand.Name),
		`mkdir -p "$d"`,
		fmt.Sprintf(`p="$d/%s"`, partName),
		`cat > "$p" || { rm -f "$p"; exit 1; }`,
		`echo __FEED_UPLOADED__`,
	}
	out, err := tr.Run(ctx, strings.Join(steps, "; "), bytes.NewReader(data))
	if err != nil {
		return "", &UserError{
			Msg:  fmt.Sprintf("could not copy malicious-package feed to the host: %v", err),
			Hint: tr.ReachHint(),
			Code: "feed_unavailable",
		}
	}
	if !strings.Contains(string(out), "__FEED_UPLOADED__") {
		return "", &UserError{
			Msg:  "copy of malicious-package feed to the host did not finish: " + tailStderr(string(out)),
			Hint: tr.ReachHint(),
			Code: "feed_unavailable",
		}
	}
	return partName, nil
}
