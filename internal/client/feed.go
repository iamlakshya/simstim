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
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/feed"
)

const (
	defaultOSVFeedBaseURL = "https://osv-vulnerabilities.storage.googleapis.com"
	maxOSVZipBytes        = 512 << 20
	maxOSVRecordBytes     = 2 << 20
	maxOSVTotalRawBytes   = 512 << 20
	maxFeedRecords        = 500_000
)

type feedExtractBudget struct {
	maxRawBytes     int64
	maxDecodedBytes int64
	maxRecords      int
	rawBytes        int64
	decodedBytes    int64
	records         int
}

func defaultFeedExtractBudget() *feedExtractBudget {
	return &feedExtractBudget{
		maxRawBytes:     maxOSVTotalRawBytes,
		maxDecodedBytes: feed.MaxDecodedBytes,
		maxRecords:      maxFeedRecords,
	}
}

func (b *feedExtractBudget) addRaw(n int64) error {
	b.rawBytes += n
	if b.rawBytes > b.maxRawBytes {
		return fmt.Errorf("OSV feed decompressed bytes exceed %d byte cap", b.maxRawBytes)
	}
	return nil
}

func (b *feedExtractBudget) addRecord(rec api.FeedRecord) error {
	b.records++
	if b.records > b.maxRecords {
		return fmt.Errorf("OSV feed record count exceeds %d record cap", b.maxRecords)
	}
	b.decodedBytes += estimateFeedRecordBytes(rec)
	if b.decodedBytes > b.maxDecodedBytes {
		return fmt.Errorf("OSV decoded feed exceeds %d byte cap", b.maxDecodedBytes)
	}
	return nil
}

func estimateFeedRecordBytes(r api.FeedRecord) int64 {
	n := int64(64 + len(r.ID) + len(r.Ecosystem) + len(r.Package))
	for _, v := range r.Versions {
		n += int64(len(v) + 3)
	}
	return n
}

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
		tmpBase = filepath.Join(storeFromContext(ctx).CacheDir(), "feed")
	}
	if err := os.MkdirAll(tmpBase, 0o700); err != nil {
		return api.FeedInstallResult{}, fmt.Errorf("create feed cache directory: %w", err)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	budget := defaultFeedExtractBudget()
	var allRecords []api.FeedRecord
	for _, eco := range ecosystems {
		recs, err := downloadOSVEcosystemMAL(ctx, hc, baseURL, eco, tmpBase, budget)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				return api.FeedInstallResult{}, context.Canceled
			}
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
	gz, err := feed.EncodeGzip(doc)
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
		Hint: fmt.Sprintf("%s host upgrade %s --feed (try again later)", brand.Name, ShellQuote(hostName)),
		Code: "feed_unavailable",
		Kind: KindFailed,
	}
}

func downloadOSVEcosystemMAL(ctx context.Context, hc *http.Client, baseURL, ecosystem, tmpDir string, budget *feedExtractBudget) ([]api.FeedRecord, error) {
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
	return extractMALFromOSVZipWithBudget(ctx, tmpPath, ecosystem, budget)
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

func extractMALFromOSVZipWithBudget(ctx context.Context, zipPath, defaultEcosystem string, budget *feedExtractBudget) ([]api.FeedRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if budget == nil {
		budget = defaultFeedExtractBudget()
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open OSV zip: %w", err)
	}
	defer zr.Close()

	var out []api.FeedRecord
	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		recs, err := parseOSVZipEntry(f, defaultEcosystem, budget)
		if err != nil {
			return nil, err
		}
		out = append(out, recs...)
	}
	return out, nil
}

func parseOSVZipEntry(f *zip.File, defaultEcosystem string, budget *feedExtractBudget) ([]api.FeedRecord, error) {
	if strings.HasSuffix(f.Name, "/") {
		return nil, nil
	}
	base := path.Base(f.Name)
	if !strings.HasPrefix(base, "MAL-") || !strings.HasSuffix(base, ".json") {
		return nil, nil
	}
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("open OSV entry %s: %w", base, err)
	}
	raw, rerr := io.ReadAll(io.LimitReader(rc, maxOSVRecordBytes+1))
	cerr := rc.Close()
	if rerr != nil {
		return nil, fmt.Errorf("read OSV entry %s: %w", base, rerr)
	}
	if cerr != nil {
		return nil, fmt.Errorf("close OSV entry %s: %w", base, cerr)
	}
	if len(raw) > maxOSVRecordBytes {
		return nil, fmt.Errorf("OSV entry %s exceeds %d byte cap", base, maxOSVRecordBytes)
	}
	if err := budget.addRaw(int64(len(raw))); err != nil {
		return nil, fmt.Errorf("OSV entry %s: %w", base, err)
	}
	var doc osvVulnDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode OSV entry %s: %w", base, err)
	}
	if !strings.HasPrefix(doc.ID, "MAL-") {
		return nil, fmt.Errorf("OSV entry %s has non-MAL id %q", base, doc.ID)
	}
	out := make([]api.FeedRecord, 0, len(doc.Affected))
	for _, aff := range doc.Affected {
		if rec, ok := buildOSVFeedRecord(doc.ID, aff, defaultEcosystem); ok {
			if err := budget.addRecord(rec); err != nil {
				return nil, fmt.Errorf("OSV entry %s: %w", base, err)
			}
			out = append(out, rec)
		}
	}
	return out, nil
}

func buildOSVFeedRecord(id string, aff osvAffectedEntry, defaultEcosystem string) (api.FeedRecord, bool) {
	eco := feed.NormalizeEcosystem(aff.Package.Ecosystem)
	if eco == "" {
		eco = feed.NormalizeEcosystem(defaultEcosystem)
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
		if v = strings.TrimSpace(v); v != "" {
			vers = append(vers, v)
		}
	}
	if len(vers) == 0 {
		return nil
	}
	slices.Sort(vers)
	return slices.Compact(vers)
}

func uploadFeedPart(ctx context.Context, tr Transport, data []byte, shaHex string) (string, error) {
	partName := "feed-" + shaHex[:16] + "." + randomRuntimeHex() + ".part"
	if err := uploadIncomingArtefact(ctx, tr, partName, bytes.NewReader(data), "__FEED_UPLOADED__", "feed_unavailable", "malicious-package feed"); err != nil {
		return "", err
	}
	return partName, nil
}
