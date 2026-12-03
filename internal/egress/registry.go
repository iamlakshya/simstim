package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
)

const (
	defaultRegistryLookupTimeout = 10 * time.Second
	defaultRegistryCacheTTL      = 10 * time.Minute

	defaultNPMBaseURL    = "https://registry.npmjs.org"
	defaultPyPIBaseURL   = "https://pypi.org"
	defaultCratesBaseURL = "https://crates.io"

	maxNPMPackumentBytes = 64 << 20
	maxPyPISimpleBytes   = 16 << 20
	maxCratesMetaBytes   = 4 << 20
)

// RegistryGateOptions configures the egress RegistryGate (spec 7.11).
type RegistryGateOptions struct {
	Engine                *Engine
	Transport             http.RoundTripper
	Feed                  *FeedIndex
	Now                   func() time.Time
	LookupTimeout         time.Duration
	CacheTTL              time.Duration
	NPMBaseURL            string
	PyPIBaseURL           string
	CratesBaseURL         string
	GoIndexBaseURL        string
	GoProxyBaseURL        string
	GoIndexWaitTimeout    time.Duration
	GoIndexPollInterval   time.Duration
	OnGoIndexRefreshError func(error)
}

// GateDecision describes the outcome of checking a request against the
// registry gates of spec 7.11.
type GateDecision struct {
	Allowed bool
	Rule    string // "gate:age", "gate:feed", "gate:url", "gate:unknown"
	Why     string // single-line 403 body with Try: hint
}

// RegistryGate enforces spec 7.11 on intercepted registry and code hosts:
//  1. minimum release age via registry-set publish times (gate:age / gate:unknown)
//  2. OSV malicious-package MAL-* feed (gate:feed)
//  3. non-registry tarball fetches from package managers (gate:url)
type RegistryGate struct {
	engine        *Engine
	transport     http.RoundTripper
	feed          *FeedIndex
	now           func() time.Time
	lookupTimeout time.Duration
	cacheTTL      time.Duration
	npmBaseURL    string
	pypiBaseURL   string
	cratesBaseURL string
	goIndex       *GoIndexMirror

	mu          sync.Mutex
	npmCache    registryCache[map[string]time.Time]
	pypiCache   registryCache[map[string]time.Time]
	cratesCache registryCache[time.Time]
}

// NewRegistryGate constructs a RegistryGate backed by opts.Transport (verified
// TLS + SafeDialer) and the embedded or supplied OSV malicious-package feed.
func NewRegistryGate(opts RegistryGateOptions) (*RegistryGate, error) {
	if opts.Engine == nil {
		return nil, errors.New("egress: RegistryGateOptions.Engine is required")
	}
	feed := opts.Feed
	if feed == nil {
		var err error
		feed, err = BuiltinFeedIndex()
		if err != nil {
			return nil, err
		}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	lookupTimeout := opts.LookupTimeout
	if lookupTimeout <= 0 {
		lookupTimeout = defaultRegistryLookupTimeout
	}
	cacheTTL := opts.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultRegistryCacheTTL
	}
	npmBase := strings.TrimRight(opts.NPMBaseURL, "/")
	if npmBase == "" {
		npmBase = defaultNPMBaseURL
	}
	pypiBase := strings.TrimRight(opts.PyPIBaseURL, "/")
	if pypiBase == "" {
		pypiBase = defaultPyPIBaseURL
	}
	cratesBase := strings.TrimRight(opts.CratesBaseURL, "/")
	if cratesBase == "" {
		cratesBase = defaultCratesBaseURL
	}
	rt := opts.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	goIndex := NewGoIndexMirror(GoIndexOptions{
		Transport:      rt,
		IndexBaseURL:   opts.GoIndexBaseURL,
		ProxyBaseURL:   opts.GoProxyBaseURL,
		Now:            nowFn,
		LookupTimeout:  lookupTimeout,
		WaitTimeout:    opts.GoIndexWaitTimeout,
		PollInterval:   opts.GoIndexPollInterval,
		OnRefreshError: opts.OnGoIndexRefreshError,
	})
	return &RegistryGate{
		engine:        opts.Engine,
		transport:     rt,
		feed:          feed,
		now:           nowFn,
		lookupTimeout: lookupTimeout,
		cacheTTL:      cacheTTL,
		npmBaseURL:    npmBase,
		pypiBaseURL:   pypiBase,
		cratesBaseURL: cratesBase,
		goIndex:       goIndex,
		npmCache:      newRegistryCache[map[string]time.Time](maxRegistryMapCacheEntries, maxRegistryMapCacheBytes),
		pypiCache:     newRegistryCache[map[string]time.Time](maxRegistryMapCacheEntries, maxRegistryMapCacheBytes),
		cratesCache:   newRegistryCache[time.Time](maxRegistryCratesCacheEntries, maxRegistryCratesCacheBytes),
	}, nil
}

// Close releases background resources held by the RegistryGate.
func (g *RegistryGate) Close() {
	if g == nil {
		return
	}
	if g.goIndex != nil {
		g.goIndex.Close()
	}
}

// CheckRequest evaluates an allowed HTTP request on an intercepted or forward
// proxy host against spec 7.11's three registry gates. Metadata requests pass
// unchanged without triggering upstream lookups.
func (g *RegistryGate) CheckRequest(ctx context.Context, rawHost, method, canonPath, wireRawPath, userAgent string) GateDecision {
	if g == nil {
		return GateDecision{Allowed: true}
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m != http.MethodGet && m != http.MethodHead {
		return GateDecision{Allowed: true}
	}
	host, err := normalizeHost(rawHost)
	if err != nil {
		return GateDecision{Allowed: true}
	}

	// 1. Refuse archives fetched by package managers from non-registry hosts.
	if !IsRegistryDownloadHost(host) {
		if clientName, ok := DetectPackageManagerUA(userAgent); ok && IsArchivePath(canonPath) {
			return GateDecision{
				Allowed: false,
				Rule:    "gate:url",
				Why:     g.tarballDenyLine(clientName, host),
			}
		}
		return GateDecision{Allowed: true}
	}

	// 2. Check package archive downloads only; metadata passes unchanged.
	dl, ok := ParsePackageDownload(host, canonPath, wireRawPath)
	if !ok {
		return GateDecision{Allowed: true}
	}

	// 3. OSV malicious-package feed check (runs regardless of min_release_age).
	if malID, found := g.feed.Lookup(dl.Ecosystem, dl.Name, dl.Version); found {
		return GateDecision{
			Allowed: false,
			Rule:    "gate:feed",
			Why:     fmt.Sprintf("%s: %s %s is in the malicious-package feed as %s. Try: remove it from the dependencies", brand.Name, dl.Name, dl.Version, malID),
		}
	}

	// 4. Trusted publish-time age check against network.min_release_age.
	minDays := g.engine.MinReleaseAgeDays()
	if minDays <= 0 {
		return GateDecision{Allowed: true}
	}
	minAge := time.Duration(minDays) * 24 * time.Hour

	if dl.Ecosystem == "Go" {
		cachedAt, tooYoung, gerr := g.goIndex.Check(ctx, dl.Name, dl.EscapedModule, dl.Version, dl.EscapedVersion, minAge)
		if gerr != nil {
			return GateDecision{Allowed: false, Rule: "gate:unknown", Why: unknownPublishTimeLine(dl)}
		}
		if tooYoung {
			return GateDecision{Allowed: false, Rule: "gate:age", Why: g.ageDenyLine(dl, cachedAt, minDays)}
		}
		return GateDecision{Allowed: true}
	}

	pubTime, perr := g.lookupPublishTime(ctx, dl)
	if perr != nil || pubTime.IsZero() {
		return GateDecision{Allowed: false, Rule: "gate:unknown", Why: unknownPublishTimeLine(dl)}
	}
	if g.now().UTC().Sub(pubTime.UTC()) < minAge {
		return GateDecision{Allowed: false, Rule: "gate:age", Why: g.ageDenyLine(dl, pubTime, minDays)}
	}
	return GateDecision{Allowed: true}
}

func (g *RegistryGate) lookupPublishTime(ctx context.Context, dl PackageDownload) (time.Time, error) {
	switch dl.Ecosystem {
	case "npm":
		return g.lookupNPMPublishTime(ctx, dl.Name, dl.Version)
	case "PyPI":
		return g.lookupPyPIUploadTime(ctx, dl.Name, dl.FileName)
	case "crates.io":
		return g.lookupCratesCreatedAt(ctx, dl.Name, dl.Version)
	default:
		return time.Time{}, fmt.Errorf("unsupported ecosystem %q", dl.Ecosystem)
	}
}

func (g *RegistryGate) fetchBoundedRegistryJSON(ctx context.Context, label, baseURL, cleanPath, rawPath string, hdr http.Header, maxBytes int64, dst any) error {
	lctx, cancel := context.WithTimeout(ctx, g.lookupTimeout)
	defer cancel()
	resp, err := doTrustedRegistryGET(lctx, g.transport, baseURL, cleanPath, rawPath, "", hdr)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", label, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", label, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("read %s: %w", label, err)
	}
	if int64(len(body)) > maxBytes {
		return fmt.Errorf("%s exceeds size cap", label)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode %s: %w", label, err)
	}
	return nil
}

func (g *RegistryGate) lookupNPMPublishTime(ctx context.Context, pkg, version string) (time.Time, error) {
	now := g.now().UTC()
	g.mu.Lock()
	if times, ok := g.npmCache.get(pkg, now); ok {
		ts, found := times[version]
		g.mu.Unlock()
		if !found {
			return time.Time{}, fmt.Errorf("npm version %q missing from packument time map", version)
		}
		return ts, nil
	}
	g.mu.Unlock()

	var doc struct {
		Time map[string]string `json:"time"`
	}
	err := g.fetchBoundedRegistryJSON(ctx, "npm packument", g.npmBaseURL, "/"+pkg, "/"+url.PathEscape(pkg), http.Header{
		"Accept": []string{"application/json"},
	}, maxNPMPackumentBytes, &doc)
	if err != nil {
		return time.Time{}, err
	}
	parsed := make(map[string]time.Time, len(doc.Time))
	for k, raw := range doc.Time {
		if k == "created" || k == "modified" {
			continue
		}
		if ts, perr := time.Parse(time.RFC3339Nano, raw); perr == nil {
			parsed[k] = ts.UTC()
		}
	}
	now = g.now().UTC()
	g.mu.Lock()
	g.npmCache.put(pkg, parsed, estimatePublishMapBytes(pkg, parsed), now.Add(g.cacheTTL), now)
	g.mu.Unlock()
	ts, found := parsed[version]
	if !found {
		return time.Time{}, fmt.Errorf("npm version %q missing from packument time map", version)
	}
	return ts, nil
}

func (g *RegistryGate) lookupPyPIUploadTime(ctx context.Context, normPkg, filename string) (time.Time, error) {
	now := g.now().UTC()
	g.mu.Lock()
	if times, ok := g.pypiCache.get(normPkg, now); ok {
		ts, found := times[filename]
		g.mu.Unlock()
		if !found {
			return time.Time{}, fmt.Errorf("pypi file %q missing from simple index", filename)
		}
		return ts, nil
	}
	g.mu.Unlock()

	var doc struct {
		Files []struct {
			Filename   string `json:"filename"`
			UploadTime string `json:"upload-time"`
		} `json:"files"`
	}
	err := g.fetchBoundedRegistryJSON(ctx, "pypi simple index", g.pypiBaseURL, "/simple/"+normPkg+"/", "/simple/"+url.PathEscape(normPkg)+"/", http.Header{
		"Accept": []string{"application/vnd.pypi.simple.v1+json"},
	}, maxPyPISimpleBytes, &doc)
	if err != nil {
		return time.Time{}, err
	}
	parsed := make(map[string]time.Time, len(doc.Files))
	for _, f := range doc.Files {
		if f.Filename == "" || f.UploadTime == "" {
			continue
		}
		if ts, perr := time.Parse(time.RFC3339Nano, f.UploadTime); perr == nil {
			parsed[f.Filename] = ts.UTC()
		}
	}
	now = g.now().UTC()
	g.mu.Lock()
	g.pypiCache.put(normPkg, parsed, estimatePublishMapBytes(normPkg, parsed), now.Add(g.cacheTTL), now)
	g.mu.Unlock()
	ts, found := parsed[filename]
	if !found {
		return time.Time{}, fmt.Errorf("pypi file %q missing upload-time", filename)
	}
	return ts, nil
}

func (g *RegistryGate) lookupCratesCreatedAt(ctx context.Context, crate, version string) (time.Time, error) {
	cacheKey := crate + "@" + version
	now := g.now().UTC()
	g.mu.Lock()
	if ts, ok := g.cratesCache.get(cacheKey, now); ok {
		g.mu.Unlock()
		return ts, nil
	}
	g.mu.Unlock()

	var doc struct {
		Version struct {
			CreatedAt string `json:"created_at"`
		} `json:"version"`
	}
	rawCratesPath := fmt.Sprintf("/api/v1/crates/%s/%s", url.PathEscape(crate), url.PathEscape(version))
	err := g.fetchBoundedRegistryJSON(ctx, "crates.io version metadata", g.cratesBaseURL, "/api/v1/crates/"+crate+"/"+version, rawCratesPath, http.Header{
		"Accept":     []string{"application/json"},
		"User-Agent": []string{brand.Name + "-egress"},
	}, maxCratesMetaBytes, &doc)
	if err != nil {
		return time.Time{}, err
	}
	ts, err := time.Parse(time.RFC3339Nano, doc.Version.CreatedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse crates.io created_at: %w", err)
	}
	ts = ts.UTC()
	now = g.now().UTC()
	g.mu.Lock()
	g.cratesCache.put(cacheKey, ts, int64(len(cacheKey))+96, now.Add(g.cacheTTL), now)
	g.mu.Unlock()
	return ts, nil
}

func (g *RegistryGate) sessionLabel() string {
	if sess := g.engine.Session(); sess != "" {
		return sess
	}
	return "this session"
}

func (g *RegistryGate) ageDenyLine(dl PackageDownload, pubTime time.Time, minDays int) string {
	age := g.now().UTC().Sub(pubTime.UTC())
	ageText := formatReleaseAge(age)
	dayWord := "days"
	if minDays == 1 {
		dayWord = "day"
	}
	return fmt.Sprintf(
		"%s: %s %s is %s old, and %s takes versions %d %s old or older. Try: pin an older version, or lower network.min_release_age with %s policy edit",
		brand.Name, dl.Name, dl.Version, ageText, g.sessionLabel(), minDays, dayWord, brand.Name,
	)
}

func (g *RegistryGate) tarballDenyLine(clientName, host string) string {
	return fmt.Sprintf(
		"%s: %s fetched a tarball from %s, and %s takes packages from registries only. Try: depend on a registry version",
		brand.Name, clientName, host, g.sessionLabel(),
	)
}

func unknownPublishTimeLine(dl PackageDownload) string {
	return fmt.Sprintf(
		"%s: the publish time of %s %s is unknown, so it is refused. Try: run the command again",
		brand.Name, dl.Name, dl.Version,
	)
}

func formatReleaseAge(d time.Duration) string {
	if d < time.Hour {
		return "less than 1 hour"
	}
	days := int(d / (24 * time.Hour))
	if days >= 2 {
		return fmt.Sprintf("%d days", days)
	}
	if days == 1 {
		return "1 day"
	}
	hours := int(d / time.Hour)
	if hours == 1 {
		return "1 hour"
	}
	return fmt.Sprintf("%d hours", hours)
}

func (s *Server) initRegistryGate(opts ServerOptions) error {
	if opts.RegistryGate != nil {
		s.Registry = opts.RegistryGate
		return nil
	}
	var rgOpts RegistryGateOptions
	if opts.RegistryGateOpts != nil {
		rgOpts = *opts.RegistryGateOpts
	}
	if rgOpts.Engine == nil {
		rgOpts.Engine = opts.Engine
	}
	if rgOpts.Transport == nil {
		rgOpts.Transport = s.proxy.Tr
	}
	if rgOpts.OnGoIndexRefreshError == nil {
		rgOpts.OnGoIndexRefreshError = func(err error) {
			s.emitAudit(AuditEvent{
				Kind: "net", Host: "index.golang.org", Port: 443,
				Rule: "goindex:refresh", Decision: "error", Why: err.Error(),
			})
		}
	}
	rg, err := NewRegistryGate(rgOpts)
	if err != nil {
		return err
	}
	s.Registry = rg
	return nil
}
