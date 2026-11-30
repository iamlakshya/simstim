package classify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DomainAgeNew marks a domain registered 32 days ago or less (spec 7.8).
	DomainAgeNew = "new"
	// DomainAgeEstablished marks a domain older than 32 days.
	DomainAgeEstablished = "established"
	// DomainAgeUnknown marks a domain whose RDAP age could not be resolved.
	DomainAgeUnknown = "unknown"

	newDomainThreshold         = 32 * 24 * time.Hour
	rdapCacheTTL               = 24 * time.Hour
	rdapRequestTimeout         = 2 * time.Second
	defaultRDAPIdleConnTimeout = 30 * time.Second
	maxRDAPRespBytes           = 256 << 10
	maxRDAPRedirects           = 3
	maxRDAPCacheEntries        = 4096
	maxReachedEntries          = 4096
	maxPopFileBytes            = 64 << 20
	maxPopEntries              = 1_000_000
	defaultRDAPBaseURL         = "https://rdap.org/domain/"
)

// Facts holds the Step 3 structured destination metadata passed to the judge
// (isolation spec 7.8).
type Facts struct {
	Registrable    string
	AlreadyReached bool
	DomainAge      string // "", "new", "established", "unknown"
	Popularity     string // "", "top10k", "top100k", "top1m", "unranked"
}

// FactsOptions configures a FactsCollector.
type FactsOptions struct {
	RDAPEnabled bool
	RDAPBaseURL string // optional override for tests; default https://rdap.org/domain/
	RDAPClient  *http.Client
	Popularity  string // optional path to local rank file (Tranco CSV or host list)
	Now         func() time.Time
}

type rdapCacheEntry struct {
	age       string
	expiresAt time.Time
}

// FactsCollector gathers Step 3 facts for unknown hosts: Public Suffix List
// registrable domain, session reached-history, optional RDAP age (24h cache,
// disabled unless RDAPEnabled is true), and optional local popularity rank.
type FactsCollector struct {
	rdapEnabled bool
	rdapBaseURL string
	rdapClient  *http.Client
	now         func() time.Time

	popLoaded bool
	popRanks  map[string]int

	mu        sync.RWMutex
	reached   map[string]bool
	rdapCache map[string]rdapCacheEntry
}

// NewFactsCollector constructs a FactsCollector. When opts.Popularity is set,
// it loads the local rank file once; an unreadable popularity file returns an
// error with a Try: hint.
func NewFactsCollector(opts FactsOptions) (*FactsCollector, error) {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	baseURL := strings.TrimSpace(opts.RDAPBaseURL)
	if baseURL == "" {
		baseURL = defaultRDAPBaseURL
	}
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}
	rdapClient := opts.RDAPClient
	if rdapClient == nil && opts.RDAPEnabled {
		rdapClient = &http.Client{
			Timeout: rdapRequestTimeout,
			Transport: &http.Transport{
				Proxy:               nil,
				TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
				IdleConnTimeout:     defaultRDAPIdleConnTimeout,
				TLSHandshakeTimeout: 10 * time.Second,
			},
			CheckRedirect: CheckRDAPRedirect,
		}
	}
	fc := &FactsCollector{
		rdapEnabled: opts.RDAPEnabled,
		rdapBaseURL: baseURL,
		rdapClient:  rdapClient,
		now:         nowFn,
		reached:     map[string]bool{},
		rdapCache:   map[string]rdapCacheEntry{},
	}
	if p := strings.TrimSpace(opts.Popularity); p != "" {
		ranks, err := loadPopularityFile(p)
		if err != nil {
			fc.Close()
			return nil, err
		}
		fc.popLoaded = true
		fc.popRanks = ranks
	}
	return fc, nil
}

// Close releases any idle connections held by the collector's RDAP HTTP client.
func (c *FactsCollector) Close() {
	if c == nil || c.rdapClient == nil || c.rdapClient == http.DefaultClient {
		return
	}
	c.rdapClient.CloseIdleConnections()
}

// CheckRDAPRedirect enforces HTTPS-only redirects and a tight hop cap for RDAP
// domain-age lookups so redirects cannot downgrade to HTTP or loop.
func CheckRDAPRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRDAPRedirects {
		return errors.New("classify: too many RDAP redirects")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return errors.New("classify: refusing non-HTTPS RDAP redirect")
	}
	return nil
}

// MarkReached records that the session has successfully reached host (and its
// registrable domain when available).
func (c *FactsCollector) MarkReached(rawHost string) {
	if c == nil {
		return
	}
	info, err := NormaliseHost(rawHost)
	if err != nil || info.IsIP {
		return
	}
	c.mu.Lock()
	if len(c.reached) < maxReachedEntries {
		c.reached[info.ASCII] = true
		if info.Registrable != "" && len(c.reached) < maxReachedEntries {
			c.reached[info.Registrable] = true
		}
	}
	c.mu.Unlock()
}

// Collect builds the Step 3 Facts for info. It makes no network calls unless
// RDAPEnabled is true.
func (c *FactsCollector) Collect(ctx context.Context, info HostInfo) Facts {
	f := Facts{Registrable: info.Registrable}
	if c == nil || info.IsIP {
		return f
	}
	c.mu.RLock()
	f.AlreadyReached = c.reached[info.ASCII] || (info.Registrable != "" && c.reached[info.Registrable])
	c.mu.RUnlock()

	if c.popLoaded {
		f.Popularity = c.lookupPopularity(info.ASCII, info.Registrable)
	}
	if c.rdapEnabled && info.Registrable != "" {
		f.DomainAge = c.lookupRDAPAge(ctx, info.Registrable)
	}
	return f
}

func (c *FactsCollector) lookupPopularity(host, registrable string) string {
	rank, ok := c.popRanks[host]
	if !ok && registrable != "" {
		rank, ok = c.popRanks[registrable]
	}
	if !ok {
		return "unranked"
	}
	switch {
	case rank <= 10_000:
		return "top10k"
	case rank <= 100_000:
		return "top100k"
	default:
		return "top1m"
	}
}

func (c *FactsCollector) lookupRDAPAge(ctx context.Context, registrable string) string {
	now := c.now()
	c.mu.RLock()
	cached, ok := c.rdapCache[registrable]
	c.mu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached.age
	}

	age := c.fetchRDAPAge(ctx, registrable, now)
	c.mu.Lock()
	c.storeRDAPCacheLocked(registrable, age, now)
	c.mu.Unlock()
	return age
}

func (c *FactsCollector) storeRDAPCacheLocked(registrable, age string, now time.Time) {
	if len(c.rdapCache) >= maxRDAPCacheEntries {
		for k, entry := range c.rdapCache {
			if !now.Before(entry.expiresAt) {
				delete(c.rdapCache, k)
			}
		}
	}
	if len(c.rdapCache) >= maxRDAPCacheEntries {
		if _, exists := c.rdapCache[registrable]; !exists {
			oldestKey := ""
			var oldestExp time.Time
			for k, entry := range c.rdapCache {
				if oldestKey == "" || entry.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = entry.expiresAt
				}
			}
			if oldestKey != "" {
				delete(c.rdapCache, oldestKey)
			}
		}
	}
	c.rdapCache[registrable] = rdapCacheEntry{age: age, expiresAt: now.Add(rdapCacheTTL)}
}

type rdapResponse struct {
	Events []struct {
		EventAction string `json:"eventAction"`
		EventDate   string `json:"eventDate"`
	} `json:"events"`
}

func (c *FactsCollector) fetchRDAPAge(ctx context.Context, registrable string, now time.Time) string {
	if c.rdapClient == nil {
		return DomainAgeUnknown
	}
	rctx, cancel := context.WithTimeout(ctx, rdapRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, c.rdapBaseURL+registrable, nil)
	if err != nil {
		return DomainAgeUnknown
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	resp, err := c.rdapClient.Do(req)
	if err != nil {
		return DomainAgeUnknown
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return DomainAgeUnknown
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRDAPRespBytes))
	if err != nil {
		return DomainAgeUnknown
	}
	var parsed rdapResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return DomainAgeUnknown
	}
	for _, ev := range parsed.Events {
		if strings.EqualFold(strings.TrimSpace(ev.EventAction), "registration") {
			ts, ok := parseRDAPTime(ev.EventDate)
			if !ok {
				continue
			}
			if now.Sub(ts) <= newDomainThreshold {
				return DomainAgeNew
			}
			return DomainAgeEstablished
		}
	}
	return DomainAgeUnknown
}

func parseRDAPTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05Z", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// loadPopularityFile parses a local Tranco CSV (`rank,domain`) or newline-
// delimited host list without making any network calls.
func loadPopularityFile(path string) (map[string]int, error) {
	return loadPopularityFileWithLimit(path, maxPopFileBytes, maxPopEntries)
}

func loadPopularityFileWithLimit(path string, maxBytes int64, maxEntries int) (map[string]int, error) {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("classify: open popularity directory: %w. Try: check [classifier] popularity in config.toml", err)
	}
	defer func() { _ = root.Close() }()
	fi, err := root.Lstat(base)
	if err != nil {
		return nil, fmt.Errorf("classify: read popularity file: %w. Try: check [classifier] popularity in config.toml", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("classify: popularity path %q is a directory. Try: point [classifier] popularity at a CSV rank file", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("classify: popularity path %q is not a regular file. Try: point [classifier] popularity at a regular CSV rank file", path)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("classify: popularity file %q exceeds %d bytes. Try: pass a compact top-1m CSV file", path, maxBytes)
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, fmt.Errorf("classify: open popularity file: %w. Try: check permissions on the popularity file", err)
	}
	defer func() { _ = f.Close() }()
	ffi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("classify: stat popularity file: %w. Try: check permissions on the popularity file", err)
	}
	if !ffi.Mode().IsRegular() {
		return nil, fmt.Errorf("classify: popularity path %q is not a regular file. Try: point [classifier] popularity at a regular CSV rank file", path)
	}

	ranks := map[string]int{}
	lr := &io.LimitedReader{R: f, N: maxBytes + 1}
	sc := bufio.NewScanner(lr)
	lineRank := 0
	for sc.Scan() {
		domain, rank, ok := parsePopularityLine(sc.Text(), &lineRank)
		if !ok {
			continue
		}
		if prev, exists := ranks[domain]; exists {
			if rank < prev {
				ranks[domain] = rank
			}
		} else if len(ranks) < maxEntries {
			ranks[domain] = rank
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("classify: scan popularity file %q: %w. Try: check that the popularity file has lines under 64 KiB", path, err)
	}
	if lr.N == 0 {
		return nil, fmt.Errorf("classify: popularity file %q exceeds %d bytes. Try: pass a compact top-1m CSV file", path, maxBytes)
	}
	return ranks, nil
}

func parsePopularityLine(raw string, lineRank *int) (string, int, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", 0, false
	}
	*lineRank++
	rank := *lineRank
	domain := line
	if left, right, ok := strings.Cut(line, ","); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(left)); err == nil && n > 0 {
			rank = n
			domain = strings.TrimSpace(right)
		} else if strings.EqualFold(strings.TrimSpace(left), "rank") {
			*lineRank--
			return "", 0, false
		}
	} else if left, right, ok := strings.Cut(line, "\t"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(left)); err == nil && n > 0 {
			rank = n
			domain = strings.TrimSpace(right)
		}
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" || strings.ContainsAny(domain, " /:") {
		return "", 0, false
	}
	return domain, rank, true
}
