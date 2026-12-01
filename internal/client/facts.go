package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

const (
	// DefaultFactsDeadline is how long new auto waits for each host's facts
	// reply before treating a hanging host as timed out (spec 14.10.5).
	DefaultFactsDeadline = 2500 * time.Millisecond
	// FactsCacheTTL is how long cached live host facts stay fresh before
	// FetchFacts dials the host again (spec 14.10.5).
	FactsCacheTTL = 30 * time.Second
)

// FactsResult is the outcome of asking one host for its placement facts.
type FactsResult struct {
	Host    Host
	Facts   *api.HostFacts
	RTT     time.Duration
	Awake   bool
	Stopped bool
	Cached  bool
	Err     error
}

// CachedHostFacts is one persisted entry in ~/.cache/<name>/facts.json.
type CachedHostFacts struct {
	Facts api.HostFacts `json:"facts"`
	RTTMs int64         `json:"rtt_ms,omitempty"`
	At    time.Time     `json:"at"`
	Awake bool          `json:"awake"`
}

type factsCacheDoc struct {
	Version int                        `json:"v"`
	Hosts   map[string]CachedHostFacts `json:"hosts"`
}

var (
	factsNow      = time.Now
	dialFactsHost = defaultDialFactsHost
)

func factsCachePath(ctx context.Context) string {
	cacheDir := storeFromContext(ctx).CacheDir()
	if cacheDir == "" {
		return ""
	}
	return filepath.Join(cacheDir, "facts.json")
}

func factsLockPath(ctx context.Context) string {
	cacheDir := storeFromContext(ctx).CacheDir()
	if cacheDir == "" {
		return ""
	}
	return filepath.Join(cacheDir, "facts.lock")
}

// FetchFacts asks each host in hosts for its facts in parallel without waking
// any stopped host, using cached facts younger than FactsCacheTTL when present
// (isolation spec 14.10.2, 14.10.5). Stopped hosts keep their last cached facts
// of any age so placement can judge them before waking.
func FetchFacts(ctx context.Context, hosts []Host, deadline time.Duration) map[string]FactsResult {
	return fetchFacts(ctx, hosts, deadline, false)
}

// FetchHostFactsFresh dials h without reading the 30 s cache, used to verify a
// host immediately after waking it (isolation spec 14.10.5).
func FetchHostFactsFresh(ctx context.Context, h Host, deadline time.Duration) FactsResult {
	res := fetchFacts(ctx, []Host{h}, deadline, true)
	return res[h.Name]
}

func fetchFacts(ctx context.Context, hosts []Host, deadline time.Duration, forceFresh bool) map[string]FactsResult {
	if deadline <= 0 {
		deadline = DefaultFactsDeadline
	}
	now := factsNow()
	cached := loadFactsCache(ctx)
	out := make(map[string]FactsResult, len(hosts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	updates := map[string]CachedHostFacts{}

	for _, h := range hosts {
		if !forceFresh {
			if fr, ok := freshCachedFacts(h, cached, now); ok {
				mu.Lock()
				out[h.Name] = fr
				mu.Unlock()
				continue
			}
		}
		wg.Add(1)
		go func(h Host) {
			defer wg.Done()
			res, update := probeOneHostFacts(ctx, h, deadline, cached)
			mu.Lock()
			if update != nil {
				updates[h.Name] = *update
			}
			out[h.Name] = res
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	if len(updates) > 0 {
		saveFactsCacheUpdates(ctx, updates)
	}
	return out
}

func freshCachedFacts(h Host, cached map[string]CachedHostFacts, now time.Time) (FactsResult, bool) {
	c, ok := cached[h.Name]
	if !ok || !c.Awake || c.At.IsZero() || now.Sub(c.At) >= FactsCacheTTL || c.At.After(now.Add(time.Minute)) {
		return FactsResult{}, false
	}
	f := CleanHostFacts(c.Facts)
	return FactsResult{
		Host:   h,
		Facts:  &f,
		RTT:    time.Duration(c.RTTMs) * time.Millisecond,
		Awake:  true,
		Cached: true,
	}, true
}

func probeOneHostFacts(ctx context.Context, h Host, deadline time.Duration, cached map[string]CachedHostFacts) (FactsResult, *CachedHostFacts) {
	hctx, cancel := context.WithTimeout(WithoutInstall(WithoutWake(ctx)), deadline)
	defer cancel()

	f, rtt, stopped, err := dialFactsHost(hctx, h)
	res := FactsResult{Host: h, RTT: rtt, Stopped: stopped, Err: err}
	if err == nil {
		cf := CleanHostFacts(f)
		res.Facts = &cf
		res.Awake = true
		upd := CachedHostFacts{
			Facts: cf,
			RTTMs: rtt.Milliseconds(),
			At:    factsNow().UTC(),
			Awake: true,
		}
		return res, &upd
	}
	if isStoppedErr(err) || (h.CanWake() && isUnreachableErr(err)) {
		res.Stopped = true
		if prev, ok := cached[h.Name]; ok {
			pf := CleanHostFacts(prev.Facts)
			res.Facts = &pf
			res.Cached = true
		}
	}
	return res, nil
}

// UpdateCachedFacts persists fresh facts for host (for example from a no_room
// refusal payload or a live probe).
func UpdateCachedFacts(ctx context.Context, host string, f api.HostFacts, rtt time.Duration, awake bool) {
	if host == "" {
		return
	}
	saveFactsCacheUpdates(ctx, map[string]CachedHostFacts{
		host: {
			Facts: CleanHostFacts(f),
			RTTMs: rtt.Milliseconds(),
			At:    factsNow().UTC(),
			Awake: awake,
		},
	})
}

func defaultDialFactsHost(ctx context.Context, h Host) (api.HostFacts, time.Duration, bool, error) {
	conn, err := Dial(ctx, h, false)
	if err != nil {
		return api.HostFacts{}, 0, isStoppedErr(err), err
	}
	defer conn.Close()

	if conn.HasFeature(api.FeatureFacts) {
		start := time.Now()
		f, err := conn.Facts(ctx)
		rtt := time.Since(start)
		if err != nil {
			return api.HostFacts{}, rtt, false, err
		}
		return f, rtt, false, nil
	}
	return fallbackHostFacts(ctx, conn)
}

// fallbackHostFacts synthesizes HostFacts from Doctor, CapProbe and Sessions
// when talking to a helper from before host.facts.
func fallbackHostFacts(ctx context.Context, conn *Conn) (api.HostFacts, time.Duration, bool, error) {
	start := time.Now()
	info, err := conn.Doctor(ctx)
	rtt := time.Since(start)
	if err != nil {
		return api.HostFacts{}, rtt, false, err
	}
	f := api.HostFacts{
		At:             time.Now().UTC(),
		OS:             info.OS,
		Arch:           info.Arch,
		CPUs:           info.CPUs,
		MemTotal:       info.MemTotal,
		MemForSessions: info.MemoryMax,
		DiskFree:       info.DiskFree,
		Level:          conn.Host.WallFloor,
	}
	applyFallbackProbe(ctx, conn, &f)
	applyFallbackSessions(ctx, conn, &f)
	f.Room = max(f.MemForSessions-f.MemReserved, 0)
	applyFallbackImages(ctx, conn, &f)
	return f, rtt, false, nil
}

func applyFallbackProbe(ctx context.Context, conn *Conn, f *api.HostFacts) {
	if !conn.HasFeature("sandbox") {
		return
	}
	p, err := conn.CapProbe(ctx, "")
	if err != nil {
		return
	}
	nowLvl, _ := api.LevelsFor(p, api.RuntimeStatus{})
	f.Level = nowLvl
	if p.MemForSessions > 0 {
		f.MemForSessions = p.MemForSessions
	}
	if p.DiskFree > 0 {
		f.DiskFree = p.DiskFree
	}
}

func applyFallbackSessions(ctx context.Context, conn *Conn, f *api.HostFacts) {
	list, err := conn.Sessions(ctx)
	if err != nil {
		return
	}
	for _, s := range list {
		if s.Alive && !Ended(s) && s.SandboxOf == "" && api.IsWalled(s.Wall) {
			f.Sandboxes++
			if s.MemoryMax > 0 {
				f.MemReserved += s.MemoryMax
			}
		}
	}
}

func applyFallbackImages(ctx context.Context, conn *Conn, f *api.HostFacts) {
	if !conn.HasFeature("images") {
		return
	}
	imgs, err := conn.Images(ctx)
	if err != nil {
		return
	}
	for _, rec := range imgs {
		for _, tag := range []string{rec.Digest, rec.PlatformDigest, rec.Ref} {
			if tag != "" {
				f.Images = append(f.Images, tag)
			}
		}
	}
}

func isStoppedErr(err error) bool {
	var ue *UserError
	return errors.As(err, &ue) && ue.Code == "host_stopped"
}

func isUnreachableErr(err error) bool {
	var ue *UserError
	return errors.As(err, &ue) && (ue.Code == "unreachable" || ue.Code == "host_stopped")
}

const maxFactsCacheBytes = 4 << 20

func loadFactsCache(ctx context.Context) map[string]CachedHostFacts {
	p := factsCachePath(ctx)
	if p == "" {
		return map[string]CachedHostFacts{}
	}
	f, err := os.Open(p)
	if err != nil {
		return map[string]CachedHostFacts{}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFactsCacheBytes+1))
	if err != nil || int64(len(b)) > maxFactsCacheBytes {
		return map[string]CachedHostFacts{}
	}
	var doc factsCacheDoc
	if json.Unmarshal(b, &doc) != nil || doc.Hosts == nil {
		return map[string]CachedHostFacts{}
	}
	return doc.Hosts
}

func saveFactsCacheUpdates(ctx context.Context, updates map[string]CachedHostFacts) {
	cacheDir := storeFromContext(ctx).CacheDir()
	if cacheDir == "" {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return
	}
	unlock, err := lockPathContext(ctx, factsLockPath(ctx), 2*time.Second, true)
	if err != nil {
		return
	}
	defer unlock()
	cur := loadFactsCache(ctx)
	for k, v := range updates {
		cur[k] = v
	}
	b, err := json.MarshalIndent(factsCacheDoc{Version: 1, Hosts: cur}, "", "  ")
	if err != nil {
		return
	}
	b = append(b, '\n')
	cachePath := factsCachePath(ctx)
	tmp, err := writeTemp(cachePath, b)
	if err != nil {
		return
	}
	if err := os.Rename(tmp, cachePath); err != nil {
		_ = os.Remove(tmp)
	}
}

// ParseNoRoomFacts extracts fresh HostFacts embedded in a host's no_room error
// payload when present (isolation spec 14.10.3, 14.10.5).
func ParseNoRoomFacts(err error) (api.HostFacts, bool) {
	var ue *UserError
	if !errors.As(err, &ue) || len(ue.Data) == 0 {
		return api.HostFacts{}, false
	}
	var wrap struct {
		Facts *api.HostFacts `json:"facts"`
	}
	if json.Unmarshal(ue.Data, &wrap) == nil && wrap.Facts != nil && (wrap.Facts.MemTotal > 0 || wrap.Facts.Room > 0 || !wrap.Facts.At.IsZero()) {
		return CleanHostFacts(*wrap.Facts), true
	}
	var direct api.HostFacts
	if json.Unmarshal(ue.Data, &direct) == nil && (direct.MemTotal > 0 || direct.Room > 0 || !direct.At.IsZero()) {
		return CleanHostFacts(direct), true
	}
	return api.HostFacts{}, false
}

// FactsErrorReason turns a dial or RPC error into a concise one-line skip
// reason for dry-run tables.
func FactsErrorReason(err error) string {
	return factsErrorReasonForHost("", err)
}

func factsErrorReasonForHost(hostName string, err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("timed out (>%s)", DefaultFactsDeadline)
	}
	var ue *UserError
	if errors.As(err, &ue) {
		switch ue.Code {
		case "host_stopped":
			return "stopped"
		case "helper_missing":
			return "helper not installed"
		case "helper_outdated":
			if info, ok := ParseHelperOutdated(err); ok && info.Host != "" {
				hostName = info.Host
			}
			if hostName != "" {
				return fmt.Sprintf("helper out of date (host upgrade %s)", ShellQuote(hostName))
			}
			return "helper out of date (host upgrade)"
		case "unreachable":
			return "offline"
		default:
			return CleanLine(ue.Msg)
		}
	}
	return CleanLine(err.Error())
}
