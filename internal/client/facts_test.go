package client

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func TestFetchFactsMixedCachedAndLiveNoConcurrentMapWrite(t *testing.T) {
	ctx := WithStore(context.Background(), NewStore(Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  t.TempDir(),
		StateDir:  t.TempDir(),
	}))
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	origNow := factsNow
	factsNow = func() time.Time { return now }
	t.Cleanup(func() { factsNow = origNow })

	origDial := dialFactsHost
	dialFactsHost = func(_ context.Context, h Host) (api.HostFacts, time.Duration, bool, error) {
		return api.HostFacts{At: now, OS: "linux", Arch: "amd64", CPUs: 4, Room: 2 << 30}, 5 * time.Millisecond, false, nil
	}
	t.Cleanup(func() { dialFactsHost = origDial })

	const n = 40
	var hosts []Host
	// Interleave live (uncached) and cached hosts so live goroutines race with
	// the main loop's cached-host inserts.
	for i := range n {
		liveName := fmt.Sprintf("live-%02d", i)
		cachedName := fmt.Sprintf("cached-%02d", i)
		hosts = append(hosts, Host{Name: liveName}, Host{Name: cachedName})
		UpdateCachedFacts(ctx, cachedName, api.HostFacts{At: now, OS: "linux", Arch: "amd64", CPUs: 2, Room: 1 << 30}, 3*time.Millisecond, true)
	}

	got := FetchFacts(ctx, hosts, time.Second)
	if len(got) != 2*n {
		t.Fatalf("FetchFacts returned %d entries, want %d", len(got), 2*n)
	}
	for i := range n {
		if !got[fmt.Sprintf("cached-%02d", i)].Cached {
			t.Errorf("cached-%02d was not served from cache", i)
		}
		if !got[fmt.Sprintf("live-%02d", i)].Awake {
			t.Errorf("live-%02d was not marked awake", i)
		}
	}
}

func TestFetchFactsUsesStoreFromContext(t *testing.T) {
	defaultCache := t.TempDir()
	customCache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", defaultCache)

	st := NewStore(Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  customCache,
		StateDir:  t.TempDir(),
	})
	ctx := WithStore(context.Background(), st)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	origNow := factsNow
	factsNow = func() time.Time { return now }
	t.Cleanup(func() { factsNow = origNow })

	UpdateCachedFacts(ctx, "box", api.HostFacts{At: now, CPUs: 8}, 2*time.Millisecond, true)
	if _, err := os.Stat(filepath.Join(customCache, "facts.json")); err != nil {
		t.Fatalf("facts.json not written to custom store cache: %v", err)
	}
	if _, err := os.Stat(filepath.Join(CacheDir(), "facts.json")); !os.IsNotExist(err) {
		t.Fatalf("facts.json leaked into global CacheDir: err=%v", err)
	}
}

func TestFallbackHostFactsPropagatesRequiredProbeErrors(t *testing.T) {
	// 1. Failing CapProbe must fail fallbackHostFacts instead of returning an unverified wall floor.
	connCapErr := dialStubBridgeConn(t, "cap-err", []string{"sandbox"}, func(req proto.Request) (any, *proto.Error) {
		switch req.Op {
		case api.OpDoctor:
			return HostInfo{OS: "linux", Arch: "amd64", CPUs: 4, MemTotal: 8 << 30, MemoryMax: 6 << 30}, nil
		case api.OpSandboxProbe:
			return nil, &proto.Error{Code: "failed", Message: "probe exploded"}
		case api.OpLs:
			return []Session{}, nil
		default:
			return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
		}
	})
	connCapErr.Host.WallFloor = api.LevelMicroVM
	if _, _, _, err := fallbackHostFacts(context.Background(), connCapErr); err == nil || !strings.Contains(err.Error(), "probe host capabilities") {
		t.Fatalf("fallbackHostFacts with failing CapProbe = %v, want probe error", err)
	}

	// 2. Failing Sessions must fail fallbackHostFacts instead of reporting MemReserved=0 / full Room.
	connLsErr := dialStubBridgeConn(t, "ls-err", nil, func(req proto.Request) (any, *proto.Error) {
		switch req.Op {
		case api.OpDoctor:
			return HostInfo{OS: "linux", Arch: "amd64", CPUs: 4, MemTotal: 8 << 30, MemoryMax: 6 << 30}, nil
		case api.OpLs:
			return nil, &proto.Error{Code: "failed", Message: "sessions unavailable"}
		default:
			return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
		}
	})
	if _, _, _, err := fallbackHostFacts(context.Background(), connLsErr); err == nil || !strings.Contains(err.Error(), "list host sessions") {
		t.Fatalf("fallbackHostFacts with failing Sessions = %v, want sessions error", err)
	}

	// 3. Fallback reservation accounting matches host admission: includes microVM
	// VMM overhead (and 1 GiB default when MemoryMax is 0) plus unwalled MemoryCurrent.
	connMem := dialStubBridgeConn(t, "mem-acct", nil, func(req proto.Request) (any, *proto.Error) {
		switch req.Op {
		case api.OpDoctor:
			return HostInfo{OS: "linux", Arch: "amd64", CPUs: 4, MemTotal: 16 << 30, MemoryMax: 8 << 30}, nil
		case api.OpLs:
			return []Session{
				{ID: "abcd2345", Alive: true, State: api.StateWorking, Wall: &api.WallInfo{Level: api.LevelMicroVM}, MemoryMax: 2 << 30},
				{ID: "efgh2345", Alive: true, State: api.StateWorking, MemoryCurrent: 3 << 30},
				{ID: "ijkl2345", Alive: true, State: api.StateWorking, SandboxOf: "abcd2345", Wall: &api.WallInfo{Level: api.LevelMicroVM}, MemoryMax: 2 << 30},
			}, nil
		default:
			return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
		}
	})
	gotFacts, _, _, err := fallbackHostFacts(context.Background(), connMem)
	if err != nil {
		t.Fatalf("fallbackHostFacts(mem-acct): %v", err)
	}
	wantReserved := sandbox.MicroVMUnitMemoryMax(2<<30) + (3 << 30)
	if gotFacts.Sandboxes != 1 || gotFacts.MemReserved != wantReserved || gotFacts.Room != (8<<30)-wantReserved {
		t.Fatalf("fallbackHostFacts = (sandboxes=%d reserved=%d room=%d), want (1, %d, %d)",
			gotFacts.Sandboxes, gotFacts.MemReserved, gotFacts.Room, wantReserved, (8<<30)-wantReserved)
	}
}

func TestSaveFactsCacheUpdatesEnforcesSizeCapAndPreservesValidFile(t *testing.T) {
	origMax := maxFactsCacheBytes
	maxFactsCacheBytes = 600
	t.Cleanup(func() { maxFactsCacheBytes = origMax })

	cacheDir := t.TempDir()
	ctx := WithStore(context.Background(), NewStore(Roots{
		ConfigDir: t.TempDir(),
		CacheDir:  cacheDir,
		StateDir:  t.TempDir(),
	}))
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	origNow := factsNow
	t.Cleanup(func() { factsNow = origNow })

	factsNow = func() time.Time { return t0 }
	UpdateCachedFacts(ctx, "old-host", api.HostFacts{At: t0, CPUs: 2}, 2*time.Millisecond, true)
	factsNow = func() time.Time { return t0.Add(time.Minute) }
	UpdateCachedFacts(ctx, "new-host", api.HostFacts{At: t0.Add(time.Minute), CPUs: 4}, 3*time.Millisecond, true)

	// Old entry should be pruned so the file stays within maxFactsCacheBytes.
	got := loadFactsCache(ctx)
	if _, ok := got["new-host"]; !ok {
		t.Fatalf("expected new-host in facts cache after pruning, got %+v", got)
	}
	if fi, err := os.Stat(filepath.Join(cacheDir, "facts.json")); err != nil || fi.Size() > maxFactsCacheBytes {
		t.Fatalf("facts.json stat = (%v, %v), want size <= %d", fi, err, maxFactsCacheBytes)
	}

	// An update that alone exceeds maxFactsCacheBytes must NOT overwrite the existing valid file.
	hugeImages := make([]string, 30)
	for i := range hugeImages {
		hugeImages[i] = strings.Repeat("a", 40)
	}
	UpdateCachedFacts(ctx, "giant", api.HostFacts{At: t0.Add(2 * time.Minute), Images: hugeImages}, 1*time.Millisecond, true)
	after := loadFactsCache(ctx)
	if _, ok := after["new-host"]; !ok {
		t.Fatalf("oversized update destroyed previous valid facts cache: %+v", after)
	}
	if _, ok := after["giant"]; ok {
		t.Fatalf("oversized giant entry should not have been published: %+v", after)
	}

	// Binary-search eviction bounds marshal passes to O(log N) when many hosts are evicted,
	// and fails oversized protected updates in 2 passes instead of N+1.
	maxFactsCacheBytes = 4096
	many := map[string]CachedHostFacts{}
	for i := range 64 {
		many[fmt.Sprintf("h-%02d", i)] = CachedHostFacts{
			At:    t0.Add(time.Duration(i) * time.Second),
			Facts: api.HostFacts{At: t0.Add(time.Duration(i) * time.Second), CPUs: 4},
		}
	}
	keep := map[string]CachedHostFacts{
		"keep-host": {At: t0.Add(time.Hour), Facts: api.HostFacts{At: t0.Add(time.Hour), CPUs: 8}},
	}
	many["keep-host"] = keep["keep-host"]
	encodes := 0
	b, ok := marshalBoundedFactsCacheWith(many, keep, func(m map[string]CachedHostFacts) ([]byte, error) {
		encodes++
		return encodeFactsCacheDoc(m)
	})
	if !ok || int64(len(b)) > maxFactsCacheBytes {
		t.Fatalf("binary-search eviction failed: ok=%v len=%d cap=%d", ok, len(b), maxFactsCacheBytes)
	}
	if encodes > 10 {
		t.Fatalf("binary-search eviction ran %d marshals for 64 hosts, want <= 10", encodes)
	}
	var decoded factsCacheDoc
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal evicted cache: %v", err)
	}
	if _, ok := decoded.Hosts["keep-host"]; !ok {
		t.Fatal("protected keep-host was evicted")
	}
	if _, ok := decoded.Hosts["h-00"]; ok {
		t.Fatal("oldest evictable host h-00 was not evicted")
	}
	if _, ok := decoded.Hosts["h-63"]; !ok {
		t.Fatal("newest evictable host h-63 was evicted")
	}

	// Oversized protected update must fail in 2 passes without marshaling every subset.
	oversizedKeep := map[string]CachedHostFacts{
		"huge": {At: t0.Add(time.Hour), Facts: api.HostFacts{Images: []string{strings.Repeat("z", 5000)}}},
	}
	many["huge"] = oversizedKeep["huge"]
	encodes = 0
	if _, ok := marshalBoundedFactsCacheWith(many, oversizedKeep, func(m map[string]CachedHostFacts) ([]byte, error) {
		encodes++
		return encodeFactsCacheDoc(m)
	}); ok || encodes != 2 {
		t.Fatalf("oversized keep eviction = (ok=%v, encodes=%d), want (false, 2)", ok, encodes)
	}
}
