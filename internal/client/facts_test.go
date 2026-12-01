package client

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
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
