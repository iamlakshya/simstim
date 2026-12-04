package client

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestHealthCacheAndSummary(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", filepath.Join(t.TempDir(), "cache"))
	UpdateCachedHostDrain("box", api.DrainResult{Draining: true, Reason: "reboot"})
	cache := LoadHealthCache()
	if cache["box"].Draining != "reboot" {
		t.Fatalf("cached drain = %+v", cache["box"])
	}
	if sum := FormatHealthSummary(cache["box"].Health); !strings.Contains(sum, "draining (reboot)") {
		t.Fatalf("FormatHealthSummary = %q", sum)
	}
	UpdateCachedHostDrain("box", api.DrainResult{Draining: false})
	cache = LoadHealthCache()
	if cache["box"].Draining != "" || len(cache["box"].Health) != 0 {
		t.Fatalf("after undrain cache = %+v", cache["box"])
	}

	const n = 20
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			SaveHostHealth(fmt.Sprintf("host-%02d", i), &api.DrainResult{Draining: true, Reason: "maint"}, nil)
		}(i)
	}
	wg.Wait()
	cache = LoadHealthCache()
	for i := range n {
		name := fmt.Sprintf("host-%02d", i)
		if cache[name].Draining != "maint" {
			t.Fatalf("concurrent SaveHostHealth lost %s: %+v", name, cache[name])
		}
	}
}

func TestHealthCacheRecoversFromCorruptOrOversizedCache(t *testing.T) {
	cacheDir := filepath.Join(t.TempDir(), "cache")
	st := NewStore(Roots{CacheDir: cacheDir})
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := st.healthCachePath()

	// 1. Corrupt JSON heals automatically on the next SaveHostHealth.
	if err := os.WriteFile(p, []byte("{truncated"), 0o600); err != nil {
		t.Fatal(err)
	}
	st.SaveHostHealth("box", &api.DrainResult{Draining: true, Reason: "upgrade"}, nil)
	if got := st.LoadHealthCache()["box"]; got.Draining != "upgrade" {
		t.Fatalf("after corrupt JSON recovery: got %+v, want Draining=upgrade", got)
	}

	// 2. Oversized file heals automatically on the next UpdateCachedHostDrain.
	if err := os.WriteFile(p, make([]byte, healthCacheMaxBytes+16), 0o600); err != nil {
		t.Fatal(err)
	}
	st.UpdateCachedHostDrain("box", api.DrainResult{Draining: true, Reason: "reboot"})
	if got := st.LoadHealthCache()["box"]; got.Draining != "reboot" {
		t.Fatalf("after oversized recovery: got %+v, want Draining=reboot", got)
	}

	// 3. A non-regular path (directory) is NOT treated as corrupt JSON and returns an error.
	dirCache := filepath.Join(t.TempDir(), "dir-cache")
	stDir := NewStore(Roots{CacheDir: dirCache})
	if err := os.MkdirAll(stDir.healthCachePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := stDir.updateHealthCache(func(cache map[string]CachedHostHealth) {
		cache["box"] = CachedHostHealth{Draining: "nope"}
	}); err == nil {
		t.Fatal("expected error when health.json path is a directory")
	}
}
