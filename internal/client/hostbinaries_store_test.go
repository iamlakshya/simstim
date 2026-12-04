package client

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client/hostbinaries"
	"github.com/iamlakshya/simstim/internal/version"
)

func writeCachedHelperForStore(t *testing.T, cacheDir string, body []byte) {
	t.Helper()
	dir := filepath.Join(cacheDir, "helpers", version.Version)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "host-linux-amd64"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	manifest := hex.EncodeToString(sum[:]) + "  host-linux-amd64\n"
	if err := os.WriteFile(filepath.Join(dir, ".complete"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStoreHostBinariesIsolation(t *testing.T) {
	cache1 := t.TempDir()
	cache2 := t.TempDir()
	cacheEmpty := t.TempDir()
	writeCachedHelperForStore(t, cache1, []byte("helper-binary-store-one"))
	writeCachedHelperForStore(t, cache2, []byte("helper-binary-store-two"))

	s1 := NewStore(Roots{CacheDir: cache1, HostBinaries: hostbinaries.NewStore(embed.FS{})})
	s2 := NewStore(Roots{CacheDir: cache2, HostBinaries: hostbinaries.NewStore(embed.FS{})})
	sEmpty := NewStore(Roots{CacheDir: cacheEmpty, HostBinaries: hostbinaries.NewStore(embed.FS{})})

	if err := EnsureHelpers(WithStore(context.Background(), s1)); err != nil {
		t.Fatalf("EnsureHelpers(s1): %v", err)
	}
	if err := EnsureHelpers(WithStore(context.Background(), s2)); err != nil {
		t.Fatalf("EnsureHelpers(s2): %v", err)
	}

	b1, ok1 := s1.HostBinaries().For("linux", "amd64")
	b2, ok2 := s2.HostBinaries().For("linux", "amd64")
	if !ok1 || string(b1) != "helper-binary-store-one" {
		t.Fatalf("s1 helper = (%q, %v), want helper-binary-store-one", b1, ok1)
	}
	if !ok2 || string(b2) != "helper-binary-store-two" {
		t.Fatalf("s2 helper = (%q, %v), want helper-binary-store-two", b2, ok2)
	}
	if _, ok := sEmpty.HostBinaries().For("linux", "amd64"); ok {
		t.Fatal("sEmpty observed cached helpers from s1/s2")
	}

	v1 := s1.HelperVersion()
	v2 := s2.HelperVersion()
	vEmpty := sEmpty.HelperVersion()
	if v1 == v2 || v1 == vEmpty || v2 == vEmpty {
		t.Fatalf("HelperVersion did not isolate stores: s1=%q s2=%q empty=%q", v1, v2, vEmpty)
	}
	d1 := s1.HostBinaries().Digests()
	d2 := s2.HostBinaries().Digests()
	if len(d1) != 1 || len(d2) != 1 || d1[0].SHA256 == d2[0].SHA256 {
		t.Fatalf("Digests did not isolate stores: d1=%+v d2=%+v", d1, d2)
	}

	// Cancelled EnsureHelpers must return context.Canceled instead of fetch_failed.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	sCancel := NewStore(Roots{
		CacheDir:     t.TempDir(),
		HostBinaries: hostbinaries.NewStore(embed.FS{}),
		LookupEnv: func(k string) (string, bool) {
			if k == brand.Env("RELEASES_URL") {
				return "https://example.invalid/releases", true
			}
			return "", false
		},
	})
	if err := EnsureHelpers(WithStore(cctx, sCancel)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled EnsureHelpers = %v, want context.Canceled", err)
	}
}
