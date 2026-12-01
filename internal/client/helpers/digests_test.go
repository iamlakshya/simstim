package helpers

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestDigestsFromEmbedded(t *testing.T) {
	if !Embedded() {
		t.Skip("this build has no embedded helpers")
	}
	digests := Digests()
	if len(digests) == 0 {
		t.Fatal("Digests() is empty with embedded helpers")
	}
	for _, d := range digests {
		raw, ok := For(d.OS, d.Arch)
		if !ok {
			t.Fatalf("For(%q, %q) = false, want true", d.OS, d.Arch)
		}
		want := sha256Hex(raw)
		if d.SHA256 != want {
			t.Fatalf("Digests()[%s/%s] = %s, want %s", d.OS, d.Arch, d.SHA256, want)
		}
		got, ok := DigestFor(d.OS, d.Arch)
		if !ok || got != want {
			t.Fatalf("DigestFor(%q, %q) = (%q, %v), want (%q, true)", d.OS, d.Arch, got, ok, want)
		}
	}
}

func TestLoadCachedAndDigestsFromCache(t *testing.T) {
	resetFetched(t)

	if got := Digests(); len(got) != 0 {
		t.Fatalf("Digests() with no helpers = %+v, want empty", got)
	}
	if _, ok := DigestFor("linux", "amd64"); ok {
		t.Fatal("DigestFor with no helpers = true, want false")
	}

	cacheDir := t.TempDir()
	const ver = "0.9.0-test"
	if LoadCached(ver, cacheDir) {
		t.Fatal("LoadCached on empty cache = true, want false")
	}

	helperDir := filepath.Join(cacheDir, "helpers", ver)
	if err := os.MkdirAll(helperDir, 0o700); err != nil {
		t.Fatal(err)
	}
	amd64Bytes := []byte("fake-host-linux-amd64")
	arm64Bytes := []byte("fake-host-linux-arm64")
	// An incomplete cache (missing .complete marker) must be rejected.
	if err := os.WriteFile(filepath.Join(helperDir, "host-linux-amd64"), amd64Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if LoadCached(ver, cacheDir) {
		t.Fatal("LoadCached accepted incomplete cache without completion marker")
	}
	if err := cacheHelpers(helperDir, map[string][]byte{
		"host-linux-amd64": amd64Bytes,
		"host-linux-arm64": arm64Bytes,
		"vt-linux-amd64":   []byte("fake-vt"),
	}); err != nil {
		t.Fatalf("cacheHelpers: %v", err)
	}

	if !LoadCached(ver, cacheDir) {
		t.Fatal("LoadCached = false, want true")
	}
	// Mutating bytes returned by For/VT must not corrupt cached helpers or digests.
	rawAMD64, ok := For("linux", "amd64")
	if !ok {
		t.Fatal("For(linux, amd64) = false, want true")
	}
	rawAMD64[0] ^= 0xff
	if again, ok := For("linux", "amd64"); !ok || string(again) != string(amd64Bytes) {
		t.Fatalf("mutating For() slice corrupted cache: got %q, want %q", again, amd64Bytes)
	}
	digests := Digests()
	if len(digests) != 2 {
		t.Fatalf("Digests() = %+v, want 2 host helpers", digests)
	}
	wantAMD64 := sha256Hex(amd64Bytes)
	wantARM64 := sha256Hex(arm64Bytes)
	if digests[0] != (HelperDigest{OS: "linux", Arch: "amd64", SHA256: wantAMD64}) {
		t.Fatalf("digests[0] = %+v, want linux/amd64 %s", digests[0], wantAMD64)
	}
	if digests[1] != (HelperDigest{OS: "linux", Arch: "arm64", SHA256: wantARM64}) {
		t.Fatalf("digests[1] = %+v, want linux/arm64 %s", digests[1], wantARM64)
	}
	if got, ok := DigestFor("linux", "amd64"); !ok || got != wantAMD64 {
		t.Fatalf("DigestFor(linux, amd64) = (%q, %v), want (%q, true)", got, ok, wantAMD64)
	}
	if _, ok := DigestFor("darwin", "arm64"); ok {
		t.Fatal("DigestFor(darwin, arm64) = true, want false")
	}

	// Cached metadata stays consistent across repeated calls, returns defensive
	// copies of slices, and invalidates when fetched helpers change.
	ver1 := Version()
	if ver1 == "" || Version() != ver1 {
		t.Fatalf("Version() = %q, want stable non-empty hash", ver1)
	}
	digests[0].SHA256 = "mutated"
	if again := Digests(); again[0].SHA256 != wantAMD64 {
		t.Fatalf("mutating Digests() corrupted cached slice: got %q, want %q", again[0].SHA256, wantAMD64)
	}
	plats := Platforms()
	plats[0] = "mutated"
	if again := Platforms(); again[0] == "mutated" {
		t.Fatalf("mutating Platforms() corrupted cached slice: %+v", again)
	}

	fetchMu.Lock()
	setFetchedLocked(map[string][]byte{"host-linux-amd64": []byte("updated-host-amd64")})
	fetchMu.Unlock()
	wantUpdated := sha256Hex([]byte("updated-host-amd64"))
	if got, ok := DigestFor("linux", "amd64"); !ok || got != wantUpdated {
		t.Fatalf("after update DigestFor = (%q, %v), want (%q, true)", got, ok, wantUpdated)
	}
	if ver2 := Version(); ver2 == "" || ver2 == ver1 {
		t.Fatalf("after update Version() = %q, want change from %q", ver2, ver1)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
