package supply

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompareVersionsAndMatchRule(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"51.1", "51.2", -1, true},
		{"51.2", "51.2", 0, true},
		{"52.0", "51.2", 1, true},
		{"6.18.9", "6.18.10", -1, true},
		{"6.18.10", "6.18.10", 0, true},
		{"6.18.62", "6.18.10", 1, true},
		{"51", "51.0", 0, true},
		{"51.0", "51.0.1", -1, true},
		{"release-20261102.0", "release-20261123.1", -1, true},
		{"release-20261123.1", "20261123.1", 0, true},
		{"0.6.0-1a2b3c4d", "0.6.1", -1, true},
		{"0.6.0-1a2b3c4d", "0.6.0", 0, true},
		{"v1.16.1", "1.17.0", -1, true},
		{"v1.18.0", "1.17.0", 1, true},
		{"dev", "0.6.0", 0, false},
		{"", "51.2", 0, false},
	}
	for _, tc := range cases {
		got, ok := CompareVersions(tc.a, tc.b)
		if ok != tc.ok || got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}

	adv := Advisory{
		ID:       "GHSA-f47p-p25q-83rh",
		Kind:     KindVMM,
		Name:     "cloud-hypervisor",
		Before:   "51.2",
		Severity: "high",
	}
	if !MatchAdvisory(KindVMM, "cloud-hypervisor", "51.1", adv) {
		t.Fatal("cloud-hypervisor 51.1 should match GHSA-f47p-p25q-83rh")
	}
	if !MatchAdvisory(KindVMM, "chv", "v51.1", adv) {
		t.Fatal("driver alias chv v51.1 should match cloud-hypervisor advisory")
	}
	if MatchAdvisory(KindVMM, "cloud-hypervisor", "51.2", adv) {
		t.Fatal("51.2 is fixed and must not match")
	}
	if MatchAdvisory(KindVMM, "firecracker", "51.1", adv) {
		t.Fatal("different VMM name must not match")
	}
	fcAdv := Advisory{ID: "CVE-2026-122192", Kind: KindVMM, Name: "firecracker", Before: "1.17.0", Severity: "high"}
	if !MatchAdvisory(KindVMM, "nitro", "1.16.1", fcAdv) {
		t.Fatal("driver alias nitro 1.16.1 should match firecracker advisory")
	}
	if MatchAdvisory(KindVMM, "nitro", "1.18.0", fcAdv) {
		t.Fatal("nitro 1.18.0 is fixed and must not match firecracker advisory")
	}
	if MatchAdvisory(KindKernel, "cloud-hypervisor", "51.1", adv) {
		t.Fatal("different kind must not match")
	}

	gvisorAdv := Advisory{ID: "GHSA-gvisor-test", Kind: KindGVisor, Name: "runsc", Before: "release-20261123.1", Severity: "high"}
	if !MatchAdvisory(KindGVisor, "gvisor", "release-20261102.0", gvisorAdv) {
		t.Fatal("dated runsc release-20261102.0 should match gvisor advisory")
	}
	if MatchAdvisory(KindGVisor, "runsc", "release-20261123.1", gvisorAdv) {
		t.Fatal("release-20261123.1 is fixed and must not match")
	}

	termAdv := Advisory{ID: "GHSA-vt-test", Kind: KindTerminal, Name: TerminalLibraryName(), Before: "0.6.1", Severity: "high"}
	if !MatchAdvisory(KindTerminal, TerminalLibraryName(), "0.6.0-1a2b3c4d", termAdv) {
		t.Fatal("helper version with suffix 0.6.0-1a2b3c4d should match terminal advisory")
	}
	if MatchAdvisory(KindTerminal, TerminalLibraryName(), "0.6.1-deadbeef", termAdv) {
		t.Fatal("0.6.1-deadbeef is fixed and must not match")
	}
	if MatchAdvisory(KindTerminal, TerminalLibraryName(), "dev", termAdv) {
		t.Fatal("unversioned dev build must not match")
	}
}

func TestParseAndMatchXTVersion(t *testing.T) {
	cases := []struct {
		reply   string
		name    string
		version string
		ok      bool
	}{
		{"\x1bP>|ghostty 1.0.0\x1b\\\x1b[?62c", "ghostty", "1.0.0", true},
		{"ghostty 1.3.1", "ghostty", "1.3.1", true},
		{"kitty(0.35.2)", "kitty", "0.35.2", true},
		{"WezTerm 20240203.110809-5046fc22", "wezterm", "20240203.110809", true},
		{"123 1.0.0", "", "", false},
		{"ghostty", "", "", false},
		{"", "", "", false},
	}
	for _, tc := range cases {
		n, v, ok := ParseXTVersion(tc.reply)
		if ok != tc.ok || n != tc.name || v != tc.version {
			t.Errorf("ParseXTVersion(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.reply, n, v, ok, tc.name, tc.version, tc.ok)
		}
	}

	name, ver, matches := MatchXTVersion("\x1bP>|ghostty 1.0.0\x1b\\", DefaultAdvisories())
	if name != "ghostty" || ver != "1.0.0" || len(matches) != 1 || matches[0].ID != "CVE-2024-56803" {
		t.Fatalf("MatchXTVersion(ghostty 1.0.0) = (%q, %q, %+v), want CVE-2024-56803", name, ver, matches)
	}
	_, _, safe := MatchXTVersion("\x1bP>|ghostty 1.0.1\x1b\\", DefaultAdvisories())
	if len(safe) != 0 {
		t.Fatalf("MatchXTVersion(ghostty 1.0.1) = %+v, want empty", safe)
	}
}

func TestValidateAdvisory(t *testing.T) {
	for _, adv := range DefaultAdvisories() {
		if err := ValidateAdvisory(adv); err != nil {
			t.Fatalf("DefaultAdvisories entry %s invalid: %v", adv.ID, err)
		}
	}
	badCases := []Advisory{
		{Kind: KindVMM, Name: "cloud-hypervisor", Before: "51.2", Severity: "high"},
		{ID: "GHSA-1", Kind: "bogus", Name: "cloud-hypervisor", Before: "51.2", Severity: "high"},
		{ID: "GHSA-2", Kind: KindVMM, Before: "51.2", Severity: "high"},
		{ID: "GHSA-3", Kind: KindVMM, Name: "cloud-hypervisor", Before: "not-a-ver", Severity: "high"},
		{ID: "GHSA-4", Kind: KindVMM, Name: "cloud-hypervisor", Before: "51.2", Severity: "medium", CVSS: 8.9},
		{ID: "GHSA-5", Kind: KindVMM, Name: "cloud-hypervisor", Before: "51.2", Severity: "high", Published: "14-05-2026"},
		{ID: "GHSA-6", Kind: KindVMM, Name: "cloud-hypervisor", Before: "51.2", Severity: "high", URL: "http://example.com/adv"},
	}
	for _, tc := range badCases {
		if err := ValidateAdvisory(tc); err == nil || !strings.Contains(err.Error(), "Try:") {
			t.Errorf("ValidateAdvisory(%+v) = %v, want error with Try:", tc, err)
		}
	}
}

func TestCheckManifestAdvisoriesAndReleaseGate(t *testing.T) {
	// Place 1 (spec 20.9): release fails when its own manifest runtime matches its advisory list.
	fixture := ReleaseManifest{
		Release: "0.6.0",
		Runtime: "2026.11.0",
		Items: []Item{{
			Kind:    KindVMM,
			Name:    "cloud-hypervisor",
			Version: "51.1",
			Arch:    "amd64",
			Asset:   "cloud-hypervisor-51.1-linux-amd64",
			SHA256:  testSHA([]byte("old-chv")),
			Size:    int64(len("old-chv")),
			URL:     "https://github.com/example/project/releases/download/v0.6.0/cloud-hypervisor-51.1-linux-amd64",
		}},
		Advisories: []Advisory{{
			ID:        "GHSA-f47p-p25q-83rh",
			Kind:      KindVMM,
			Name:      "cloud-hypervisor",
			Before:    "51.2",
			Severity:  "high",
			CVSS:      8.9,
			Published: "2026-05-14",
			URL:       "https://github.com/cloud-hypervisor/cloud-hypervisor/security/advisories/GHSA-f47p-p25q-83rh",
		}},
	}
	err := CheckManifestAdvisories(fixture)
	want := "release: cloud-hypervisor 51.1 matches GHSA-f47p-p25q-83rh. Try: bump the pin in guest/supply.lock"
	if err == nil || err.Error() != want {
		t.Fatalf("CheckManifestAdvisories = %v, want %q", err, want)
	}

	// VerifyReleaseManifest also enforces CheckManifestAdvisories on disk.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cloud-hypervisor-51.1-linux-amd64"), []byte("old-chv"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReleaseManifest(fixture, dir); err == nil || err.Error() != want {
		t.Fatalf("VerifyReleaseManifest = %v, want %q", err, want)
	}

	// BuildReleaseManifest populates Released and DefaultAdvisories.
	kBytes := bytes.Repeat([]byte("K"), 128)
	cBytes := []byte("CONFIG_PVH=y\n")
	vmmBytes := []byte("chv-55")
	tPath := filepath.Join(dir, ToolsAssetName("amd64"))
	if err := os.WriteFile(filepath.Join(dir, "vmlinux-amd64"), kBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config-amd64"), cBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cloud-hypervisor-55.0-linux-amd64"), vmmBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tPath, bytes.Repeat([]byte("T"), 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	vi, err := AppendRawVerity(tPath)
	if err != nil {
		t.Fatal(err)
	}
	rawMeta, _ := json.Marshal(vi)
	if err := os.WriteFile(tPath+".json", rawMeta, 0o600); err != nil {
		t.Fatal(err)
	}
	lock := Lock{
		Version: 1,
		Pins: []Pin{
			{Name: "kata-kernel", Repo: "kata-containers/kata-containers", Ref: "4.4.0", Commit: strings.Repeat("a", 40), Watch: "github", Tag: "{version}"},
			{Name: "cloud-hypervisor", Repo: "cloud-hypervisor/cloud-hypervisor", Ref: "v55.0", Commit: strings.Repeat("b", 40), Watch: "github", Tag: "v{version}"},
			{Name: "erofs-utils", Repo: "erofs/erofs-utils", Ref: "v1.9.4", Commit: strings.Repeat("d", 40), Watch: "github", Tag: "v{version}"},
		},
		Builder: BuilderSpec{Image: "docker.io/library/debian@sha256:" + strings.Repeat("e", 64)},
		ErofsUtils: ErofsUtilsSpec{
			Version: "1.9.4", Licence: "MIT",
			URL: "https://example.invalid/erofs-utils-1.9.4.tar.gz", SHA256: strings.Repeat("f", 64), Size: 100,
		},
		Kernel: KernelSpec{
			Source: "kata-containers", KataVersion: "4.4.0", Version: "6.18.62", Licence: "GPL-2.0-only",
			Released: "2026-11-18", ArchiveMember: "./vmlinux", ConfigMember: "./config",
			SourceTarball: AssetPin{URL: "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.62.tar.xz", SHA256: testSHA([]byte("src")), Size: 3},
			AMD64: KernelArch{
				URL: "https://example.invalid/kata.tar.zst", ArchiveSHA256: strings.Repeat("1", 64), ArchiveSize: 10,
				SHA256: testSHA(kBytes), Size: int64(len(kBytes)), ConfigSHA256: testSHA(cBytes), ConfigSize: int64(len(cBytes)),
			},
			ARM64: KernelArch{
				URL: "https://example.invalid/kata-arm.tar.zst", ArchiveSHA256: strings.Repeat("2", 64), ArchiveSize: 10,
				SHA256: testSHA(kBytes), Size: int64(len(kBytes)), ConfigSHA256: testSHA(cBytes), ConfigSize: int64(len(cBytes)),
			},
		},
		VMMs: []VMMSpec{{
			Name: "cloud-hypervisor", Version: "55.0", Licence: "Apache-2.0", HostKernel: ">=6.8",
			Released: "2026-11-19", EOL: "2027-02-11",
			AMD64:  AssetPin{URL: "https://example.invalid/chv", SHA256: testSHA(vmmBytes), Size: int64(len(vmmBytes))},
			ARM64:  AssetPin{URL: "https://example.invalid/chv-arm", SHA256: testSHA(vmmBytes), Size: int64(len(vmmBytes))},
			Source: AssetPin{URL: "https://example.invalid/src.tar.xz", SHA256: testSHA([]byte("s")), Size: 1},
		}},
	}
	m, err := BuildReleaseManifest(BuildManifestOptions{
		Lock:       lock,
		Release:    "0.6.0",
		Runtime:    "2026.11.0",
		BaseURL:    "https://github.com/example/project/releases/download/v0.6.0",
		AssetDir:   dir,
		Arches:     []string{"amd64"},
		RequireVMM: true,
	})
	if err != nil {
		t.Fatalf("BuildReleaseManifest: %v", err)
	}
	if len(m.Advisories) == 0 {
		t.Fatal("BuildReleaseManifest left Advisories empty")
	}
	var gotVMM, gotKernel bool
	for _, it := range m.Items {
		if it.Kind == KindVMM && it.Name == "cloud-hypervisor" {
			gotVMM = true
			if it.Released != "2026-11-19" || it.EOL != "2027-02-11" {
				t.Errorf("VMM item dates = released:%q eol:%q, want 2026-11-19 / 2027-02-11", it.Released, it.EOL)
			}
		}
		if it.Kind == KindKernel && it.Name == "guest" {
			gotKernel = true
			if it.Released != "2026-11-18" {
				t.Errorf("kernel item released = %q, want 2026-11-18", it.Released)
			}
		}
	}
	if !gotVMM || !gotKernel {
		t.Fatalf("missing expected items in manifest: gotVMM=%v gotKernel=%v", gotVMM, gotKernel)
	}
}

func TestDefaultRuntimePinsMatchSupplyLock(t *testing.T) {
	lock, err := LoadLock(filepath.Join("..", "..", "guest", "supply.lock"))
	if err != nil {
		t.Fatalf("LoadLock: %v", err)
	}
	if err := CheckLockAdvisories(lock, DefaultAdvisories()); err != nil {
		t.Fatalf("current guest/supply.lock matched an advisory: %v", err)
	}
	badLock := lock
	badLock.VMMs = append([]VMMSpec(nil), lock.VMMs...)
	badLock.VMMs[0].Version = "51.1"
	if err := CheckLockAdvisories(badLock, DefaultAdvisories()); err == nil || !strings.Contains(err.Error(), "GHSA-f47p-p25q-83rh") {
		t.Fatalf("CheckLockAdvisories(51.1) = %v, want GHSA-f47p-p25q-83rh", err)
	}

	pins, err := DefaultRuntimePins()
	if err != nil {
		t.Fatalf("DefaultRuntimePins: %v", err)
	}
	byName := map[string]RuntimePinAge{}
	for _, p := range pins {
		byName[p.Name] = p
	}
	// Mutating the returned slice must not corrupt cached defaults.
	if len(pins) > 0 {
		pins[0].Version = "mutated"
		fresh, ferr := DefaultRuntimePins()
		if ferr != nil {
			t.Fatalf("DefaultRuntimePins second call: %v", ferr)
		}
		if len(fresh) != len(pins) || fresh[0].Version == "mutated" {
			t.Fatalf("DefaultRuntimePins returned aliased slice: %+v", fresh[0])
		}
	}
	for _, v := range lock.VMMs {
		got, ok := byName[v.Name]
		if !ok {
			t.Fatalf("DefaultRuntimePins missing VMM %q", v.Name)
		}
		if got.Version != v.Version || got.Released != v.ReleasedString() || got.EOL != v.EOLString() {
			t.Errorf("DefaultRuntimePins[%s] = %+v, want version=%s released=%s eol=%s",
				v.Name, got, v.Version, v.ReleasedString(), v.EOLString())
		}
	}
	gotKernel, ok := byName["guest"]
	if !ok || gotKernel.Version != lock.Kernel.Version || gotKernel.Released != lock.Kernel.ReleasedString() || gotKernel.Released == "" {
		t.Fatalf("DefaultRuntimePins[guest] = %+v (ok=%v), want version=%s released=%s",
			gotKernel, ok, lock.Kernel.Version, lock.Kernel.ReleasedString())
	}
	for _, p := range lock.Pins {
		if p.Name == KindGVisor {
			got, ok := byName["runsc"]
			if !ok || got.Version != p.Ref {
				t.Errorf("DefaultRuntimePins[runsc] = %+v, want version %s", got, p.Ref)
			}
		}
	}
}

func TestKernelVersionFromRuntime(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"chv-v55.0-k6.18.62", "6.18.62"},
		{"chv55.0-fc1.18.0-k6.18.62-gv20261123.1", "6.18.62"},
		{"/srv/user/.local/share/app/artefacts/runtime/chv-v55.0-k6.18.62/vmlinux", "6.18.62"},
		{"/srv/my-kid/.local/share/app/artefacts/runtime/chv-v55.0-k6.18.62/vmlinux", "6.18.62"},
		{"/srv/u1/.local/share/app/artefacts/sha256/011100a36d401b7eff9c4ab132bd570c9a4f9bd7a70550d32b0aaa6cb1455027", ""},
		{"no-kernel-here", ""},
	}
	for _, tc := range cases {
		if got := KernelVersionFromRuntime(tc.in); got != tc.want {
			t.Errorf("KernelVersionFromRuntime(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFormatPinAge(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	detail, eolPast, ok := FormatPinAge(RuntimePinAge{
		Kind:     KindVMM,
		Name:     "cloud-hypervisor",
		Version:  "54.0",
		Released: "2026-10-14",
		EOL:      "2027-01-06",
	}, now)
	want := "cloud-hypervisor 54.0: 27 days old, fixes until 2027-01-06"
	if !ok || eolPast || detail != want {
		t.Fatalf("FormatPinAge = (%q, %v, %v), want (%q, false, true)", detail, eolPast, ok, want)
	}

	detail1, _, ok1 := FormatPinAge(RuntimePinAge{
		Kind:     KindGVisor,
		Name:     "runsc",
		Version:  "release-20261109.0",
		Released: "2026-11-09",
	}, now)
	if !ok1 || detail1 != "runsc release-20261109.0: 1 day old" {
		t.Fatalf("FormatPinAge 1 day = (%q, %v)", detail1, ok1)
	}

	pastDetail, past, okPast := FormatPinAge(RuntimePinAge{
		Kind:     KindVMM,
		Name:     "cloud-hypervisor",
		Version:  "54.0",
		Released: "2026-10-14",
		EOL:      "2026-11-01",
	}, now)
	if !okPast || !past || !strings.Contains(pastDetail, "past end of support (2026-11-01)") {
		t.Fatalf("FormatPinAge past EOL = (%q, %v, %v)", pastDetail, past, okPast)
	}
}
