package supply

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/supply/launch"
)

// TestFSVerityDigestMatchesOracle verifies FSVerityDigest against outputs from
// `fsverity digest --hash-alg=sha256 --block-size=4096` (fsverity-utils v1.6)
// across empty, sub-block, exact-block, single-level multi-block, and two-level
// Merkle tree inputs (isolation spec 20.5).
func TestFSVerityDigestMatchesOracle(t *testing.T) {
	twoLevels := make([]byte, 600000)
	for i := range twoLevels {
		twoLevels[i] = byte((i*31 + 7) & 0xff)
	}
	oneBlock := make([]byte, 4096)
	for i := range oneBlock {
		oneBlock[i] = byte(i & 0xff)
	}

	cases := []struct {
		name string
		data []byte
		want string
	}{
		{
			name: "empty (0 bytes)",
			data: nil,
			want: "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95",
		},
		{
			name: "hello world (12 bytes)",
			data: []byte("hello world\n"),
			want: "37061ef2ac4c21bec68489b56138c5780306a4ad7fe6676236ecdf2c9027cd92",
		},
		{
			name: "one exact block (4096 bytes)",
			data: oneBlock,
			want: "15a0095100272ab90a2209e97f8a2c54dff6f84d2b29524f95d92fe23b6ef25b",
		},
		{
			name: "three blocks (9900 bytes, 1 Merkle level)",
			data: bytes.Repeat([]byte("runtime-p42"), 900),
			want: "ab99467692fc1e860d9b29b18ef0badec11ac58b1ce393a6fa9b527e9eb229cc",
		},
		{
			name: "147 blocks (600000 bytes, 2 Merkle levels)",
			data: twoLevels,
			want: "9f69867b41b0e15d2bfe5228914ff2fc4cb24166a0b7b3744084c2a63d61438b",
		},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, sz, err := FSVerityDigest(bytes.NewReader(tc.data))
			if err != nil {
				t.Fatalf("FSVerityDigest: %v", err)
			}
			if sz != int64(len(tc.data)) {
				t.Fatalf("size = %d, want %d", sz, len(tc.data))
			}
			if got != tc.want {
				t.Fatalf("digest = %s, want %s", got, tc.want)
			}
			if gotBytes := FSVerityDigestBytes(tc.data); gotBytes != tc.want {
				t.Fatalf("FSVerityDigestBytes = %s, want %s", gotBytes, tc.want)
			}

			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_"))
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			fileDig, fileSz, err := FileFSVerityDigest(p)
			if err != nil {
				t.Fatalf("FileFSVerityDigest: %v", err)
			}
			if fileDig != tc.want || fileSz != int64(len(tc.data)) {
				t.Fatalf("FileFSVerityDigest = (%s, %d), want (%s, %d)", fileDig, fileSz, tc.want, len(tc.data))
			}
		})
	}
}

func TestReleaseManifestIncludesAndVerifiesFSVerity(t *testing.T) {
	dir := t.TempDir()
	kAMD := bytes.Repeat([]byte("K64"), 500)
	cAMD := []byte("CONFIG_PVH=y\n")
	srcTar := []byte("fake-linux-tarball")
	vmmAMD := []byte("fake-chv-amd64")
	remAMD := []byte("fake-ch-remote-amd64")
	vmmSrc := []byte("fake-chv-src")

	writeAsset := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeAsset("vmlinux-amd64", kAMD)
	writeAsset("config-amd64", cAMD)
	writeAsset("linux-6.18.62.tar.xz", srcTar)
	writeAsset("cloud-hypervisor-55.0-linux-amd64", vmmAMD)
	writeAsset("ch-remote-55.0-linux-amd64", remAMD)

	toolsPath := filepath.Join(dir, ToolsAssetName("amd64"))
	writeAsset(ToolsAssetName("amd64"), bytes.Repeat([]byte("Tamd64"), 1000))
	vi, err := AppendRawVerity(toolsPath)
	if err != nil {
		t.Fatal(err)
	}
	metaBytes, _ := json.Marshal(vi)
	writeAsset(ToolsAssetName("amd64")+".json", metaBytes)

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
			Source:        "kata-containers",
			KataVersion:   "4.4.0",
			Version:       "6.18.62",
			Licence:       "GPL-2.0-only",
			ArchiveMember: "./vmlinux",
			ConfigMember:  "./config",
			SourceTarball: AssetPin{URL: "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.62.tar.xz", SHA256: testSHA(srcTar), Size: int64(len(srcTar))},
			AMD64: KernelArch{
				URL: "https://example.invalid/kata-amd64.tar.zst", ArchiveSHA256: strings.Repeat("1", 64), ArchiveSize: 10,
				SHA256: testSHA(kAMD), Size: int64(len(kAMD)), ConfigSHA256: testSHA(cAMD), ConfigSize: int64(len(cAMD)),
			},
			ARM64: KernelArch{
				URL: "https://example.invalid/kata-arm64.tar.zst", ArchiveSHA256: strings.Repeat("2", 64), ArchiveSize: 10,
				SHA256: testSHA(kAMD), Size: int64(len(kAMD)), ConfigSHA256: testSHA(cAMD), ConfigSize: int64(len(cAMD)),
			},
		},
		VMMs: []VMMSpec{{
			Name: "cloud-hypervisor", Version: "55.0", Licence: "Apache-2.0 AND BSD-3-Clause", HostKernel: ">=6.8",
			AMD64:       AssetPin{URL: "https://example.invalid/chv-amd64", SHA256: testSHA(vmmAMD), Size: int64(len(vmmAMD))},
			ARM64:       AssetPin{URL: "https://example.invalid/chv-arm64", SHA256: testSHA(vmmAMD), Size: int64(len(vmmAMD))},
			RemoteAMD64: AssetPin{URL: "https://example.invalid/rem-amd64", SHA256: testSHA(remAMD), Size: int64(len(remAMD))},
			RemoteARM64: AssetPin{URL: "https://example.invalid/rem-arm64", SHA256: testSHA(remAMD), Size: int64(len(remAMD))},
			Source:      AssetPin{URL: "https://example.invalid/chv-src.tar.xz", SHA256: testSHA(vmmSrc), Size: int64(len(vmmSrc))},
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
	for _, it := range m.Items {
		if !launch.IsLowerSHA256Hex(it.FSVerity) {
			t.Fatalf("item %s (%s) missing valid fsverity digest: %+v", it.Name, it.Kind, it)
		}
		want, _, err := FileFSVerityDigest(filepath.Join(dir, it.Asset))
		if err != nil {
			t.Fatal(err)
		}
		if it.FSVerity != want {
			t.Fatalf("item %s fsverity = %s, want %s", it.Name, it.FSVerity, want)
		}
	}

	// Corrupting one item's fsverity field must fail VerifyReleaseManifest.
	bad := m
	bad.Items = append([]Item(nil), m.Items...)
	bad.Items[0].FSVerity = strings.Repeat("0", 64)
	if err := VerifyReleaseManifest(bad, dir); err == nil || !strings.Contains(err.Error(), "fsverity") {
		t.Fatalf("VerifyReleaseManifest with bad fsverity = %v, want fsverity error", err)
	}
}
