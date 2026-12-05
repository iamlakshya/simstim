package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 && os.Args[1] == jail.ExecSubcommand {
		if err := jail.RunExec(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestCheckLockCommand(t *testing.T) {
	lockPath := filepath.Join("..", "..", "guest", "supply.lock")
	if err := run(context.Background(), []string{"check-lock", "--lock", lockPath}); err != nil {
		t.Fatalf("check-lock on repo lock failed: %v", err)
	}

	lock, err := supply.LoadLock(lockPath)
	if err != nil {
		t.Fatalf("LoadLock: %v", err)
	}
	checks, err := collectUpstreamSizeChecks(lock)
	if err != nil {
		t.Fatalf("collectUpstreamSizeChecks: %v", err)
	}
	wantLabels := map[string]bool{
		"kernel/amd64":                  false,
		"kernel/arm64":                  false,
		"cloud-hypervisor/amd64":        false,
		"cloud-hypervisor/arm64":        false,
		"cloud-hypervisor-remote/amd64": false,
		"cloud-hypervisor-remote/arm64": false,
		"firecracker/amd64":             false,
		"firecracker/arm64":             false,
		"gvisor/amd64":                  false,
		"gvisor/arm64":                  false,
	}
	for _, c := range checks {
		if _, ok := wantLabels[c.Label]; ok {
			wantLabels[c.Label] = true
		}
	}
	for label, seen := range wantLabels {
		if !seen {
			t.Errorf("collectUpstreamSizeChecks missing %s", label)
		}
	}

	t.Run("verify-upstream catches arm64 archive_size mismatch and passes when matching", func(t *testing.T) {
		sizes := map[string]int64{
			"/erofs.tgz":      100,
			"/linux.tar.xz":   200,
			"/kata-amd64.zst": 300,
			"/kata-arm64.zst": 310,
			"/chv-amd64":      400,
			"/chv-arm64":      410,
			"/rem-amd64":      420,
			"/rem-arm64":      430,
			"/chv-src.tar.xz": 440,
			"/fc-amd64.tgz":   7606252,
			"/fc-arm64.tgz":   7438783,
			"/fc-src.tgz":     -1, // GitHub archive omits Content-Length on HEAD
			"/gv-amd64.tbz2":  500,
			"/gv-arm64.tbz2":  510,
		}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodHead {
				http.Error(w, "expected HEAD", http.StatusMethodNotAllowed)
				return
			}
			sz, ok := sizes[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if sz >= 0 {
				w.Header().Set("Content-Length", strconv.FormatInt(sz, 10))
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		oldHTTP := supplyHTTPClient
		supplyHTTPClient = srv.Client
		t.Cleanup(func() { supplyHTTPClient = oldHTTP })

		oldGVisor := gvisorPinForVerify
		gvisorPinForVerify = func(arch string) (wallpins.GVisorPin, error) {
			switch arch {
			case "amd64":
				return wallpins.GVisorPin{Arch: "amd64", TarballURL: srv.URL + "/gv-amd64.tbz2", TarballSize: 500}, nil
			case "arm64":
				return wallpins.GVisorPin{Arch: "arm64", TarballURL: srv.URL + "/gv-arm64.tbz2", TarballSize: 510}, nil
			default:
				return wallpins.GVisorPin{}, fmt.Errorf("unexpected arch %q", arch)
			}
		}
		t.Cleanup(func() { gvisorPinForVerify = oldGVisor })

		makeLock := func(fcArm64ArchiveSize int64) string {
			t.Helper()
			h64 := strings.Repeat("a", 64)
			c40 := strings.Repeat("b", 40)
			body := fmt.Sprintf(`version = 1
[[pin]]
name = "cloud-hypervisor"
repo = "cloud-hypervisor/cloud-hypervisor"
ref = "v55.0"
commit = %q
watch = "github"
tag = "v{version}"
[[pin]]
name = "firecracker"
repo = "firecracker-microvm/firecracker"
ref = "v1.18.0"
commit = %q
watch = "github"
tag = "v{version}"
[[pin]]
name = "kata-kernel"
repo = "kata-containers/kata-containers"
ref = "4.4.0"
commit = %q
watch = "github"
tag = "{version}"
[[pin]]
name = "erofs-utils"
repo = "erofs/erofs-utils"
ref = "v1.9.4"
commit = %q
watch = "github"
tag = "v{version}"
[builder]
image = "docker.io/library/debian@sha256:%s"
[erofs_utils]
version = "1.9.4"
licence = "MIT"
url = "%s/erofs.tgz"
sha256 = %q
size = 100
[kernel]
source = "kata-containers"
kata_version = "4.4.0"
version = "6.18.62"
licence = "GPL-2.0-only"
archive_member = "./vmlinux"
config_member = "./config"
source_tarball = { url = "%s/linux.tar.xz", sha256 = %q, size = 200 }
amd64 = { url = "%s/kata-amd64.zst", archive_sha256 = %q, archive_size = 300, sha256 = %q, size = 10, config_sha256 = %q, config_size = 10 }
arm64 = { url = "%s/kata-arm64.zst", archive_sha256 = %q, archive_size = 310, sha256 = %q, size = 10, config_sha256 = %q, config_size = 10 }
[[vmm]]
name = "cloud-hypervisor"
version = "55.0"
advisory_floor = "52.0"
licence = "Apache-2.0"
host_kernel = ">=6.8"
amd64 = { url = "%s/chv-amd64", sha256 = %q, size = 400 }
arm64 = { url = "%s/chv-arm64", sha256 = %q, size = 410 }
remote_amd64 = { url = "%s/rem-amd64", sha256 = %q, size = 420 }
remote_arm64 = { url = "%s/rem-arm64", sha256 = %q, size = 430 }
source = { url = "%s/chv-src.tar.xz", sha256 = %q, size = 440 }
[[vmm]]
name = "firecracker"
version = "1.18.0"
advisory_floor = "1.17.0"
licence = "Apache-2.0"
host_kernel = "5.10,6.1,6.18"
amd64 = { url = "%s/fc-amd64.tgz", archive_sha256 = %q, archive_size = 7606252, archive_member = "fc", sha256 = %q, size = 3921872 }
arm64 = { url = "%s/fc-arm64.tgz", archive_sha256 = %q, archive_size = %d, archive_member = "fc", sha256 = %q, size = 3623592 }
source = { url = "%s/fc-src.tgz", sha256 = %q, size = 11631021 }
`, c40, c40, c40, c40, h64,
				srv.URL, h64,
				srv.URL, h64,
				srv.URL, h64, h64, h64,
				srv.URL, h64, h64, h64,
				srv.URL, h64,
				srv.URL, h64,
				srv.URL, h64,
				srv.URL, h64,
				srv.URL, h64,
				srv.URL, h64, h64,
				srv.URL, h64, fcArm64ArchiveSize, h64,
				srv.URL, h64)
			p := filepath.Join(t.TempDir(), "supply.lock")
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}

		if err := run(context.Background(), []string{"check-lock", "--lock", makeLock(7438783), "--verify-upstream"}); err != nil {
			t.Fatalf("check-lock --verify-upstream matching sizes failed: %v", err)
		}

		err := run(context.Background(), []string{"check-lock", "--lock", makeLock(7438383), "--verify-upstream"})
		if err == nil || !strings.Contains(err.Error(), "firecracker/arm64") ||
			!strings.Contains(err.Error(), "7438783") || !strings.Contains(err.Error(), "7438383") ||
			!strings.Contains(err.Error(), "Try:") {
			t.Fatalf("check-lock --verify-upstream mismatch = %v, want firecracker/arm64 7438783 vs 7438383 with Try:", err)
		}
	})
}

func TestFetchKernelMirrorVMMBuildToolsAndManifest(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar not installed")
	}
	if _, err := exec.LookPath("zstd"); err != nil {
		t.Skip("zstd not installed")
	}
	if _, err := exec.LookPath("mkfs.erofs"); err != nil {
		t.Skip("mkfs.erofs not installed")
	}

	tmp := t.TempDir()
	// Create a valid Kata-like tar.zst archive containing kernel + passing config.
	stage := filepath.Join(tmp, "stage")
	kataDir := filepath.Join(stage, "opt", "kata", "share", "kata-containers")
	if err := os.MkdirAll(kataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kernBytes := bytes.Repeat([]byte("VMLINUX"), 1024)
	cfgBytes := []byte(strings.Join([]string{
		"CONFIG_PVH=y",
		"CONFIG_ACPI=y",
		"CONFIG_ACPI_BUTTON=y",
		"CONFIG_VIRTIO_PCI=y",
		"CONFIG_VIRTIO_BLK=y",
		"CONFIG_VIRTIO_CONSOLE=y",
		"CONFIG_VIRTIO_BALLOON=y",
		"CONFIG_PAGE_REPORTING=y",
		"CONFIG_VSOCKETS=y",
		"CONFIG_VIRTIO_VSOCKETS=y",
		"CONFIG_BLK_DEV_DM=y",
		"CONFIG_DM_INIT=y",
		"CONFIG_DM_VERITY=y",
		"CONFIG_EROFS_FS=y",
		"CONFIG_EXT4_FS=y",
		"CONFIG_OVERLAY_FS=y",
		"CONFIG_TMPFS=y",
		"CONFIG_DEVTMPFS=y",
		"CONFIG_NF_TABLES=y",
		"CONFIG_NFT_REDIR=y",
		"CONFIG_CGROUPS=y",
		"CONFIG_MEMCG=y",
		"CONFIG_SECURITY_LANDLOCK=y",
		`CONFIG_LSM="landlock"`,
		"CONFIG_SECCOMP_FILTER=y",
		"CONFIG_USER_NS=y",
		"CONFIG_FUSE_FS=y",
		"CONFIG_RANDSTRUCT_NONE=y",
		"CONFIG_DEBUG_INFO_NONE=y",
		"",
	}, "\n"))
	if err := os.WriteFile(filepath.Join(kataDir, "vmlinux-6.18.62-211"), kernBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kataDir, "config-6.18.62-211"), cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(tmp, "kata.tar.zst")
	if out, err := exec.CommandContext(context.Background(), "tar", "--zstd", "-cf", archivePath, "-C", stage,
		"./opt/kata/share/kata-containers/vmlinux-6.18.62-211",
		"./opt/kata/share/kata-containers/config-6.18.62-211").CombinedOutput(); err != nil {
		t.Fatalf("create test tar.zst: %v\n%s", err, out)
	}
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	vmmBytes := []byte("#!/bin/sh\necho chv\n")
	remBytes := []byte("#!/bin/sh\necho ch-remote\n")
	srcBytes := []byte("kernel-source-tarball")
	vmmSrcBytes := []byte("vmm-source-tarball")
	erofsBytes := []byte("erofs-utils-1.9.4-tarball")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kata.tar.zst":
			_, _ = w.Write(archiveBytes)
		case "/linux-6.18.62.tar.xz":
			_, _ = w.Write(srcBytes)
		case "/erofs-utils-1.9.4.tar.gz":
			_, _ = w.Write(erofsBytes)
		case "/chv":
			_, _ = w.Write(vmmBytes)
		case "/ch-remote":
			_, _ = w.Write(remBytes)
		case "/chv-src.tar.xz":
			_, _ = w.Write(vmmSrcBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	oldHTTP := supplyHTTPClient
	supplyHTTPClient = srv.Client
	t.Cleanup(func() { supplyHTTPClient = oldHTTP })

	lockPath := filepath.Join(tmp, "supply.lock")
	lockText := fmt.Sprintf(`version = 1

[[pin]]
name = "cloud-hypervisor"
repo = "cloud-hypervisor/cloud-hypervisor"
ref = "v55.0"
commit = "%s"
watch = "github"
tag = "v{version}"

[[pin]]
name = "kata-kernel"
repo = "kata-containers/kata-containers"
ref = "4.4.0"
commit = "%s"
watch = "github"
tag = "{version}"

[[pin]]
name = "erofs-utils"
repo = "erofs/erofs-utils"
ref = "v1.9.4"
commit = "%s"
watch = "github"
tag = "v{version}"

[builder]
image = "docker.io/library/debian@sha256:%s"

[erofs_utils]
version = "1.9.4"
licence = "MIT"
url = "%s/erofs-utils-1.9.4.tar.gz"
sha256 = "%s"
size = %d

[kernel]
source = "kata-containers"
kata_version = "4.4.0"
version = "6.18.62"
licence = "GPL-2.0-only"
archive_member = "./opt/kata/share/kata-containers/vmlinux-6.18.62-211"
config_member = "./opt/kata/share/kata-containers/config-6.18.62-211"
source_tarball = { url = "%s/linux-6.18.62.tar.xz", sha256 = "%s", size = %d }
amd64 = { url = "%s/kata.tar.zst", archive_sha256 = "%s", archive_size = %d, sha256 = "%s", size = %d, config_sha256 = "%s", config_size = %d }
arm64 = { url = "%s/kata.tar.zst", archive_sha256 = "%s", archive_size = %d, sha256 = "%s", size = %d, config_sha256 = "%s", config_size = %d }

[[vmm]]
name = "cloud-hypervisor"
version = "55.0"
licence = "Apache-2.0 AND BSD-3-Clause"
host_kernel = ">=6.8"
released = 2026-11-19
eol = 2027-02-11
amd64 = { url = "%s/chv", sha256 = "%s", size = %d }
arm64 = { url = "%s/chv", sha256 = "%s", size = %d }
remote_amd64 = { url = "%s/ch-remote", sha256 = "%s", size = %d }
remote_arm64 = { url = "%s/ch-remote", sha256 = "%s", size = %d }
source = { url = "%s/chv-src.tar.xz", sha256 = "%s", size = %d }
`,
		strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("d", 40),
		strings.Repeat("e", 64),
		srv.URL, shaHex(erofsBytes), len(erofsBytes),
		srv.URL, shaHex(srcBytes), len(srcBytes),
		srv.URL, shaHex(archiveBytes), len(archiveBytes), shaHex(kernBytes), len(kernBytes), shaHex(cfgBytes), len(cfgBytes),
		srv.URL, shaHex(archiveBytes), len(archiveBytes), shaHex(kernBytes), len(kernBytes), shaHex(cfgBytes), len(cfgBytes),
		srv.URL, shaHex(vmmBytes), len(vmmBytes),
		srv.URL, shaHex(vmmBytes), len(vmmBytes),
		srv.URL, shaHex(remBytes), len(remBytes),
		srv.URL, shaHex(remBytes), len(remBytes),
		srv.URL, shaHex(vmmSrcBytes), len(vmmSrcBytes),
	)
	if err := os.WriteFile(lockPath, []byte(lockText), 0o600); err != nil {
		t.Fatal(err)
	}

	outDir := filepath.Join(tmp, "out")
	checkScript := filepath.Join("..", "..", "guest", "kernel", "check-config.sh")
	ctx := context.Background()

	if err := run(ctx, []string{"fetch-erofs", "--lock", lockPath, "--out", outDir}); err != nil {
		t.Fatalf("fetch-erofs: %v", err)
	}
	if err := run(ctx, []string{"builder-image", "--lock", lockPath}); err != nil {
		t.Fatalf("builder-image: %v", err)
	}
	if err := run(ctx, []string{"check-erofs", "--version", "1.9.4"}); err != nil {
		t.Fatalf("check-erofs 1.9.4: %v", err)
	}
	if err := run(ctx, []string{"check-erofs", "--version", "1.8.6"}); err == nil || !strings.Contains(err.Error(), "1.9.3 or later") {
		t.Fatalf("check-erofs 1.8.6 err = %v, want >= 1.9.3 refusal", err)
	}
	if err := run(ctx, []string{"fetch-kernel", "--lock", lockPath, "--arch", "amd64", "--out", outDir, "--check-config", checkScript, "--mirror-source"}); err != nil {
		t.Fatalf("fetch-kernel: %v", err)
	}
	if err := run(ctx, []string{"mirror-vmm", "--lock", lockPath, "--arch", "amd64", "--out", outDir, "--source"}); err != nil {
		t.Fatalf("mirror-vmm: %v", err)
	}

	fakeHelper := filepath.Join(tmp, "helper")
	if err := os.WriteFile(fakeHelper, []byte("#!/bin/sh\necho init\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"build-tools", "--arch", "amd64", "--helper", fakeHelper, "--out", outDir, "--epoch", "1700000000"}); err != nil {
		t.Fatalf("build-tools: %v", err)
	}

	manifestPath := filepath.Join(outDir, "release-manifest.json")
	if err := run(ctx, []string{
		"manifest",
		"--lock", lockPath,
		"--release", "0.6.0",
		"--runtime", "2026.11.0",
		"--base-url", "https://github.com/example/project/releases/download/v0.6.0",
		"--dir", outDir,
		"--out", manifestPath,
		"--arch", "amd64",
		"--require-vmm",
		"--require-source",
	}); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if err := run(ctx, []string{"verify-manifest", "--manifest", manifestPath, "--dir", outDir}); err != nil {
		t.Fatalf("verify-manifest: %v", err)
	}
}

func TestBootTestRelativeDirPinsAndControl(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("boot-test executes a POSIX shell fake VMM on Linux")
	}
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		t.Skipf("unsupported test arch %s", arch)
	}

	writeFixture := func(t *testing.T, vmmBody string) (relDir, lockPath, kernelPath, vmmPath string) {
		t.Helper()
		tmp := t.TempDir()
		t.Chdir(tmp)

		relDir = filepath.Join("build", "guest")
		if err := os.MkdirAll(relDir, 0o700); err != nil {
			t.Fatal(err)
		}
		kernelName, err := supply.KernelAssetName(arch)
		if err != nil {
			t.Fatal(err)
		}
		kernelBytes := bytes.Repeat([]byte("KERNEL"), 128)
		kernelPath = filepath.Join(relDir, kernelName)
		if err := os.WriteFile(kernelPath, kernelBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		toolsPath := filepath.Join(relDir, supply.ToolsAssetName(arch))
		if err := os.WriteFile(toolsPath, bytes.Repeat([]byte("T"), 4096), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := supply.AppendRawVerity(toolsPath)
		if err != nil {
			t.Fatal(err)
		}
		metaJSON := fmt.Sprintf(`{"sha256":%q,"size":%d,"root_hash":%q,"salt":%q,"data_blocks":%d}`,
			info.SHA256, info.Size, info.RootHash, info.Salt, info.DataBlocks)
		if err := os.WriteFile(toolsPath+".json", []byte(metaJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		vmmBytes := []byte(vmmBody)
		vmmPath = filepath.Join(relDir, supply.VMMAssetName("cloud-hypervisor", "55.0", arch))
		if err := os.WriteFile(vmmPath, vmmBytes, 0o700); err != nil {
			t.Fatal(err)
		}
		remBytes := []byte("#!/bin/sh\nexit 0\n")
		remPath := filepath.Join(relDir, supply.VMMRemoteAssetName("55.0", arch))
		if err := os.WriteFile(remPath, remBytes, 0o700); err != nil {
			t.Fatal(err)
		}

		// Place another VMM BEFORE cloud-hypervisor to prove FindVMM("cloud-hypervisor") is used.
		otherVMM := []byte("#!/bin/sh\necho WRONG-VMM >&2\nexit 99\n")
		dummyHash := shaHex([]byte("dummy"))
		lockText := fmt.Sprintf(`version = 1

[[pin]]
name = "other-vmm"
repo = "example/other-vmm"
ref = "v1.0"
commit = "%s"
watch = "github"
tag = "v{version}"

[[pin]]
name = "cloud-hypervisor"
repo = "cloud-hypervisor/cloud-hypervisor"
ref = "v55.0"
commit = "%s"
watch = "github"
tag = "v{version}"

[[pin]]
name = "kata-kernel"
repo = "kata-containers/kata-containers"
ref = "4.4.0"
commit = "%s"
watch = "github"
tag = "{version}"

[[pin]]
name = "erofs-utils"
repo = "erofs/erofs-utils"
ref = "v1.9.4"
commit = "%s"
watch = "github"
tag = "v{version}"

[builder]
image = "docker.io/library/debian@sha256:%s"

[erofs_utils]
version = "1.9.4"
licence = "MIT"
url = "https://example.invalid/erofs-utils-1.9.4.tar.gz"
sha256 = "%s"
size = 5

[kernel]
source = "kata-containers"
kata_version = "4.4.0"
version = "6.18.62"
licence = "GPL-2.0-only"
archive_member = "./vmlinux"
config_member = "./config"
source_tarball = { url = "https://example.invalid/linux.tar.xz", sha256 = "%s", size = 5 }
amd64 = { url = "https://example.invalid/kata.tar.zst", archive_sha256 = "%s", archive_size = 5, sha256 = "%s", size = %d, config_sha256 = "%s", config_size = 5 }
arm64 = { url = "https://example.invalid/kata.tar.zst", archive_sha256 = "%s", archive_size = 5, sha256 = "%s", size = %d, config_sha256 = "%s", config_size = 5 }

[[vmm]]
name = "other-vmm"
version = "1.0"
licence = "Apache-2.0"
amd64 = { url = "https://example.invalid/other", sha256 = "%s", size = %d }
arm64 = { url = "https://example.invalid/other", sha256 = "%s", size = %d }
remote_amd64 = { url = "https://example.invalid/other-rem", sha256 = "%s", size = %d }
remote_arm64 = { url = "https://example.invalid/other-rem", sha256 = "%s", size = %d }
source = { url = "https://example.invalid/other-src", sha256 = "%s", size = 5 }

[[vmm]]
name = "cloud-hypervisor"
version = "55.0"
licence = "Apache-2.0 AND BSD-3-Clause"
host_kernel = ">=6.8"
amd64 = { url = "https://example.invalid/chv", sha256 = "%s", size = %d }
arm64 = { url = "https://example.invalid/chv", sha256 = "%s", size = %d }
remote_amd64 = { url = "https://example.invalid/ch-remote", sha256 = "%s", size = %d }
remote_arm64 = { url = "https://example.invalid/ch-remote", sha256 = "%s", size = %d }
source = { url = "https://example.invalid/chv-src", sha256 = "%s", size = 5 }
`,
			strings.Repeat("c", 40), strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("d", 40),
			dummyHash, dummyHash,
			dummyHash,
			dummyHash, shaHex(kernelBytes), len(kernelBytes), dummyHash,
			dummyHash, shaHex(kernelBytes), len(kernelBytes), dummyHash,
			shaHex(otherVMM), len(otherVMM), shaHex(otherVMM), len(otherVMM),
			shaHex(remBytes), len(remBytes), shaHex(remBytes), len(remBytes), dummyHash,
			shaHex(vmmBytes), len(vmmBytes), shaHex(vmmBytes), len(vmmBytes),
			shaHex(remBytes), len(remBytes), shaHex(remBytes), len(remBytes), dummyHash,
		)
		lockPath = filepath.Join("guest", "supply.lock")
		if err := os.MkdirAll("guest", 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lockPath, []byte(lockText), 0o600); err != nil {
			t.Fatal(err)
		}
		return relDir, lockPath, kernelPath, vmmPath
	}

	t.Run("passes with relative dir and selects cloud-hypervisor by name", func(t *testing.T) {
		relDir, lockPath, _, _ := writeFixture(t, "#!/bin/sh\necho \"boot args: $*\" >&2\necho \"self-test ok\" >&2\n")
		err := run(context.Background(), []string{"boot-test", "--arch", arch, "--dir", relDir, "--lock", lockPath, "--timeout", "5s"})
		if err != nil {
			t.Fatalf("boot-test with relative dir failed: %v", err)
		}
	})

	t.Run("passes via jail-exec trampoline when bwrap is unavailable", func(t *testing.T) {
		noBwrap := t.TempDir()
		if err := os.WriteFile(filepath.Join(noBwrap, "bwrap"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", noBwrap+string(os.PathListSeparator)+os.Getenv("PATH"))
		relDir, lockPath, _, _ := writeFixture(t, "#!/bin/sh\necho \"self-test ok\" >&2\n")
		if err := run(context.Background(), []string{"boot-test", "--arch", arch, "--dir", relDir, "--lock", lockPath, "--timeout", "5s"}); err != nil {
			t.Fatalf("boot-test without bwrap failed: %v", err)
		}
	})

	t.Run("fails when self-test ok is missing", func(t *testing.T) {
		relDir, lockPath, _, _ := writeFixture(t, "#!/bin/sh\necho \"kernel panic\" >&2\n")
		err := run(context.Background(), []string{"boot-test", "--arch", arch, "--dir", relDir, "--lock", lockPath, "--timeout", "5s"})
		if err == nil || !strings.Contains(err.Error(), "self-test ok") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("expected missing self-test ok error with Try hint, got: %v", err)
		}
	})

	t.Run("fails when VMM exits non-zero after printing self-test ok", func(t *testing.T) {
		relDir, lockPath, _, _ := writeFixture(t, "#!/bin/sh\necho \"self-test ok\" >&2\nexit 17\n")
		err := run(context.Background(), []string{"boot-test", "--arch", arch, "--dir", relDir, "--lock", lockPath, "--timeout", "5s"})
		if err == nil || !strings.Contains(err.Error(), "status 17") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("expected non-zero exit status error with Try hint, got: %v", err)
		}
	})

	t.Run("rejects tampered kernel and VMM before executing VMM", func(t *testing.T) {
		relDir, lockPath, kernelPath, vmmPath := writeFixture(t, "#!/bin/sh\necho \"self-test ok\" >&2\n")
		if err := os.WriteFile(kernelPath, []byte("TAMPERED"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := run(context.Background(), []string{"boot-test", "--arch", arch, "--dir", relDir, "--lock", lockPath, "--timeout", "5s"})
		if err == nil || !strings.Contains(err.Error(), "pin verification") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("expected kernel pin verification failure, got: %v", err)
		}

		relDir2, lockPath2, _, vmmPath2 := writeFixture(t, "#!/bin/sh\necho \"self-test ok\" >&2\n")
		if err := os.WriteFile(vmmPath2, []byte("#!/bin/sh\necho \"self-test ok\" >&2\n# tampered\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		_ = vmmPath
		err = run(context.Background(), []string{"boot-test", "--arch", arch, "--dir", relDir2, "--lock", lockPath2, "--timeout", "5s"})
		if err == nil || !strings.Contains(err.Error(), "pin verification") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("expected VMM pin verification failure, got: %v", err)
		}
	})

	t.Run("enforces timeout with valid just guest-boot hint", func(t *testing.T) {
		relDir, lockPath, _, _ := writeFixture(t, "#!/bin/sh\nexec sleep 30\n")
		err := run(context.Background(), []string{"boot-test", "--arch", arch, "--dir", relDir, "--lock", lockPath, "--timeout", "150ms"})
		if err == nil || !strings.Contains(err.Error(), "just guest-boot "+arch) || strings.Contains(err.Error(), "ARCH=") {
			t.Fatalf("expected timeout error with positional `just guest-boot %s` hint, got: %v", arch, err)
		}
	})

	t.Run("honours context cancellation immediately", func(t *testing.T) {
		relDir, lockPath, _, _ := writeFixture(t, "#!/bin/sh\nexec sleep 30\n")
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := run(ctx, []string{"boot-test", "--arch", arch, "--dir", relDir, "--lock", lockPath, "--timeout", "30s"})
		if err == nil || !strings.Contains(err.Error(), "cancelled") {
			t.Fatalf("expected cancellation error, got: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("boot-test ignored ctx.Done() and took %s", elapsed)
		}
	})
}

func TestVerifyLaunchErrorsCarryTryHint(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "launch-amd64.json")
	sigPath := filepath.Join(dir, "launch-amd64.json.sig")
	if err := os.WriteFile(envPath, []byte(`{"role":"launch","version":"0.6.0","arch":"amd64","sha256":"`+strings.Repeat("a", 64)+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	err := run(context.Background(), []string{"verify-launch", "--envelope", envPath, "--sig", sigPath})
	if err == nil {
		t.Fatal("verify-launch with empty signature succeeded, want error")
	}
	if strings.Count(err.Error(), "Try:") != 1 {
		t.Fatalf("verify-launch empty sig err = %q, want exactly one Try: hint", err.Error())
	}

	errMissing := run(context.Background(), []string{"verify-launch", "--envelope", filepath.Join(dir, "missing.json"), "--sig", sigPath})
	if errMissing == nil || strings.Count(errMissing.Error(), "Try:") != 1 {
		t.Fatalf("verify-launch missing envelope err = %v, want exactly one Try: hint", errMissing)
	}
}

func TestRunManifestUsesParseArches(t *testing.T) {
	lockPath := filepath.Join("..", "..", "guest", "supply.lock")
	err := run(context.Background(), []string{"manifest", "--lock", lockPath, "--arch", "riscv64"})
	if err == nil || !strings.Contains(err.Error(), "unsupported architecture") {
		t.Fatalf("manifest --arch riscv64 = %v, want unsupported architecture error", err)
	}
}

func TestSubcommandsRejectUnknownFlagsStrayArgsAndHandleHelp(t *testing.T) {
	subcommands := []string{
		"check-lock",
		"check-erofs",
		"builder-image",
		"fetch-erofs",
		"fetch-kernel",
		"build-tools",
		"mirror-vmm",
		"manifest",
		"verify-manifest",
		"launch-envelope",
		"verify-launch",
		"boot-test",
	}

	var helpBuf bytes.Buffer
	oldStdout := supplyStdout
	supplyStdout = &helpBuf
	t.Cleanup(func() { supplyStdout = oldStdout })

	ctx := context.Background()
	for _, cmd := range subcommands {
		t.Run(cmd, func(t *testing.T) {
			err := run(ctx, []string{cmd, "--definitely-unknown-flag"})
			if err == nil || !strings.Contains(err.Error(), "Try:") {
				t.Fatalf("%s unknown flag = %v, want error with Try hint", cmd, err)
			}

			err = run(ctx, []string{cmd, "stray-positional"})
			if err == nil || !strings.Contains(err.Error(), "unexpected argument") || !strings.Contains(err.Error(), "Try:") {
				t.Fatalf("%s stray arg = %v, want unexpected argument error with Try hint", cmd, err)
			}

			helpBuf.Reset()
			if err := run(ctx, []string{cmd, "--help"}); err != nil {
				t.Fatalf("%s --help = %v, want nil", cmd, err)
			}
			if !strings.Contains(helpBuf.String(), "Usage: go run ./cmd/supply "+cmd) {
				t.Fatalf("%s --help output = %q, want usage header", cmd, helpBuf.String())
			}
		})
	}

	// Specifically ensure stray argument before --binary fails rather than
	// silently skipping --binary verification.
	err := run(ctx, []string{"verify-launch", "--envelope", "e.json", "--sig", "e.sig", "stray", "--binary", "bin"})
	if err == nil || !strings.Contains(err.Error(), `unexpected argument "stray"`) || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("verify-launch with stray arg before --binary = %v, want unexpected argument error", err)
	}
}

func TestDownloadVerifiedToTempDelegatesBoundsAndContentLength(t *testing.T) {
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write(bytes.Repeat([]byte("a"), 100))
	}))
	defer srv.Close()

	dir := t.TempDir()
	// Pin larger than cap fails before issuing any HTTP request.
	_, err := downloadVerifiedToTemp(context.Background(), srv.Client(), dir, supply.AssetPin{
		URL:    srv.URL + "/huge",
		Size:   maxSupplyDownloadBytes + 1,
		SHA256: shaHex([]byte("x")),
	})
	if err == nil || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("oversized pin err = %v, want error with Try hint", err)
	}
	if hits != 0 {
		t.Fatalf("oversized pin issued %d HTTP requests, want 0", hits)
	}

	// Response Content-Length exceeding pin.Size fails before writing temp file.
	_, err = downloadVerifiedToTemp(context.Background(), srv.Client(), dir, supply.AssetPin{
		URL:    srv.URL + "/too-big",
		Size:   10,
		SHA256: shaHex([]byte("0123456789")),
	})
	if err == nil || !strings.Contains(err.Error(), "Content-Length") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("oversized Content-Length err = %v, want Content-Length error with Try hint", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no temp files left after Content-Length refusal, got %v", entries)
	}
}

type stubBootSandbox struct {
	waitCh  chan wall.Exit
	killErr error
	stderr  string
}

func (s *stubBootSandbox) Wait() wall.Exit { return <-s.waitCh }
func (s *stubBootSandbox) Kill() error     { return s.killErr }
func (s *stubBootSandbox) Stderr() string  { return s.stderr }

func TestWaitBootSandboxPreservesKillErrorAndBoundsWait(t *testing.T) {
	killSentinel := errors.New("kill denied")

	t.Run("cancel preserves kill error and bounds hanging wait", func(t *testing.T) {
		sb := &stubBootSandbox{waitCh: make(chan wall.Exit), killErr: killSentinel}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		start := time.Now()
		var errBuf bytes.Buffer
		_, err := waitBootSandbox(ctx, sb, "amd64", 10*time.Second, 50*time.Millisecond, &errBuf)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("waitBootSandbox hung for %s", elapsed)
		}
		if !errors.Is(err, context.Canceled) || !errors.Is(err, killSentinel) {
			t.Fatalf("err = %v, want wrapped context.Canceled and kill error", err)
		}
		if !strings.Contains(err.Error(), "did not exit") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %q, want bounded wait note and Try: hint", err.Error())
		}
		close(sb.waitCh)
	})

	t.Run("timeout preserves kill error, prints serial and bounds wait", func(t *testing.T) {
		sb := &stubBootSandbox{
			waitCh:  make(chan wall.Exit),
			killErr: killSentinel,
			stderr:  "serial panic output",
		}
		start := time.Now()
		var errBuf bytes.Buffer
		_, err := waitBootSandbox(context.Background(), sb, "amd64", 20*time.Millisecond, 50*time.Millisecond, &errBuf)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("waitBootSandbox hung for %s", elapsed)
		}
		if !errors.Is(err, killSentinel) {
			t.Fatalf("err = %v, want wrapped kill error", err)
		}
		if !strings.Contains(err.Error(), "did not exit") || !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("err = %q, want bounded wait note and Try: hint", err.Error())
		}
		if !strings.Contains(errBuf.String(), "serial panic output") {
			t.Fatalf("stderr = %q, want serial console output", errBuf.String())
		}
		close(sb.waitCh)
	})
}

func TestFetchOneKernelCheckConfigWrapsErrorAndHint(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	kernBytes := []byte("vmlinux-data")
	cfgBytes := []byte("CONFIG_PVH=y\n")
	kernName, err := supply.KernelAssetName("amd64")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, kernName), kernBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, supply.ConfigAssetName("amd64")), cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	spec := supply.KernelSpec{
		AMD64: supply.KernelArch{
			SHA256:       shaHex(kernBytes),
			Size:         int64(len(kernBytes)),
			ConfigSHA256: shaHex(cfgBytes),
			ConfigSize:   int64(len(cfgBytes)),
		},
	}

	// Failing script with empty output must still wrap the underlying exit error and carry a Try: hint.
	silentFail := filepath.Join(dir, "silent-fail.sh")
	if err := os.WriteFile(silentFail, []byte("#!/usr/bin/env bash\nexit 7\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	err = fetchOneKernel(context.Background(), nil, spec, "amd64", dir, silentFail)
	if err == nil || !strings.Contains(err.Error(), "exit status 7") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("silent check-config failure = %v, want wrapped exit status 7 and Try: hint", err)
	}

	// Failing script with diagnostic output includes both wrapped error, output, and Try: hint.
	loudFail := filepath.Join(dir, "loud-fail.sh")
	if err := os.WriteFile(loudFail, []byte("#!/usr/bin/env bash\necho 'missing CONFIG_X' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	err = fetchOneKernel(context.Background(), nil, spec, "amd64", dir, loudFail)
	if err == nil || !strings.Contains(err.Error(), "missing CONFIG_X") || !strings.Contains(err.Error(), "exit status 1") || !strings.Contains(err.Error(), "Try:") {
		t.Fatalf("loud check-config failure = %v, want output, exit status 1, and Try: hint", err)
	}
}

func TestRunFilesystemErrorCarriesSingleTryHint(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join("..", "..", "guest", "supply.lock")
	err := run(context.Background(), []string{"fetch-erofs", "--lock", lockPath, "--out", filepath.Join(blocker, "child")})
	if err == nil {
		t.Fatal("expected error creating directory under regular file")
	}
	if strings.Count(err.Error(), "Try:") != 1 {
		t.Fatalf("err = %q, want exactly one Try: hint", err.Error())
	}
}

func TestDispatchHandlesJailExecSubcommand(t *testing.T) {
	err := dispatch(context.Background(), []string{jail.ExecSubcommand})
	if err == nil {
		t.Fatalf("dispatch(%q) succeeded with no flags, want config-fd error", jail.ExecSubcommand)
	}
	if strings.Contains(err.Error(), "unknown command") {
		t.Fatalf("dispatch(%q) returned unknown command error: %v", jail.ExecSubcommand, err)
	}
}

func TestMirrorVMMSourceNamingPrefixesTagArchive(t *testing.T) {
	vmmBytes := []byte("fake-fc-bin")
	srcBytes := []byte("fake-fc-source")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fc":
			_, _ = w.Write(vmmBytes)
		case "/archive/refs/tags/v1.18.0.tar.gz":
			_, _ = w.Write(srcBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prev := supplyHTTPClient
	supplyHTTPClient = func() *http.Client { return srv.Client() }
	t.Cleanup(func() { supplyHTTPClient = prev })

	tmp := t.TempDir()
	lockPath := filepath.Join(tmp, "supply.lock")
	lockText := fmt.Sprintf(`version = 1
[[pin]]
name = "kata-kernel"
repo = "kata-containers/kata-containers"
ref = "4.4.0"
commit = "%s"
watch = "github"
tag = "{version}"
[[pin]]
name = "firecracker"
repo = "firecracker-microvm/firecracker"
ref = "v1.18.0"
commit = "%s"
watch = "github"
tag = "v{version}"
[[pin]]
name = "erofs-utils"
repo = "erofs/erofs-utils"
ref = "v1.9.4"
commit = "%s"
watch = "github"
tag = "v{version}"
[builder]
image = "docker.io/library/debian@sha256:%s"
[erofs_utils]
version = "1.9.4"
licence = "MIT"
url = "https://example.invalid/erofs-utils-1.9.4.tar.gz"
sha256 = "%s"
size = 1
[kernel]
source = "kata-containers"
kata_version = "4.4.0"
version = "6.18.62"
licence = "GPL-2.0-only"
archive_member = "./vmlinux"
config_member = "./config"
source_tarball = { url = "https://example.invalid/linux-6.18.62.tar.xz", sha256 = "%s", size = 1 }
amd64 = { url = "https://example.invalid/kata.tar.zst", archive_sha256 = "%s", archive_size = 1, sha256 = "%s", size = 1, config_sha256 = "%s", config_size = 1 }
arm64 = { url = "https://example.invalid/kata.tar.zst", archive_sha256 = "%s", archive_size = 1, sha256 = "%s", size = 1, config_sha256 = "%s", config_size = 1 }
[[vmm]]
name = "firecracker"
version = "1.18.0"
advisory_floor = "1.17.0"
licence = "Apache-2.0"
host_kernel = "5.10,6.1,6.18"
amd64 = { url = "%s/fc", sha256 = "%s", size = %d }
arm64 = { url = "%s/fc", sha256 = "%s", size = %d }
source = { url = "%s/archive/refs/tags/v1.18.0.tar.gz", sha256 = "%s", size = %d }
`,
		strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40),
		strings.Repeat("d", 64),
		strings.Repeat("e", 64), strings.Repeat("f", 64),
		strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64),
		strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64),
		srv.URL, shaHex(vmmBytes), len(vmmBytes),
		srv.URL, shaHex(vmmBytes), len(vmmBytes),
		srv.URL, shaHex(srcBytes), len(srcBytes),
	)
	if err := os.WriteFile(lockPath, []byte(lockText), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(tmp, "out")
	if err := run(context.Background(), []string{"mirror-vmm", "--lock", lockPath, "--arch", "amd64", "--out", outDir, "--source"}); err != nil {
		t.Fatalf("mirror-vmm: %v", err)
	}
	wantSrc := filepath.Join(outDir, "firecracker-v1.18.0.tar.gz")
	if _, err := os.Stat(wantSrc); err != nil {
		t.Fatalf("expected prefixed source archive %s: %v", wantSrc, err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "v1.18.0.tar.gz")); err == nil {
		t.Fatal("unexpected unprefixed v1.18.0.tar.gz written")
	}
}
