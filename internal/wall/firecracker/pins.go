// Package firecracker implements a thin Firecracker microvm wall driver for
// Linux host kernels 5.10, 6.1 and 6.18 (isolation spec 5.1, 21.5).
//
// The firecracker driver uses the default MMIO transport and never passes
// --enable-pci (CVE-2026-5747 defence in depth). The shared Client and
// BuildArgv accept Transport as an option so the Nitro driver (P6.4) can reuse
// the same client with TransportPCI.
package firecracker

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

// DriverName is the registered wall driver name for Firecracker.
const DriverName = "firecracker"

// Pinned release versions and floors matching guest/supply.lock (spec 21.5).
const (
	PinnedVMMVersion    = "1.18.0"
	AdvisoryFloor       = "1.17.0"
	HostKernels         = "5.10,6.1,6.18"
	PinnedKataVersion   = chv.PinnedKataVersion
	PinnedKernelVersion = chv.PinnedKernelVersion
	RuntimeLabel        = "firecracker-v" + PinnedVMMVersion + "-k" + PinnedKernelVersion
)

// ArchiveBinaryPin describes one Firecracker release .tgz archive and the
// verified static firecracker binary extracted from it.
type ArchiveBinaryPin struct {
	URL           string
	ArchiveSHA256 string
	ArchiveSize   int64
	ArchiveMember string
	SHA256        string
	Size          int64
}

// ArchPins holds all pinned Firecracker microvm runtime artefacts for one arch.
type ArchPins struct {
	Arch   string
	VMM    ArchiveBinaryPin
	Kernel chv.KernelPin
}

// Pins holds the per-architecture pins matching guest/supply.lock.
var Pins = map[string]ArchPins{
	"amd64": {
		Arch: "amd64",
		VMM: ArchiveBinaryPin{
			URL:           "https://github.com/firecracker-microvm/firecracker/releases/download/v1.18.0/firecracker-v1.18.0-x86_64.tgz",
			ArchiveSHA256: "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd",
			ArchiveSize:   7606252,
			ArchiveMember: "release-v1.18.0-x86_64/firecracker-v1.18.0-x86_64",
			SHA256:        "b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba",
			Size:          3921872,
		},
		Kernel: chv.Pins["amd64"].Kernel,
	},
	"arm64": {
		Arch: "arm64",
		VMM: ArchiveBinaryPin{
			URL:           "https://github.com/firecracker-microvm/firecracker/releases/download/v1.18.0/firecracker-v1.18.0-aarch64.tgz",
			ArchiveSHA256: "2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2",
			ArchiveSize:   7438383,
			ArchiveMember: "release-v1.18.0-aarch64/firecracker-v1.18.0-aarch64",
			SHA256:        "6f9e08df0a0072e3e7086c51ff434c034d705845e349175a01beb3f9cc025ce3",
			Size:          3623592,
		},
		Kernel: chv.Pins["arm64"].Kernel,
	},
}

// PinsForArch returns the pinned Firecracker artefacts for arch ("amd64" or "arm64").
func PinsForArch(arch string) (ArchPins, error) {
	p, ok := Pins[arch]
	if !ok {
		return ArchPins{}, fmt.Errorf("firecracker has no pinned runtime for %q. Try: use an amd64 or arm64 Linux host", arch)
	}
	return p, nil
}

// RuntimePaths names the on-disk paths of the pinned Firecracker runtime files.
type RuntimePaths struct {
	Dir    string
	VMM    string
	Kernel string
	Tools  string
}

// DefaultRuntimePaths returns the default runtime paths under paths.RuntimeArtefactsDir().
func DefaultRuntimePaths() RuntimePaths {
	return RuntimePathsIn(filepath.Join(paths.RuntimeArtefactsDir(), RuntimeLabel))
}

// RuntimePathsIn returns the Firecracker runtime paths rooted at dir.
func RuntimePathsIn(dir string) RuntimePaths {
	return RuntimePaths{
		Dir:    dir,
		VMM:    filepath.Join(dir, "firecracker"),
		Kernel: filepath.Join(dir, "vmlinux"),
		Tools:  filepath.Join(dir, "tools.erofs"),
	}
}

// CheckVersionFloor verifies that ver is a valid Firecracker version at or
// above AdvisoryFloor (1.17.0, spec 21.5 / CVE-2026-122192).
func CheckVersionFloor(ver string) error {
	maj, minVal, patch, ok := parseSemver(ver)
	if !ok {
		return fmt.Errorf("firecracker version %q could not be parsed (minimum is %s). Try: reinstall Firecracker %s or later", ver, AdvisoryFloor, PinnedVMMVersion)
	}
	fmaj, fmin, fpatch, _ := parseSemver(AdvisoryFloor)
	if maj < fmaj || (maj == fmaj && minVal < fmin) || (maj == fmaj && minVal == fmin && patch < fpatch) {
		return fmt.Errorf("firecracker %s is below the minimum allowed version %s (CVE-2026-122192 and 1.16 end of support). Try: upgrade to Firecracker %s or later", ver, AdvisoryFloor, PinnedVMMVersion)
	}
	return nil
}

// ValidateManifestItem checks that a Firecracker entry in release-manifest.json
// satisfies the 1.17.0 version floor (spec 21.5).
func ValidateManifestItem(it supply.Item) error {
	if !strings.EqualFold(it.Name, DriverName) {
		return nil
	}
	return CheckVersionFloor(it.Version)
}

func parseSemver(raw string) (major, minor, patch int, ok bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, "-+ \t"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return 0, 0, 0, false
	}
	minVal, err := strconv.Atoi(parts[1])
	if err != nil || minVal < 0 {
		return 0, 0, 0, false
	}
	p := 0
	if len(parts) == 3 {
		p, err = strconv.Atoi(parts[2])
		if err != nil || p < 0 {
			return 0, 0, 0, false
		}
	}
	return maj, minVal, p, true
}

// EnsureRuntime verifies or downloads the pinned Firecracker static binary and
// shared Kata 6.18 guest kernel into dir for arch (defaulting to runtime.GOARCH).
func EnsureRuntime(ctx context.Context, dir, arch string, hc *http.Client) (RuntimePaths, error) {
	if arch == "" {
		arch = runtime.GOARCH
	}
	pins, err := PinsForArch(arch)
	if err != nil {
		return RuntimePaths{}, err
	}
	if err := paths.EnsurePrivateDir(dir); err != nil {
		return RuntimePaths{}, fmt.Errorf("create firecracker runtime directory: %w", err)
	}
	if hc == nil {
		hc = defaultHTTPClient()
	}
	rp := RuntimePathsIn(dir)
	if err := ensurePinnedFirecracker(ctx, hc, rp.VMM, pins.VMM); err != nil {
		return RuntimePaths{}, err
	}
	if err := ensureKernelShared(ctx, rp.Kernel, arch, pins.Kernel.KernelSHA256, hc); err != nil {
		return RuntimePaths{}, err
	}
	return rp, nil
}

func ensureKernelShared(ctx context.Context, dst, arch, wantSHA string, hc *http.Client) error {
	if chv.VerifyFileSHA256(dst, wantSHA) == nil {
		return nil
	}
	// Reuse an already-verified Kata kernel installed by chv when present.
	chvKernel := chv.DefaultRuntimePaths().Kernel
	if chvKernel != "" && chvKernel != dst && chv.VerifyFileSHA256(chvKernel, wantSHA) == nil {
		if err := copyFileAtomic(chvKernel, dst, 0o444); err == nil && chv.VerifyFileSHA256(dst, wantSHA) == nil {
			return nil
		}
	}
	return chv.EnsureKernel(ctx, dst, arch, hc)
}

func ensurePinnedFirecracker(ctx context.Context, hc *http.Client, dst string, pin ArchiveBinaryPin) error {
	if chv.VerifyFileSHA256(dst, pin.SHA256) == nil {
		return nil
	}
	archiveTmp, err := downloadVerifiedArchive(ctx, hc, filepath.Dir(dst), pin)
	if err != nil {
		return err
	}
	defer os.Remove(archiveTmp)

	return extractVerifiedGzipTarMember(ctx, archiveTmp, dst, pin)
}

func downloadVerifiedArchive(ctx context.Context, hc *http.Client, dir string, pin ArchiveBinaryPin) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pin.URL, nil)
	if err != nil {
		return "", fmt.Errorf("build firecracker download request: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w. Try: check network access to GitHub releases", pin.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s returned HTTP %d. Try: check the pinned release URL", pin.URL, resp.StatusCode)
	}
	tmp, err := os.CreateTemp(dir, ".fc-fetch-*")
	if err != nil {
		return "", fmt.Errorf("create temp download file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	const maxBytes = 64 << 20 // 64 MiB cap
	limit := pin.ArchiveSize
	if limit <= 0 || limit > maxBytes {
		limit = maxBytes
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, limit+1))
	closeErr := tmp.Close()
	if err != nil {
		return "", fmt.Errorf("write %s: %w", pin.URL, err)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close %s: %w", tmpPath, closeErr)
	}
	if pin.ArchiveSize > 0 && n != pin.ArchiveSize {
		return "", fmt.Errorf("download %s size %d differs from pinned %d. Try: retry the download", pin.URL, n, pin.ArchiveSize)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, pin.ArchiveSHA256) {
		return "", fmt.Errorf("download %s SHA-256 %s differs from pinned %s. Try: retry or check upstream release integrity", pin.URL, got, pin.ArchiveSHA256)
	}
	cleanup = false
	return tmpPath, nil
}

func extractVerifiedGzipTarMember(ctx context.Context, archivePath, dst string, pin ArchiveBinaryPin) error {
	f, err := os.Open(filepath.Clean(archivePath))
	if err != nil {
		return fmt.Errorf("open firecracker archive: %w", err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip firecracker archive: %w", err)
	}
	defer gr.Close()

	wantMember := cleanTarMember(pin.ArchiveMember)
	tr := tar.NewReader(gr)
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("extract firecracker cancelled: %w", err)
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("firecracker archive did not contain %s. Try: verify guest/supply.lock", pin.ArchiveMember)
		}
		if err != nil {
			return fmt.Errorf("read firecracker archive: %w. Try: retry the download", err)
		}
		if cleanTarMember(hdr.Name) != wantMember {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("firecracker archive member %s is not a regular file", pin.ArchiveMember)
		}
		return writeVerifiedBinary(tr, dst, pin)
	}
}

func writeVerifiedBinary(r io.Reader, dst string, pin ArchiveBinaryPin) error {
	const maxBinBytes = 32 << 20
	limit := pin.Size
	if limit <= 0 || limit > maxBinBytes {
		limit = maxBinBytes
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".firecracker-*")
	if err != nil {
		return fmt.Errorf("create temp firecracker binary: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	closeErr := tmp.Close()
	if copyErr != nil {
		return fmt.Errorf("extract firecracker binary: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close extracted firecracker binary: %w", closeErr)
	}
	if pin.Size > 0 && n != pin.Size {
		return fmt.Errorf("extracted firecracker binary size %d differs from pinned %d. Try: retry the download", n, pin.Size)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, pin.SHA256) {
		return fmt.Errorf("extracted firecracker binary SHA-256 %s differs from pinned %s. Try: retry or check guest/supply.lock", got, pin.SHA256)
	}
	//nolint:gosec // G302: executable firecracker VMM binary
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return fmt.Errorf("chmod firecracker: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("install firecracker: %w", err)
	}
	cleanup = false
	return nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(filepath.Clean(src))
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".fc-copy-*")
	if err != nil {
		return fmt.Errorf("create temp copy: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("copy %s: %w", src, err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close %s: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("chmod %s: %w", dst, err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("install %s: %w", dst, err)
	}
	return nil
}

func defaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("refusing non-HTTPS redirect to %s", req.URL)
			}
			if len(via) >= 10 {
				return errors.New("too many redirects while downloading runtime")
			}
			return nil
		},
	}
}

func cleanTarMember(name string) string {
	return strings.TrimPrefix(filepath.ToSlash(filepath.Clean(name)), "./")
}
