// Package firecracker implements a thin Firecracker microvm wall driver for
// Linux host kernels 5.10, 6.1 and 6.18 (isolation spec 5.1, 21.5).
//
// The firecracker driver uses the default MMIO transport and never passes
// --enable-pci (CVE-2026-5747 defence in depth). The shared Client and
// BuildArgv accept Transport as an option so the Nitro driver (P6.4) can reuse
// the same client with TransportPCI.
package firecracker

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// DriverName is the registered wall driver name for Firecracker.
const DriverName = wallpins.FirecrackerDriverName

// Pinned release versions and floors matching guest/supply.lock (spec 21.5).
const (
	PinnedVMMVersion    = wallpins.FirecrackerVersion
	AdvisoryFloor       = wallpins.FirecrackerAdvisoryFloor
	HostKernels         = wallpins.FirecrackerHostKernels
	PinnedKataVersion   = wallpins.CHVKataVersion
	PinnedKernelVersion = wallpins.CHVKernelVersion
	RuntimeLabel        = wallpins.FirecrackerRuntimeLabel
)

// ArchiveBinaryPin describes one Firecracker release .tgz archive and the
// verified static firecracker binary extracted from it.
type ArchiveBinaryPin = wallpins.ArchiveBinaryPin

// ArchPins holds all pinned Firecracker microvm runtime artefacts for one arch.
type ArchPins = wallpins.FirecrackerArchPins

// PinsForArch returns the pinned Firecracker artefacts for arch ("amd64" or "arm64").
func PinsForArch(arch string) (ArchPins, error) {
	return wallpins.FirecrackerForArch(arch)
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
		hc = microvm.DefaultHTTPClient()
	}
	rp := RuntimePathsIn(dir)
	if err := ensurePinnedFirecracker(ctx, hc, rp.VMM, pins.VMM); err != nil {
		return RuntimePaths{}, err
	}
	if err := microvm.EnsureSharedKataKernel(ctx, rp.Kernel, arch, hc); err != nil {
		return RuntimePaths{}, err
	}
	return rp, nil
}

func ensurePinnedFirecracker(ctx context.Context, hc *http.Client, dst string, pin ArchiveBinaryPin) error {
	if microvm.VerifyFileSHA256(dst, pin.SHA256) == nil {
		return microvm.EnableFSVerityIgnoreUnsupported(dst, 0o555)
	}
	archiveTmp, err := microvm.DownloadVerified(ctx, hc, filepath.Dir(dst), pin.URL, pin.ArchiveSize, 64<<20, pin.ArchiveSHA256)
	if err != nil {
		return err
	}
	defer os.Remove(archiveTmp)

	return microvm.ExtractVerifiedTarInstall(ctx, archiveTmp, "tar.gz", pin.ArchiveMember, dst, pin.Size, pin.SHA256, 0o555)
}
