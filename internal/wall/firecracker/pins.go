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
	"strings"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply/semver"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/microvm/vminstall"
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

// DefaultRuntimePaths returns the default runtime paths under paths.ArtefactsRuntimeDir().
func DefaultRuntimePaths() RuntimePaths {
	return RuntimePathsIn(filepath.Join(paths.ArtefactsRuntimeDir(), RuntimeLabel))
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

// CheckVersionFloor verifies that ver is a valid semantic Firecracker version
// at or above AdvisoryFloor (1.17.0, spec 21.5 / CVE-2026-122192). Prerelease
// versions of the floor (for example 1.17.0-rc1) sort below 1.17.0 and are
// refused per SemVer 2.0.0.
func CheckVersionFloor(ver string) error {
	norm := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	cmp, err := semver.Compare(norm, AdvisoryFloor)
	if err != nil {
		return fmt.Errorf("firecracker version %q could not be parsed (minimum is %s). Try: reinstall Firecracker %s or later", ver, AdvisoryFloor, PinnedVMMVersion)
	}
	if cmp < 0 {
		return fmt.Errorf("firecracker %s is below the minimum allowed version %s (CVE-2026-122192 and 1.16 end of support). Try: upgrade to Firecracker %s or later", ver, AdvisoryFloor, PinnedVMMVersion)
	}
	return nil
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
		hc = vminstall.DefaultHTTPClient()
	}
	rp := RuntimePathsIn(dir)
	if err := ensurePinnedFirecracker(ctx, hc, rp.VMM, pins.VMM); err != nil {
		return RuntimePaths{}, err
	}
	if err := vminstall.EnsureSharedKataKernel(ctx, rp.Kernel, arch, hc); err != nil {
		return RuntimePaths{}, err
	}
	return rp, nil
}

func ensurePinnedFirecracker(ctx context.Context, hc *http.Client, dst string, pin ArchiveBinaryPin) error {
	if microvm.VerifyFileSHA256(dst, pin.SHA256) == nil {
		return vminstall.EnableFSVerityIgnoreUnsupported(dst, 0o555)
	}
	archiveTmp, err := vminstall.DownloadVerified(ctx, hc, filepath.Dir(dst), pin.URL, pin.ArchiveSize, 64<<20, pin.ArchiveSHA256)
	if err != nil {
		return err
	}
	defer os.Remove(archiveTmp)

	return vminstall.ExtractVerifiedTarInstall(ctx, archiveTmp, "tar.gz", pin.ArchiveMember, dst, pin.Size, pin.SHA256, 0o555)
}
