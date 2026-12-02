// Package chv implements a thin Cloud Hypervisor microvm wall driver
// (isolation spec 20.3, 20.10; decision 0053).
package chv

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/microvm/vminstall"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// DriverName is the registered wall driver name for Cloud Hypervisor.
const DriverName = wallpins.CHVDriverName

// Pinned release versions matching guest/supply.lock.
const (
	PinnedVMMVersion    = wallpins.CHVVersion
	AdvisoryFloor       = wallpins.CHVAdvisoryFloor
	PinnedKataVersion   = wallpins.CHVKataVersion
	PinnedKernelVersion = wallpins.CHVKernelVersion
	RuntimeLabel        = wallpins.CHVRuntimeLabel
)

// FilePin describes one pinned downloadable artefact.
type FilePin = wallpins.FilePin

// KernelPin describes the pinned prebuilt Kata 6.18 guest kernel archive and
// extracted vmlinux image and config for one architecture.
type KernelPin = wallpins.KernelPin

// ArchPins holds all pinned microvm runtime artefacts for one architecture.
type ArchPins = wallpins.CHVArchPins

// pinsOverrideForTest overrides PinsForArch for tests in this package.
var pinsOverrideForTest map[string]ArchPins

// PinsForArch returns the pinned artefacts for arch ("amd64" or "arm64").
func PinsForArch(arch string) (ArchPins, error) {
	if p, ok := pinsOverrideForTest[arch]; ok {
		return p, nil
	}
	return wallpins.CHVForArch(arch)
}

// RuntimePaths names the on-disk paths of the pinned runtime artefacts on a host.
type RuntimePaths struct {
	Dir      string
	VMM      string
	CHRemote string
	Kernel   string
	Tools    string
}

// DefaultRuntimePaths returns the default runtime paths under paths.ArtefactsRuntimeDir().
func DefaultRuntimePaths() RuntimePaths {
	return RuntimePathsIn(filepath.Join(paths.ArtefactsRuntimeDir(), RuntimeLabel))
}

// RuntimePathsIn returns the runtime paths rooted at dir.
func RuntimePathsIn(dir string) RuntimePaths {
	return RuntimePaths{
		Dir:      dir,
		VMM:      filepath.Join(dir, "cloud-hypervisor"),
		CHRemote: filepath.Join(dir, "ch-remote"),
		Kernel:   filepath.Join(dir, "vmlinux"),
		Tools:    filepath.Join(dir, "tools.erofs"),
	}
}

// EnsureRuntime verifies or downloads the pinned cloud-hypervisor, ch-remote
// and Kata 6.18 guest kernel into dir for arch (defaulting to runtime.GOARCH).
// Every file is verified against its pinned SHA-256 before atomic install.
func EnsureRuntime(ctx context.Context, dir, arch string, hc *http.Client) (RuntimePaths, error) {
	if arch == "" {
		arch = runtime.GOARCH
	}
	pins, err := PinsForArch(arch)
	if err != nil {
		return RuntimePaths{}, err
	}
	if err := paths.EnsurePrivateDir(dir); err != nil {
		return RuntimePaths{}, fmt.Errorf("create runtime directory: %w", err)
	}
	if hc == nil {
		hc = vminstall.DefaultHTTPClient()
	}
	rp := RuntimePathsIn(dir)
	if err := ensurePinnedBinary(ctx, hc, rp.VMM, pins.VMM); err != nil {
		return RuntimePaths{}, err
	}
	if err := ensurePinnedBinary(ctx, hc, rp.CHRemote, pins.CHRemote); err != nil {
		return RuntimePaths{}, err
	}
	if err := vminstall.EnsurePinnedKernel(ctx, hc, rp.Kernel, pins.Kernel); err != nil {
		return RuntimePaths{}, err
	}
	return rp, nil
}

func ensurePinnedBinary(ctx context.Context, hc *http.Client, dst string, pin FilePin) error {
	if microvm.VerifyFileSHA256(dst, pin.SHA256) == nil {
		return vminstall.EnableFSVerityIgnoreUnsupported(dst, 0o555)
	}
	tmp, err := vminstall.DownloadVerified(ctx, hc, filepath.Dir(dst), pin.URL, pin.Size, 256<<20, pin.SHA256)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := vminstall.EnableFSVerityIgnoreUnsupported(tmp, 0o555); err != nil {
		return fmt.Errorf("enable fs-verity / chmod %s: %w", dst, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("install %s: %w", dst, err)
	}
	cleanup = false
	return nil
}
