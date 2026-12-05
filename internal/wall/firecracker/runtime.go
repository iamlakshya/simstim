package firecracker

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wall/microvm/vminstall"
)

// RuntimeBundle holds the resolved Firecracker VMM, shared Kata guest kernel
// and verified dm-verity tools image needed to boot a Firecracker microvm.
type RuntimeBundle struct {
	Label        string
	VMM          string
	Kernel       string
	Tools        microvm.DiskVerity
	VMMVerify    *supply.VerifiedSpec
	KernelVerify *supply.VerifiedSpec
	Files        []string
}

// ResolveRuntimeBundle locates the Firecracker binary and guest kernel on this
// host (plus any legacy tools.erofs sidecar when present). It prefers H9's
// content-addressed store under artefacts/sha256/ (via stored runtime label
// manifests) and falls back to the default pinned runtime folder. Callers that
// boot a microvm should use ResolveRuntimeBundleForHelper so the tools image
// matches the running helper.
func ResolveRuntimeBundle(preferredLabel string) (RuntimeBundle, error) {
	if b, ok := microvm.ResolveStoredLabel(preferredLabel, bundleFromStoredLabel); ok {
		return b, nil
	}
	if b, ok := resolveDefaultRuntimeDir(preferredLabel); ok {
		return b, nil
	}
	rp := DefaultRuntimePaths()
	return RuntimeBundle{}, fmt.Errorf(
		"firecracker runtime files (firecracker, vmlinux) are not installed in %s. Try: run %s wall install firecracker",
		rp.Dir, brand.HostBinary,
	)
}

// ResolveRuntimeBundleForHelper locates the Firecracker binary and guest
// kernel on this host and ensures the verified dm-verity tools image matching
// helperBin (keyed by helperBin's SHA-256 and built under a lock when missing).
func ResolveRuntimeBundleForHelper(ctx context.Context, preferredLabel, helperBin string) (RuntimeBundle, error) {
	b, err := ResolveRuntimeBundle(preferredLabel)
	if err != nil {
		return RuntimeBundle{}, err
	}
	rec, err := vminstall.EnsureToolsImageForHelper(ctx, helperBin, vminstall.ToolsBuildOptions{
		AllowExt4Fallback: true,
	})
	if err != nil {
		return RuntimeBundle{}, err
	}
	b.Tools = rec.DiskVerity()
	return b, nil
}

func resolveDefaultRuntimeDir(preferredLabel string) (RuntimeBundle, bool) {
	if preferredLabel != "" {
		if !api.ValidRuntimeLabel(preferredLabel) || preferredLabel != RuntimeLabel {
			return RuntimeBundle{}, false
		}
	}
	pins, err := PinsForArch(runtime.GOARCH)
	if err != nil {
		return RuntimeBundle{}, false
	}
	rp := RuntimePathsIn(filepath.Join(paths.ArtefactsRuntimeDir(), RuntimeLabel))
	for _, p := range []string{rp.VMM, rp.Kernel} {
		if fi, err := os.Stat(p); err != nil || fi.IsDir() {
			return RuntimeBundle{}, false
		}
	}
	vmmVerify := &supply.VerifiedSpec{
		Name:   "VMM",
		SHA256: pins.VMM.SHA256,
		Size:   pins.VMM.Size,
	}
	kernelVerify := &supply.VerifiedSpec{
		Name:     "guest kernel",
		SHA256:   pins.Kernel.KernelSHA256,
		FSVerity: pins.Kernel.KernelFSVerity,
		Size:     pins.Kernel.KernelSize,
	}
	b := RuntimeBundle{
		Label:        RuntimeLabel,
		VMM:          rp.VMM,
		Kernel:       rp.Kernel,
		VMMVerify:    vmmVerify,
		KernelVerify: kernelVerify,
	}
	if tools, ok := microvm.ReadToolsSidecar(rp.Tools); ok {
		b.Tools = tools
	}
	return b, true
}

func bundleFromStoredLabel(rec api.StoredRuntimeLabel, arch string) (RuntimeBundle, bool) {
	b := RuntimeBundle{Label: rec.Runtime}
	var toolsPath string
	var toolsAsset *api.RuntimeAsset
	for _, it := range rec.Items {
		if it.Arch != "" && it.Arch != arch {
			continue
		}
		hexDigest, ok := api.NormalizeSHA256Hex(it.SHA256)
		if !ok {
			continue
		}
		artPath := paths.ArtefactFile(hexDigest)
		if fi, err := os.Stat(artPath); err != nil || fi.IsDir() {
			continue
		}
		switch {
		case it.Kind == "tools" || (it.Kind == "" && strings.HasPrefix(it.Name, "tools")):
			toolsPath = artPath
			cp := it
			toolsAsset = &cp
			b.Files = append(b.Files, hexDigest)
		case it.Kind == "kernel" || (it.Kind == "" && (strings.HasPrefix(it.Name, "vmlinux") || strings.HasPrefix(it.Name, "Image"))):
			spec, ok := microvm.BuildVerifiedSpec("guest kernel", hexDigest, it.FSVerity, it.Size)
			if !ok {
				continue
			}
			b.Kernel = artPath
			b.KernelVerify = spec
			b.Files = append(b.Files, hexDigest)
		case (it.Kind == "vmm" && (it.Name == "" || strings.HasPrefix(it.Name, DriverName))) || (it.Kind == "" && strings.HasPrefix(it.Name, DriverName)):
			spec, ok := microvm.BuildVerifiedSpec("VMM", hexDigest, it.FSVerity, it.Size)
			if !ok {
				continue
			}
			b.VMM = artPath
			b.VMMVerify = spec
			b.Files = append(b.Files, hexDigest)
		}
	}
	if b.VMM == "" || b.Kernel == "" {
		return RuntimeBundle{}, false
	}
	if tools, ok := microvm.ResolveToolsAsset(toolsPath, toolsAsset); ok {
		b.Tools = tools
	}
	return b, true
}
