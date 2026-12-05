package chv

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

// RuntimeBundle holds the resolved VMM, ch-remote, guest kernel and verified
// dm-verity EROFS tools image needed to boot a Cloud Hypervisor microvm.
type RuntimeBundle struct {
	Label        string
	VMM          string
	CHRemote     string
	Kernel       string
	Tools        microvm.DiskVerity
	VMMVerify    *supply.VerifiedSpec
	KernelVerify *supply.VerifiedSpec
	Files        []string // SHA-256 hex digests referenced from artefacts/sha256 when loaded via H9 cache
}

// ResolveRuntimeBundle locates the Cloud Hypervisor VMM, ch-remote and guest
// kernel on this host (plus any legacy tools.erofs sidecar when present), with
// the digests to verify the VMM and kernel bytes against at each start. It
// prefers H9's content-addressed store under artefacts/sha256/ (via
// artefacts/runtime/<label>.json) and falls back to the pinned runtime folder
// (artefacts/runtime/<RuntimeLabel>/). Callers that boot a microvm should use
// ResolveRuntimeBundleForHelper so the tools image matches the running helper.
func ResolveRuntimeBundle(preferredLabel string) (RuntimeBundle, error) {
	if b, ok := microvm.ResolveStoredLabel(preferredLabel, bundleFromStoredLabel); ok {
		return b, nil
	}
	if b, ok := resolveDefaultRuntimeDir(preferredLabel); ok {
		return b, nil
	}
	rp := DefaultRuntimePaths()
	return RuntimeBundle{}, fmt.Errorf(
		"microvm runtime files (cloud-hypervisor, ch-remote, vmlinux) are not installed in %s. Try: run %s wall install microvm",
		rp.Dir, brand.HostBinary,
	)
}

// ResolveRuntimeBundleForHelper locates the Cloud Hypervisor VMM, ch-remote
// and guest kernel on this host and ensures the verified dm-verity tools image
// matching helperBin (keyed by helperBin's SHA-256 and built under a lock when
// missing).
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
	for _, p := range []string{rp.VMM, rp.CHRemote, rp.Kernel} {
		if fi, err := os.Stat(p); err != nil || fi.IsDir() {
			return RuntimeBundle{}, false
		}
	}
	vmmVerify := &supply.VerifiedSpec{
		Name:     "VMM",
		SHA256:   pins.VMM.SHA256,
		FSVerity: pins.VMM.FSVerity,
		Size:     pins.VMM.Size,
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
		CHRemote:     rp.CHRemote,
		Kernel:       rp.Kernel,
		VMMVerify:    vmmVerify,
		KernelVerify: kernelVerify,
	}
	if tools, ok := microvm.ReadToolsSidecar(filepath.Join(rp.Dir, "tools.erofs")); ok {
		b.Tools = tools
	}
	return b, true
}

func classifyStoredCHVAsset(it api.RuntimeAsset) string {
	switch {
	case it.Kind == "ch-remote" || ((it.Kind == "" || it.Kind == "vmm") && strings.HasPrefix(it.Name, "ch-remote")):
		return "ch-remote"
	case it.Kind == "tools" || (it.Kind == "" && strings.HasPrefix(it.Name, "tools")):
		return "tools"
	case it.Kind == "kernel" || (it.Kind == "" && (strings.HasPrefix(it.Name, "vmlinux") || strings.HasPrefix(it.Name, "Image"))):
		return "kernel"
	case (it.Kind == "vmm" && (it.Name == "" || strings.HasPrefix(it.Name, "cloud-hypervisor"))) || (it.Kind == "" && strings.HasPrefix(it.Name, "cloud-hypervisor")):
		return "vmm"
	default:
		return ""
	}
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
		switch classifyStoredCHVAsset(it) {
		case "ch-remote":
			b.CHRemote = artPath
			b.Files = append(b.Files, hexDigest)
		case "tools":
			toolsPath = artPath
			cp := it
			toolsAsset = &cp
			b.Files = append(b.Files, hexDigest)
		case "kernel":
			spec, ok := microvm.BuildVerifiedSpec("guest kernel", hexDigest, it.FSVerity, it.Size)
			if !ok {
				continue
			}
			b.Kernel = artPath
			b.KernelVerify = spec
			b.Files = append(b.Files, hexDigest)
		case "vmm":
			spec, ok := microvm.BuildVerifiedSpec("VMM", hexDigest, it.FSVerity, it.Size)
			if !ok {
				continue
			}
			b.VMM = artPath
			b.VMMVerify = spec
			b.Files = append(b.Files, hexDigest)
		}
	}
	if b.VMM == "" || b.CHRemote == "" || b.Kernel == "" {
		return RuntimeBundle{}, false
	}
	if tools, ok := microvm.ResolveToolsAsset(toolsPath, toolsAsset); ok {
		b.Tools = tools
	}
	return b, true
}
