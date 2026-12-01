package chv

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"runtime"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

// InstallOptions configures InstallRuntime for `wall install microvm`.
type InstallOptions struct {
	Dir        string       // destination runtime directory; defaults to DefaultRuntimePaths().Dir
	ToolsDir   string       // destination directory for content-addressed tools images; defaults to paths.ToolsImagesDir() when Dir is empty, or <Dir>/tools otherwise
	Arch       string       // target arch ("amd64" or "arm64"); defaults to runtime.GOARCH
	HelperBin  string       // static Linux host helper binary used as /init in tools-<sha256>.erofs
	ShadowVT   string       // optional shadow-vt binary placed at /bin/<VTName> in tools-<sha256>.erofs
	VTName     string       // basename under /bin/ when ShadowVT is set
	MkfsErofs  string       // optional override for mkfs.erofs path (tests)
	HTTPClient *http.Client // optional HTTP client (tests)
}

// InstallResult summarises an installed and verified microvm runtime bundle.
type InstallResult struct {
	Dir           string
	Paths         RuntimePaths
	Tools         *microvm.ToolsRecord
	Arch          string
	VMMVersion    string
	KernelVersion string
}

// InstallRuntime downloads and SHA-256 verifies the pinned Cloud Hypervisor
// VMM, ch-remote and Kata 6.18 guest kernel from guest/supply.lock, builds and
// verifies the content-addressed dm-verity tools image keyed by opts.HelperBin's
// SHA-256 when opts.HelperBin is set (using mkfs.erofs when installed or
// pure-Go hcsshim tar2ext4 otherwise), and writes a runtime receipt JSON beside
// the runtime directory so host capability probes list the installed microvm
// runtime.
func InstallRuntime(ctx context.Context, opts InstallOptions) (InstallResult, error) {
	dir := opts.Dir
	toolsDir := opts.ToolsDir
	if dir == "" {
		dir = DefaultRuntimePaths().Dir
		if toolsDir == "" {
			toolsDir = paths.ToolsImagesDir()
		}
	} else if toolsDir == "" {
		toolsDir = filepath.Join(filepath.Clean(dir), "tools")
	}
	arch := opts.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	pins, err := PinsForArch(arch)
	if err != nil {
		return InstallResult{}, err
	}

	rp, err := EnsureRuntime(ctx, dir, arch, opts.HTTPClient)
	if err != nil {
		return InstallResult{}, err
	}

	var toolsRec *microvm.ToolsRecord
	if opts.HelperBin != "" {
		rec, err := microvm.EnsureToolsImageForHelper(ctx, opts.HelperBin, microvm.ToolsBuildOptions{
			Dir:               toolsDir,
			MkfsErofs:         opts.MkfsErofs,
			AllowExt4Fallback: true,
			ShadowVT:          opts.ShadowVT,
			VTName:            opts.VTName,
		})
		if err != nil {
			return InstallResult{}, err
		}
		toolsRec = &rec
		rp.Tools = rec.Path
	}

	if err := writeRuntimeReceipt(dir, arch, pins, toolsRec); err != nil {
		return InstallResult{}, err
	}

	return InstallResult{
		Dir:           dir,
		Paths:         rp,
		Tools:         toolsRec,
		Arch:          arch,
		VMMVersion:    PinnedVMMVersion,
		KernelVersion: PinnedKernelVersion,
	}, nil
}

func writeRuntimeReceipt(dir, arch string, pins ArchPins, tools *microvm.ToolsRecord) error {
	label := filepath.Base(filepath.Clean(dir))
	doc := struct {
		Kind          string               `json:"kind"`
		Runtime       string               `json:"runtime"`
		Arch          string               `json:"arch"`
		VMMVersion    string               `json:"vmm_version"`
		KernelVersion string               `json:"kernel_version"`
		RecordedAt    time.Time            `json:"recorded_at"`
		VMMSHA256     string               `json:"vmm_sha256"`
		CHRemoteSHA   string               `json:"ch_remote_sha256"`
		KernelSHA256  string               `json:"kernel_sha256"`
		Tools         *microvm.ToolsRecord `json:"tools,omitempty"`
	}{
		Kind:          DriverName,
		Runtime:       label,
		Arch:          arch,
		VMMVersion:    PinnedVMMVersion,
		KernelVersion: PinnedKernelVersion,
		RecordedAt:    time.Now().UTC(),
		VMMSHA256:     pins.VMM.SHA256,
		CHRemoteSHA:   pins.CHRemote.SHA256,
		KernelSHA256:  pins.Kernel.KernelSHA256,
		Tools:         tools,
	}
	receiptPath := filepath.Join(filepath.Dir(filepath.Clean(dir)), label+".json")
	if err := wall.WriteJSONAtomic(receiptPath, doc, 0o600); err != nil {
		return fmt.Errorf("write microvm runtime receipt: %w", err)
	}
	return nil
}
