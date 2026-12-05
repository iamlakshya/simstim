package firecracker

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply/semver"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// ProbeDeps injects host checks so ProbeWith runs cleanly on any OS in tests.
type ProbeDeps struct {
	GOOS          string
	GOARCH        string
	KernelRelease func() string
	Stat          func(string) (os.FileInfo, error)
	CheckKVMRW    func(string) error
	LookPath      func(string) (string, error)
	RuntimePaths  func() RuntimePaths
	ToolsDir      func() string
	HelperBin     func() (string, error)
	ArtefactFile  func(sha256Hex string) string
	VerifySHA256  func(path, wantHex string) error
	DetectVirt    func(ctx context.Context) string
	CurrentUser   func() string
	RunCmd        func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func defaultProbeDeps() ProbeDeps {
	return ProbeDeps{
		GOOS:          runtime.GOOS,
		GOARCH:        runtime.GOARCH,
		KernelRelease: wall.KernelRelease,
		Stat:          os.Stat,
		CheckKVMRW:    microvm.CheckKVMRW,
		LookPath:      exec.LookPath,
		RuntimePaths:  DefaultRuntimePaths,
		ToolsDir:      paths.ToolsImagesDir,
		HelperBin:     os.Executable,
		ArtefactFile:  paths.ArtefactFile,
		VerifySHA256:  microvm.VerifyFileSHA256,
		DetectVirt:    microvm.DetectVirt,
		CurrentUser:   microvm.DefaultCurrentUser,
		RunCmd:        microvm.DefaultRunCmd,
	}
}

// IsSupportedHostKernel reports whether release matches Firecracker's supported
// host kernel set defined in internal/wallpins (isolation spec 5.1, 21.5).
func IsSupportedHostKernel(release string) bool {
	maj, minVal, ok := api.ParseKernelMajorMinor(release)
	return ok && wallpins.FirecrackerHostKernelSupported(maj, minVal)
}

// ProbeWith checks whether this host can boot Firecracker microvms using the
// default MMIO transport (isolation spec 5.1, 21.5).
func ProbeWith(ctx context.Context, d ProbeDeps) wall.Probe {
	facts := map[string]string{
		"transport": string(TransportMMIO),
	}
	p := wall.Probe{
		Driver: DriverName,
		Level:  wall.MicroVM,
		Facts:  facts,
	}
	fcKernels := wallpins.FirecrackerHostKernelsDisplay()
	if d.GOOS != "linux" {
		p.Reason = "microvm walls with Firecracker require Linux with KVM"
		p.Fix = fmt.Sprintf("use a Linux host with /dev/kvm (kernel %s)", fcKernels)
		return p
	}
	pins, err := PinsForArch(d.GOARCH)
	if err != nil {
		p.Reason = fmt.Sprintf("architecture %s is not supported by Firecracker", d.GOARCH)
		p.Fix = "use an amd64 or arm64 Linux host"
		return p
	}

	if d.DetectVirt != nil {
		if v := strings.TrimSpace(d.DetectVirt(ctx)); v != "" && v != "none" {
			facts["virt"] = v
		}
	}

	release := ""
	if d.KernelRelease != nil {
		release = strings.TrimSpace(d.KernelRelease())
	}
	if release != "" {
		facts["kernel"] = release
	}
	if !IsSupportedHostKernel(release) {
		facts["kernel_supported"] = "false"
		if release == "" {
			p.Reason = fmt.Sprintf("host kernel release could not be determined (Firecracker requires Linux %s)", fcKernels)
		} else {
			p.Reason = fmt.Sprintf("host kernel %s is not supported by Firecracker (requires Linux %s)", release, fcKernels)
		}
		p.Fix = fmt.Sprintf("use a host running Linux %s (or %s or later for Cloud Hypervisor)", fcKernels, wallpins.CHVMinHostKernel().String())
		return p
	}
	facts["kernel_supported"] = "true"

	if d.Stat == nil {
		d.Stat = os.Stat
	}
	if !microvm.ProbeKVM(&p, d.Stat, d.CheckKVMRW, d.LookPath, d.CurrentUser) {
		return p
	}

	mkfsPath, mkfsErr := microvm.FindMkfsExt4(d.LookPath, d.Stat)
	if mkfsErr != nil {
		facts["mkfs_ext4"] = "missing"
		p.Reason = "mkfs.ext4 is not installed (needed to format session disks)"
		p.Fix = "sudo sh -c 'apt-get update && apt-get install -y e2fsprogs'"
		return p
	}
	facts["mkfs_ext4"] = mkfsPath

	rp, ok := probeRuntimeFiles(&p, d, pins)
	if !ok {
		return p
	}
	ver, verr := probeVMMVersion(ctx, d, rp.VMM, facts)
	if verr != nil {
		p.Reason = stripTryHint(verr.Error())
		p.Fix = brand.HostBinary + " wall install firecracker"
		return p
	}
	p.Version = ver
	p.OK = true
	return p
}

func probeRuntimeFiles(p *wall.Probe, d ProbeDeps, pins ArchPins) (RuntimePaths, bool) {
	rp := RuntimePaths{}
	if d.RuntimePaths != nil {
		rp = d.RuntimePaths()
	}
	installCmd := brand.HostBinary + " wall install firecracker"
	resolved := rp
	items := []microvm.RuntimeProbeItem{
		{Key: "vmm", Label: "firecracker", Path: rp.VMM, SHA: pins.VMM.SHA256, Dst: &resolved.VMM},
		{Key: "kernel", Label: "guest kernel (vmlinux)", Path: rp.Kernel, SHA: pins.Kernel.KernelSHA256, Dst: &resolved.Kernel},
	}
	if !microvm.ProbeRuntimeItems(p, items, rp.Dir, installCmd, PinnedKernelVersion, d.Stat, d.ArtefactFile, d.VerifySHA256) {
		return resolved, false
	}
	microvm.RecordToolsFact(p, d.Stat, d.HelperBin, d.ToolsDir, rp.Tools)
	return resolved, true
}

func probeVMMVersion(ctx context.Context, d ProbeDeps, vmmPath string, facts map[string]string) (string, error) {
	ver := PinnedVMMVersion
	if d.RunCmd != nil {
		tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		out, err := d.RunCmd(tctx, vmmPath, "--version")
		cancel()
		if err != nil {
			facts["vmm_runnable"] = "false"
			return "", fmt.Errorf("firecracker --version failed: %w", err)
		}
		parsed := ParseVersion(string(out))
		if parsed == "" {
			facts["vmm_runnable"] = "false"
			return "", fmt.Errorf("firecracker --version output %q could not be parsed", strings.TrimSpace(string(out)))
		}
		ver = parsed
	}
	facts["vmm_version"] = ver
	if err := CheckVersionFloor(ver); err != nil {
		return ver, err
	}
	return ver, nil
}

func stripTryHint(msg string) string {
	if before, _, ok := strings.Cut(msg, ". Try:"); ok {
		return strings.TrimSpace(before)
	}
	if before, _, ok := strings.Cut(msg, " Try:"); ok {
		return strings.TrimSpace(before)
	}
	return msg
}

// ParseVersion extracts the Firecracker semantic version from `firecracker --version` output.
func ParseVersion(out string) string {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if strings.EqualFold(f, "firecracker") && i+1 < len(fields) {
				cand := strings.TrimPrefix(fields[i+1], "v")
				if _, err := semver.Parse(cand); err == nil {
					return cand
				}
			}
		}
		if len(fields) == 1 {
			cand := strings.TrimPrefix(fields[0], "v")
			if _, err := semver.Parse(cand); err == nil {
				return cand
			}
		}
	}
	return ""
}
