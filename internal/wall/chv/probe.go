package chv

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
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// ProbeDeps injects host checks so ProbeWith runs cleanly on any OS in unit tests.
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

// ProbeWith checks whether this host can boot Cloud Hypervisor microvms
// (isolation spec 5.1, 20.3, 20.11).
func ProbeWith(ctx context.Context, d ProbeDeps) wall.Probe {
	facts := map[string]string{}
	p := wall.Probe{
		Driver: DriverName,
		Level:  wall.MicroVM,
		Facts:  facts,
	}
	if d.GOOS != "linux" {
		p.Reason = "microvm walls with Cloud Hypervisor require Linux with KVM"
		p.Fix = "use a Linux host with /dev/kvm, or a Lima VM with nested virtualisation on macOS"
		return p
	}
	pins, err := PinsForArch(d.GOARCH)
	if err != nil {
		p.Reason = fmt.Sprintf("architecture %s is not supported by Cloud Hypervisor", d.GOARCH)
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
	if maj, minVal, ok := api.ParseKernelMajorMinor(release); ok && !wallpins.CHVHostKernelSupported(maj, minVal) {
		minKern := wallpins.CHVMinHostKernel().String()
		p.Reason = fmt.Sprintf("host kernel %s is older than Linux %s (Cloud Hypervisor minimum)", release, minKern)
		p.Fix = fmt.Sprintf("upgrade the host kernel to Linux %s or later", minKern)
		return p
	}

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
		facts["vmm_runnable"] = "false"
		p.Reason = verr.Error()
		p.Fix = brand.HostBinary + " wall install microvm"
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
	installCmd := brand.HostBinary + " wall install microvm"
	resolved := rp
	items := []microvm.RuntimeProbeItem{
		{Key: "vmm", Label: "cloud-hypervisor", Path: rp.VMM, SHA: pins.VMM.SHA256, Dst: &resolved.VMM},
		{Key: "ch_remote", Label: "ch-remote", Path: rp.CHRemote, SHA: pins.CHRemote.SHA256, Dst: &resolved.CHRemote},
		{Key: "kernel", Label: "guest kernel (vmlinux)", Path: rp.Kernel, SHA: pins.Kernel.KernelSHA256, Dst: &resolved.Kernel},
	}
	if !microvm.ProbeRuntimeItems(p, items, rp.Dir, installCmd, PinnedKernelVersion, d.Stat, d.ArtefactFile, d.VerifySHA256) {
		return resolved, false
	}
	microvm.RecordToolsFact(p, d.Stat, d.HelperBin, d.ToolsDir, rp.Tools)
	return resolved, true
}

func probeVMMVersion(ctx context.Context, d ProbeDeps, vmmPath string, facts map[string]string) (string, error) {
	if d.RunCmd == nil {
		return PinnedVMMVersion, nil
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	out, err := d.RunCmd(tctx, vmmPath, "--version")
	cancel()
	if err != nil {
		return "", fmt.Errorf("cloud-hypervisor --version failed: %w", err)
	}
	ver := parseCHVVersion(string(out))
	if ver == "" {
		return "", fmt.Errorf("cloud-hypervisor --version output %q could not be parsed", strings.TrimSpace(string(out)))
	}
	facts["vmm_version"] = ver
	return ver, nil
}

func parseCHVVersion(out string) string {
	fields := strings.Fields(out)
	var cand string
	for i, f := range fields {
		if strings.EqualFold(f, "cloud-hypervisor") && i+1 < len(fields) {
			cand = strings.TrimPrefix(fields[i+1], "v")
			break
		}
	}
	if cand == "" && len(fields) == 1 {
		cand = strings.TrimPrefix(fields[0], "v")
	}
	if _, _, ok := api.ParseKernelMajorMinor(cand); !ok {
		return ""
	}
	return cand
}
