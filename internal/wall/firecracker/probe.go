package firecracker

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
)

const devKVMPath = "/dev/kvm"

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
		KernelRelease: kernelRelease,
		Stat:          os.Stat,
		CheckKVMRW:    checkKVMRW,
		LookPath:      exec.LookPath,
		RuntimePaths:  DefaultRuntimePaths,
		ToolsDir:      paths.ToolsImagesDir,
		HelperBin:     os.Executable,
		ArtefactFile:  paths.ArtefactFile,
		VerifySHA256:  chv.VerifyFileSHA256,
		DetectVirt:    detectVirt,
		CurrentUser: func() string {
			if u, err := user.Current(); err == nil && u != nil && u.Username != "" {
				return u.Username
			}
			return ""
		},
		RunCmd: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
			if err != nil {
				return out, fmt.Errorf("run %s: %w", name, err)
			}
			return out, nil
		},
	}
}

func detectVirt(ctx context.Context) string {
	p, err := exec.LookPath("systemd-detect-virt")
	if err != nil {
		return ""
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, p).Output()
	v := strings.TrimSpace(string(out))
	if v == "" || v == "none" || (err != nil && v == "") {
		return ""
	}
	return v
}

// IsSupportedHostKernel reports whether release matches Firecracker's supported
// host kernel set: Linux 5.10, 6.1 or 6.18 (isolation spec 5.1, 21.5).
func IsSupportedHostKernel(release string) bool {
	maj, minVal, ok := api.ParseKernelMajorMinor(release)
	if !ok {
		return false
	}
	return (maj == 5 && minVal == 10) || (maj == 6 && (minVal == 1 || minVal == 18))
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
	if d.GOOS != "linux" {
		p.Reason = "microvm walls with Firecracker require Linux with KVM"
		p.Fix = "use a Linux host with /dev/kvm (kernel 5.10, 6.1 or 6.18)"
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
			p.Reason = "host kernel release could not be determined (Firecracker requires Linux 5.10, 6.1 or 6.18)"
		} else {
			p.Reason = fmt.Sprintf("host kernel %s is not supported by Firecracker (requires Linux 5.10, 6.1 or 6.18)", release)
		}
		p.Fix = "use a host running Linux 5.10, 6.1 or 6.18 (or 6.8 or later for Cloud Hypervisor)"
		return p
	}
	facts["kernel_supported"] = "true"

	if d.Stat == nil {
		d.Stat = os.Stat
	}
	if !probeKVM(&p, d) {
		return p
	}

	mkfsPath, mkfsErr := chv.FindMkfsExt4(d.LookPath, d.Stat)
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
		p.Reason = verr.Error()
		p.Fix = brand.HostBinary + " wall install firecracker"
		return p
	}
	p.Version = ver
	p.OK = true
	return p
}

func probeKVM(p *wall.Probe, d ProbeDeps) bool {
	if _, err := d.Stat(devKVMPath); err != nil {
		p.Facts["kvm"] = "absent"
		p.Reason = "the microvm wall needs /dev/kvm, and this host has none"
		p.Fix = "enable KVM or nested virtualisation on this host, or use the process wall"
		return false
	}
	p.Facts["kvm"] = "present"
	if d.CheckKVMRW != nil {
		if err := d.CheckKVMRW(devKVMPath); err != nil {
			p.Facts["kvm_usable"] = "false"
			username := ""
			if d.CurrentUser != nil {
				username = d.CurrentUser()
			}
			displayUser := username
			if displayUser == "" {
				displayUser = "$USER"
			}
			p.Reason = fmt.Sprintf("/dev/kvm is not accessible to %s (%v)", displayUser, err)
			p.Fix = kvmAccessFix(username, hasBin(d.LookPath, "setfacl"))
			return false
		}
	}
	p.Facts["kvm_usable"] = "true"
	p.Facts["kvm_api"] = "12"
	return true
}

func probeRuntimeFiles(p *wall.Probe, d ProbeDeps, pins ArchPins) (RuntimePaths, bool) {
	rp := RuntimePaths{}
	if d.RuntimePaths != nil {
		rp = d.RuntimePaths()
	}
	installCmd := brand.HostBinary + " wall install firecracker"
	resolved := rp
	for _, item := range []struct {
		key, label, path, sha string
		dst                   *string
	}{
		{"vmm", "firecracker", rp.VMM, pins.VMM.SHA256, &resolved.VMM},
		{"kernel", "guest kernel (vmlinux)", rp.Kernel, pins.Kernel.KernelSHA256, &resolved.Kernel},
	} {
		found := ""
		if d.ArtefactFile != nil && item.sha != "" {
			if cand := d.ArtefactFile(item.sha); cand != "" && pathExists(d.Stat, cand) {
				found = cand
			}
		}
		if found == "" && item.path != "" && pathExists(d.Stat, item.path) {
			found = item.path
		}
		if found == "" {
			p.Facts[item.key] = "missing"
			p.Reason = fmt.Sprintf("%s is not installed in %s", item.label, rp.Dir)
			p.Fix = installCmd
			return resolved, false
		}
		if item.key == "vmm" && d.VerifySHA256 != nil && item.sha != "" {
			if err := d.VerifySHA256(found, item.sha); err != nil {
				p.Facts[item.key] = "digest_mismatch"
				p.Reason = "pinned firecracker in the artefact store failed SHA-256 verification"
				p.Fix = installCmd
				return resolved, false
			}
			p.Facts["vmm_sha256"] = item.sha
		}
		p.Facts[item.key] = found
		if item.key == "kernel" {
			p.Facts["kernel_version"] = PinnedKernelVersion
		}
		*item.dst = found
	}
	recordToolsFact(p, d, rp)
	return resolved, true
}

func recordToolsFact(p *wall.Probe, d ProbeDeps, rp RuntimePaths) {
	if d.HelperBin != nil {
		if exe, err := d.HelperBin(); err == nil && exe != "" {
			if sha, herr := chv.FileSHA256(exe); herr == nil {
				toolsDir := ""
				if d.ToolsDir != nil {
					toolsDir = d.ToolsDir()
				}
				cand := chv.ToolsImagePath(toolsDir, sha)
				if pathExists(d.Stat, cand) && pathExists(d.Stat, cand+".json") {
					p.Facts["tools"] = cand
					p.Facts["tools_meta"] = cand + ".json"
					return
				}
			}
		}
	}
	if rp.Tools != "" && pathExists(d.Stat, rp.Tools) && pathExists(d.Stat, rp.Tools+".json") {
		p.Facts["tools"] = rp.Tools
		p.Facts["tools_meta"] = rp.Tools + ".json"
		return
	}
	p.Facts["tools"] = "auto"
}

func probeVMMVersion(ctx context.Context, d ProbeDeps, vmmPath string, facts map[string]string) (string, error) {
	ver := PinnedVMMVersion
	if d.RunCmd != nil {
		tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		out, err := d.RunCmd(tctx, vmmPath, "--version")
		cancel()
		if err == nil {
			if parsed := parseFirecrackerVersion(string(out)); parsed != "" {
				ver = parsed
			}
		}
	}
	facts["vmm_version"] = ver
	if err := CheckVersionFloor(ver); err != nil {
		return ver, err
	}
	return ver, nil
}

func parseFirecrackerVersion(out string) string {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if strings.EqualFold(f, "firecracker") && i+1 < len(fields) {
				return strings.TrimPrefix(fields[i+1], "v")
			}
		}
		if len(fields) == 1 {
			cand := strings.TrimPrefix(fields[0], "v")
			if _, _, _, ok := parseSemver(cand); ok {
				return cand
			}
		}
	}
	return ""
}

func pathExists(stat func(string) (os.FileInfo, error), p string) bool {
	if stat == nil || p == "" {
		return false
	}
	fi, err := stat(p)
	return err == nil && !fi.IsDir()
}

func hasBin(lookPath func(string) (string, error), name string) bool {
	if lookPath == nil {
		return false
	}
	p, err := lookPath(name)
	return err == nil && p != ""
}

func kvmAccessFix(username string, hasSetfacl bool) string {
	arg := `"$USER"`
	if username != "" && username != "$USER" {
		arg = shellArg(username)
	}
	if hasSetfacl {
		return `sudo sh -c 'setfacl -m "u:$1:rw" /dev/kvm && usermod -aG kvm "$1"' _ ` + arg
	}
	return "sudo usermod -aG kvm " + arg
}

func shellArg(s string) string {
	if s != "" && isSafeShellWord(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isSafeShellWord(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}
