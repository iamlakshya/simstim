package nitro

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply/launch"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// DeviceMeta describes /dev/nitro_enclaves ownership and mode for diagnostics.
type DeviceMeta struct {
	Mode  string
	Owner string
	Group string
}

// ProbeDeps injects host checks so ProbeWith runs deterministically on any OS.
type ProbeDeps struct {
	GOOS          string
	GOARCH        string
	NumCPU        func() int
	KernelRelease func() string
	Stat          func(string) (os.FileInfo, error)
	DeviceMeta    func(string) DeviceMeta
	CheckDeviceRW func(string) error
	ReadSysfs     func() SysfsInfo
	LookPath      func(string) (string, error)
	RuntimePaths  func() firecracker.RuntimePaths
	GuestEFIPath  func() string
	ArtefactFile  func(sha256Hex string) string
	VerifySHA256  func(path, wantHex string) error
	CurrentUser   func() string
	RunCmd        func(ctx context.Context, name string, args ...string) ([]byte, error)
	// LiveExecutionReady mirrors SandboxOptions.Runner != nil: production
	// builds leave this false until live EC2 execution is enabled, preventing
	// Probe from advertising a driver whose Start refuses with wall_unavailable.
	LiveExecutionReady bool
}

func defaultProbeDeps() ProbeDeps {
	return ProbeDeps{
		GOOS:          runtime.GOOS,
		GOARCH:        runtime.GOARCH,
		NumCPU:        runtime.NumCPU,
		KernelRelease: kernelRelease,
		Stat:          os.Stat,
		DeviceMeta:    readDeviceMeta,
		CheckDeviceRW: checkNitroRW,
		ReadSysfs:     func() SysfsInfo { return ReadSysfs(wallpins.NitroSysfsDir) },
		LookPath:      exec.LookPath,
		RuntimePaths:  firecracker.DefaultRuntimePaths,
		GuestEFIPath:  DefaultGuestEFIPath,
		ArtefactFile:  paths.ArtefactFile,
		VerifySHA256:  chv.VerifyFileSHA256,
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

// DefaultGuestEFIPath returns the expected path for the EFI-stub guest kernel
// required by Nitro Sandboxes (ELF vmlinux cannot boot Nitro).
func DefaultGuestEFIPath() string {
	return filepath.Join(firecracker.DefaultRuntimePaths().Dir, wallpins.NitroKernelRuntimeName)
}

// ProbeWith checks whether this host can run AWS Nitro Sandboxes (spec 5.1).
func ProbeWith(ctx context.Context, d ProbeDeps) wall.Probe {
	facts := map[string]string{
		"transport": string(firecracker.TransportPCI),
		"device":    wallpins.NitroDevicePath,
	}
	p := wall.Probe{
		Driver: DriverName,
		Level:  wall.MicroVM,
		Facts:  facts,
	}
	if d.GOOS != "linux" {
		p.Reason = "Nitro Sandboxes require a Linux EC2 instance with /dev/nitro_enclaves"
		p.Fix = "use an EC2 instance launched with --enclave-options Enabled=true"
		return p
	}
	pins, err := firecracker.PinsForArch(d.GOARCH)
	if err != nil {
		p.Reason = fmt.Sprintf("architecture %s is not supported by Nitro Sandboxes", d.GOARCH)
		p.Fix = "use an amd64 or arm64 EC2 instance"
		return p
	}

	vcpus := 0
	if d.NumCPU != nil {
		vcpus = d.NumCPU()
	}
	if vcpus > 0 {
		facts["vcpus"] = strconv.Itoa(vcpus)
		facts["vcpu_budget"] = strconv.Itoa(vcpus * wallpins.NitroVCPUMultiplier)
	}

	var sysfs SysfsInfo
	if d.ReadSysfs != nil {
		sysfs = d.ReadSysfs()
		recordSysfsFacts(facts, sysfs)
	}

	if d.Stat == nil {
		d.Stat = os.Stat
	}
	if !probeDevice(&p, d) {
		return p
	}

	release := ""
	if d.KernelRelease != nil {
		release = strings.TrimSpace(d.KernelRelease())
	}
	if release != "" {
		facts["kernel"] = release
	}
	supported, inferred := IsSupportedHostKernel(release, sysfs)
	facts["kernel_supported"] = strconv.FormatBool(supported)
	if inferred {
		facts["kernel_inferred"] = "true"
	}
	if !supported {
		p.Reason = fmt.Sprintf("parent kernel %q does not advertise Nitro Sandbox support (need Amazon Linux 2023 kernel6.18 >= %s)", release, wallpins.NitroMinAL2023KernelRelease)
		p.Fix = "install Amazon Linux 2023 kernel6.18 (" + wallpins.NitroMinAL2023KernelRelease + " or later) and reboot"
		return p
	}

	if sysfs.HasPCIeSlots && sysfs.PCIeSlots > 0 && sysfs.PCIeSlots < wallpins.NitroMinSandboxPCIeSlots {
		p.Reason = fmt.Sprintf("Nitro PCIe slot limit is %d, below the %d slots needed for one sandbox", sysfs.PCIeSlots, wallpins.NitroMinSandboxPCIeSlots)
		p.Fix = brand.Name + " host add <host> --nitro-slots 16"
		return p
	}
	if sysfs.MemPoolBytes > 0 && sysfs.MemPoolBytes < int64(wallpins.NitroMinMemoryMiB)<<20 {
		p.Reason = fmt.Sprintf("Nitro reserved memory pool (%d MiB) is below the %d MiB minimum", sysfs.MemPoolBytes>>20, wallpins.NitroMinMemoryMiB)
		p.Fix = "raise nitro_enclaves.memory_mb on the parent instance kernel command line or set it to 0 for dynamic allocation"
		return p
	}

	mkfsPath, mkfsErr := chv.FindMkfsExt4(d.LookPath, d.Stat)
	if mkfsErr != nil {
		facts["mkfs_ext4"] = "missing"
		p.Reason = "mkfs.ext4 is not installed (needed to format session disks)"
		p.Fix = "sudo dnf install -y e2fsprogs"
		return p
	}
	facts["mkfs_ext4"] = mkfsPath

	vmmPath, ok := probeVMMBinary(&p, d, pins)
	if !ok {
		return p
	}
	ver, verr := probeVMMVersion(ctx, d, vmmPath, facts)
	if verr != nil {
		p.Reason = verr.Error()
		p.Fix = brand.HostBinary + " wall install firecracker"
		return p
	}
	p.Version = ver

	efiPath := ""
	if d.GuestEFIPath != nil {
		efiPath = d.GuestEFIPath()
	}
	if efiPath == "" || !pathExists(d.Stat, efiPath) {
		facts["guest_efi"] = "missing"
		p.Reason = "Nitro Sandboxes require an EFI-stub guest kernel (guest-efi); ELF vmlinux cannot boot Nitro"
		p.Fix = "install the pinned guest-efi kernel or use a KVM host until Nitro EC2 support is verified"
		return p
	}
	facts["guest_efi"] = efiPath
	if !d.LiveExecutionReady {
		uerr := stubUnavailableDetails()
		p.Reason = uerr.Message
		p.Fix = uerr.Hint
		return p
	}
	p.OK = true
	return p
}

func probeDevice(p *wall.Probe, d ProbeDeps) bool {
	if _, err := d.Stat(wallpins.NitroDevicePath); err != nil {
		p.Facts["nitro_present"] = "false"
		p.Reason = "Nitro Sandboxes require /dev/nitro_enclaves, and this host has none"
		p.Fix = "launch an EC2 instance with --enclave-options Enabled=true"
		return false
	}
	p.Facts["nitro_present"] = "true"
	if d.DeviceMeta != nil {
		meta := d.DeviceMeta(wallpins.NitroDevicePath)
		if meta.Mode != "" {
			p.Facts["device_mode"] = meta.Mode
		}
		if meta.Owner != "" {
			p.Facts["device_owner"] = meta.Owner
		}
		if meta.Group != "" {
			p.Facts["device_group"] = meta.Group
		}
	}
	if d.CheckDeviceRW != nil {
		if err := d.CheckDeviceRW(wallpins.NitroDevicePath); err != nil {
			p.Facts["nitro_usable"] = "false"
			username := ""
			if d.CurrentUser != nil {
				username = d.CurrentUser()
			}
			displayUser := username
			if displayUser == "" {
				displayUser = "$USER"
			}
			p.Reason = fmt.Sprintf("/dev/nitro_enclaves is not open to %s (%v)", displayUser, err)
			p.Fix = nitroAccessFix(username, hasBin(d.LookPath, "setfacl"))
			return false
		}
	}
	p.Facts["nitro_usable"] = "true"
	return true
}

func probeVMMBinary(p *wall.Probe, d ProbeDeps, pins firecracker.ArchPins) (string, bool) {
	rp := firecracker.RuntimePaths{}
	if d.RuntimePaths != nil {
		rp = d.RuntimePaths()
	}
	found := ""
	if d.ArtefactFile != nil && pins.VMM.SHA256 != "" {
		if cand := d.ArtefactFile(pins.VMM.SHA256); cand != "" && pathExists(d.Stat, cand) {
			found = cand
		}
	}
	if found == "" && rp.VMM != "" && pathExists(d.Stat, rp.VMM) {
		found = rp.VMM
	}
	if found == "" {
		p.Facts["vmm"] = "missing"
		p.Reason = fmt.Sprintf("firecracker (>= %s) is not installed in %s", MinFirecrackerVersion, rp.Dir)
		p.Fix = brand.HostBinary + " wall install firecracker"
		return "", false
	}
	if d.VerifySHA256 != nil && pins.VMM.SHA256 != "" {
		if err := d.VerifySHA256(found, pins.VMM.SHA256); err != nil {
			p.Facts["vmm"] = "digest_mismatch"
			p.Reason = "pinned firecracker in the artefact store failed SHA-256 verification"
			p.Fix = brand.HostBinary + " wall install firecracker"
			return "", false
		}
		p.Facts["vmm_sha256"] = pins.VMM.SHA256
	}
	p.Facts["vmm"] = found
	return found, true
}

func probeVMMVersion(ctx context.Context, d ProbeDeps, vmmPath string, facts map[string]string) (string, error) {
	if d.RunCmd == nil {
		return "", fmt.Errorf("cannot query %s --version: command runner unavailable", vmmPath)
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	out, err := d.RunCmd(tctx, vmmPath, "--version")
	cancel()
	if err != nil {
		return "", fmt.Errorf("run %s --version: %w", vmmPath, err)
	}
	ver := parseFirecrackerVersion(string(out))
	if ver == "" {
		return "", fmt.Errorf("firecracker version output from %s could not be parsed (Nitro requires %s or later)", vmmPath, MinFirecrackerVersion)
	}
	facts["vmm_version"] = ver
	if err := CheckVersionFloor(ver); err != nil {
		return "", err
	}
	return ver, nil
}

func parseFirecrackerVersion(out string) string {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if strings.EqualFold(f, "firecracker") && i+1 < len(fields) {
				cand := strings.TrimPrefix(fields[i+1], "v")
				if _, err := launch.ParseSemver(cand); err == nil {
					return cand
				}
			}
		}
		if len(fields) == 1 {
			cand := strings.TrimPrefix(fields[0], "v")
			if _, err := launch.ParseSemver(cand); err == nil {
				return cand
			}
		}
	}
	return ""
}

func nitroAccessFix(username string, hasSetfacl bool) string {
	if !hasSetfacl {
		return "install the acl package (sudo dnf install -y acl) so setfacl can grant access to " + wallpins.NitroDevicePath
	}
	aclArg := `u:"$USER":rw`
	if username != "" && username != "$USER" {
		if shellArg(username) != username || strings.ContainsAny(username, ":/") {
			aclArg = shellArg("u:" + username + ":rw")
		} else {
			aclArg = "u:" + username + ":rw"
		}
	}
	return "sudo setfacl -m " + aclArg + " " + wallpins.NitroDevicePath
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
