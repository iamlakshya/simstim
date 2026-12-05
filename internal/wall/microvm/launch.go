package microvm

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
)

// VerifyLaunchInput configures PrepareVerifiedLaunch for any KVM microvm VMM.
type VerifyLaunchInput struct {
	VMMPath        string
	VMMVerify      *supply.VerifiedSpec
	KernelPath     string
	KernelVerify   *supply.VerifiedSpec
	RestoreDir     string
	PassDiskFDs    bool
	Tools          DiskVerity
	Image          *DiskVerity
	AgentsDiskPath string
	DisableJail    bool // true only when the VMM runs directly without internal/jail

	// Optional test hooks; default to supply.OpenVerified and supply.OpenReadOnlyNoFollow.
	OpenVerified func(path string, spec supply.VerifiedSpec) (*supply.VerifiedFile, error)
	OpenReadOnly func(path string) (*os.File, error)
}

// PreparedLaunch holds the verified descriptors and rewritten /proc/self/fd/N
// paths for one VMM start (isolation spec 20.5).
type PreparedLaunch struct {
	VMMPath        string
	KernelPath     string
	Tools          DiskVerity
	Image          *DiskVerity
	AgentsDiskPath string
	Files          []*os.File
	VMMMode        supply.VerifyMode
	KernelMode     supply.VerifyMode
	UseJailRule    bool
}

// Close closes every file descriptor opened for the launch.
func (p *PreparedLaunch) Close() {
	if p == nil {
		return
	}
	for _, f := range p.files() {
		if f != nil {
			_ = f.Close()
		}
	}
	p.Files = nil
}

func (p *PreparedLaunch) files() []*os.File { return p.Files }

// PrepareVerifiedLaunch opens and verifies the VMM binary and guest kernel from
// the host store (via fs-verity or a sealed memfd copy) and opens read-only
// disk images as inherited descriptors so a rename or write in the store after
// verification changes nothing that runs (isolation spec 20.5).
func PrepareVerifiedLaunch(in VerifyLaunchInput) (*PreparedLaunch, error) {
	openVerified := in.OpenVerified
	if openVerified == nil {
		openVerified = supply.OpenVerified
	}
	openRO := in.OpenReadOnly
	if openRO == nil {
		openRO = supply.OpenReadOnlyNoFollow
	}

	p := &PreparedLaunch{
		VMMPath:        in.VMMPath,
		KernelPath:     in.KernelPath,
		Tools:          in.Tools,
		AgentsDiskPath: in.AgentsDiskPath,
	}
	if in.Image != nil {
		imgCopy := *in.Image
		p.Image = &imgCopy
	}
	ok := false
	defer func() {
		if !ok {
			p.Close()
		}
	}()

	addFD := func(f *os.File) string {
		fdNum := 3 + len(p.Files)
		p.Files = append(p.Files, f)
		return "/proc/self/fd/" + strconv.Itoa(fdNum)
	}

	// 1. Verify VMM binary (fs-verity or sealed memfd) and exec from /proc/self/fd/N.
	// When launching inside internal/jail, allow a sealed MFD_NOEXEC_SEAL memfd
	// fallback under vm.memfd_noexec=2 so neither the supervisor nor dumpable
	// bwrap ever holds a mutable O_TMPFILE; non-dumpable jail-exec stages it
	// right before execve.
	if in.VMMVerify != nil {
		vmmSpec := *in.VMMVerify
		if !in.DisableJail {
			vmmSpec.AllowNonExecMemfd = true
		}
		vf, err := openVerified(in.VMMPath, vmmSpec)
		if err != nil {
			return nil, err
		}
		p.VMMMode = vf.Mode
		p.VMMPath = addFD(vf.File)
	}

	// 2. Verify guest kernel (fs-verity or sealed memfd) and pass /proc/self/fd/K.
	// On restore, the kernel is already resident in guest memory; keep fd K
	// occupied with /dev/null so subsequent disk descriptor numbers stay stable
	// without copying ~39 MiB of vmlinux into a non-reclaimable sealed memfd.
	if in.KernelVerify != nil {
		if in.RestoreDir != "" {
			nf, err := os.Open(os.DevNull)
			if err != nil {
				return nil, fmt.Errorf("sandbox_boot: open null placeholder for restore kernel fd: %w", err)
			}
			p.KernelPath = addFD(nf)
		} else {
			kernSpec := *in.KernelVerify
			kernSpec.NoExec = true
			kf, err := openVerified(in.KernelPath, kernSpec)
			if err != nil {
				return nil, err
			}
			p.KernelMode = kf.Mode
			p.KernelPath = addFD(kf.File)
			if kf.Mode == supply.VerifySealedMemfd {
				p.UseJailRule = true
			}
		}
	}

	// 3. Open read-only disk images (tools, user rootfs, agents disk) as descriptors
	// so a store rename after open cannot swap the image (spec 20.5). Detect the
	// tools filesystem type before rewriting its path to /proc/self/fd/D.
	if in.PassDiskFDs || in.VMMVerify != nil || in.KernelVerify != nil {
		if err := openReadOnlyDiskFDs(p, openRO, addFD); err != nil {
			return nil, err
		}
	}

	if in.RestoreDir != "" {
		p.UseJailRule = true
	}

	ok = true
	return p, nil
}

func openReadOnlyDiskFDs(p *PreparedLaunch, openRO func(string) (*os.File, error), addFD func(*os.File) string) error {
	if p.Tools.Path != "" && !IsProcFD(p.Tools.Path) {
		if err := validateToolsFSType(p.Tools.FSType); err != nil {
			return fmt.Errorf("sandbox_boot: %w", err)
		}
		tf, err := openRO(p.Tools.Path)
		if err != nil {
			return fmt.Errorf("sandbox_boot: open tools disk: %w", err)
		}
		if p.Tools.FSType == "" {
			if hasExt4MagicReader(tf) {
				p.Tools.FSType = "ext4"
			} else {
				p.Tools.FSType = "erofs"
			}
		}
		p.Tools.Path = addFD(tf)
	}
	if p.Image != nil && p.Image.Path != "" && !IsProcFD(p.Image.Path) {
		imf, err := openRO(p.Image.Path)
		if err != nil {
			return fmt.Errorf("sandbox_boot: open root image disk: %w", err)
		}
		p.Image.Path = addFD(imf)
	}
	if p.AgentsDiskPath != "" && !IsProcFD(p.AgentsDiskPath) {
		af, err := openRO(p.AgentsDiskPath)
		if err != nil {
			return fmt.Errorf("sandbox_boot: open agents disk: %w", err)
		}
		p.AgentsDiskPath = addFD(af)
	}
	return nil
}

// IsProcFD reports whether p names an inherited descriptor under /proc/self/fd/.
func IsProcFD(p string) bool {
	return strings.HasPrefix(p, "/proc/self/fd/")
}

// PrepareSpecDefaults resolves default CPU count, memory limit, session disk
// ceiling and optional rootfs DiskVerity from a wall.Spec.
func PrepareSpecDefaults(spec wall.Spec) (cpus int, mem, diskMax int64, img *DiskVerity) {
	cpus = spec.CPUs
	if cpus <= 0 {
		cpus = 2
	}
	mem = spec.MemoryMax
	if mem <= 0 {
		mem = 1 << 30
	}
	diskMax = spec.DiskMax
	if diskMax <= 0 {
		diskMax = DefaultSessionDiskBytes
	}
	if spec.Image != nil && spec.Image.Path != "" {
		img = &DiskVerity{
			Path:          spec.Image.Path,
			RootHash:      spec.Image.RootHash,
			DataBlocks:    spec.Image.DataBlocks,
			HasSuperblock: true,
		}
	}
	return cpus, mem, diskMax, img
}
