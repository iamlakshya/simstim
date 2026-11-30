package chv

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/supply"
)

// openVerifiedFile verifies a runtime file from the host store via fs-verity or
// a sealed memfd copy. Tests replace it to inject fs-verity/memfd behavior.
var openVerifiedFile = supply.OpenVerified

// openReadOnlyFile opens a read-only disk image via os.Root + O_NOFOLLOW.
var openReadOnlyFile = supply.OpenReadOnlyNoFollow

// preparedLaunch holds the verified descriptors, rewritten VMConfig and jail
// configuration for one Cloud Hypervisor start (isolation spec 20.5).
type preparedLaunch struct {
	vmmExecPath string
	cfg         VMConfig
	files       []*os.File
	vmmMode     supply.VerifyMode
	kernelMode  supply.VerifyMode
	useJailRule bool
}

// Close closes every file descriptor opened for the launch.
func (p *preparedLaunch) Close() {
	if p == nil {
		return
	}
	for _, f := range p.files {
		if f != nil {
			_ = f.Close()
		}
	}
	p.files = nil
}

// prepareVerifiedLaunch opens and verifies the VMM binary and guest kernel from
// the host store (via fs-verity or a sealed memfd copy) and opens read-only
// disk images as inherited descriptors so a rename or write in the store after
// verification changes nothing that runs (isolation spec 20.5).
func prepareVerifiedLaunch(cfg VMConfig) (*preparedLaunch, error) {
	launchCfg := cfg
	p := &preparedLaunch{
		vmmExecPath: cfg.VMMPath,
		cfg:         launchCfg,
	}
	ok := false
	defer func() {
		if !ok {
			p.Close()
		}
	}()

	addFD := func(f *os.File) string {
		fdNum := 3 + len(p.files)
		p.files = append(p.files, f)
		return "/proc/self/fd/" + strconv.Itoa(fdNum)
	}

	// 1. Verify VMM binary (fs-verity or sealed memfd) and exec from /proc/self/fd/N.
	if cfg.VMMVerify != nil {
		vf, err := openVerifiedFile(cfg.VMMPath, *cfg.VMMVerify)
		if err != nil {
			return nil, err
		}
		p.vmmMode = vf.Mode
		p.vmmExecPath = addFD(vf.File)
		launchCfg.VMMPath = p.vmmExecPath
	}

	// 2. Verify guest kernel (fs-verity or sealed memfd) and pass --kernel /proc/self/fd/K.
	// On --restore, the kernel is already resident in guest memory and Cloud
	// Hypervisor does not boot --kernel; keep fd K occupied with /dev/null so
	// subsequent read-only disk descriptors (/proc/self/fd/5..) match the FD
	// numbers recorded in memory/config.json without copying ~39 MiB of vmlinux
	// into a non-reclaimable sealed memfd inside the session cgroup.
	if cfg.KernelVerify != nil {
		if cfg.RestoreDir != "" {
			nf, err := os.Open(os.DevNull)
			if err != nil {
				return nil, fmt.Errorf("sandbox_boot: open null placeholder for restore kernel fd: %w", err)
			}
			launchCfg.KernelPath = addFD(nf)
		} else {
			kf, err := openVerifiedFile(cfg.KernelPath, *cfg.KernelVerify)
			if err != nil {
				return nil, err
			}
			p.kernelMode = kf.Mode
			launchCfg.KernelPath = addFD(kf.File)
			// Linux rejects landlock_add_rule on MNT_INTERNAL memfd inodes with EBADFD
			// (errno 77), which causes Cloud Hypervisor's internal --landlock to fail
			// during vm_create when --kernel is a memfd. Rely on internal/jail's own
			// Landlock + namespaces + seccomp instead on the sealed-copy path.
			if kf.Mode == supply.VerifySealedMemfd {
				launchCfg.SkipCHVLandlock = true
				p.useJailRule = true
			}
		}
	}

	// 3. Open read-only disk images (tools, user rootfs, agents disk) as descriptors
	// so a store rename after open cannot swap the image (spec 20.5). Detect the
	// tools filesystem type before rewriting its path to /proc/self/fd/D.
	if cfg.PassDiskFDs || cfg.VMMVerify != nil || cfg.KernelVerify != nil {
		if err := openReadOnlyDiskFDs(&launchCfg, addFD); err != nil {
			return nil, err
		}
	}

	if cfg.RestoreDir != "" {
		// On --restore, Cloud Hypervisor's CLI rejects combining --landlock-rules
		// without --kernel; enforce Landlock through internal/jail instead so the
		// restored VMM stays confined and can also take subsequent snapshots.
		launchCfg.SkipCHVLandlock = true
		p.useJailRule = true
	}

	p.cfg = launchCfg
	ok = true
	return p, nil
}

// buildJailSpec builds the jail.Spec for this launch, passing all verified
// descriptors in Spec.Files and layering explicit Landlock rules when
// Cloud Hypervisor's internal --landlock is bypassed for a memfd kernel or
// memory snapshot restore.
func (p *preparedLaunch) buildJailSpec(vmmArgv []string, opts SandboxOptions) jail.Spec {
	js := VMMJailSpec(p.cfg, p.vmmExecPath, vmmArgv)
	js.BwrapPath = opts.BwrapPath
	js.ExecHelper = opts.ExecHelper
	js.Files = p.files
	if p.useJailRule && opts.ExecHelper != "" {
		js.Rules = append(js.Rules, jail.PathRule{Path: "/dev/kvm", Write: true, IoctlDev: true})
		for _, rw := range []string{p.cfg.APISocket, p.cfg.VsockSocket, p.cfg.SessionDiskPath} {
			if rw != "" {
				js.Rules = append(js.Rules, jail.PathRule{Path: filepath.Dir(rw), Write: true})
			}
		}
		if p.cfg.RestoreDir != "" {
			js.Rules = append(js.Rules, jail.PathRule{Path: p.cfg.RestoreDir, Write: true})
		}
	}
	return js
}

func openReadOnlyDiskFDs(launchCfg *VMConfig, addFD func(*os.File) string) error {
	if launchCfg.Tools.Path != "" && !isProcFD(launchCfg.Tools.Path) {
		launchCfg.Tools.FSType = toolsFSType(launchCfg.Tools)
		tf, err := openReadOnlyFile(launchCfg.Tools.Path)
		if err != nil {
			return fmt.Errorf("sandbox_boot: open tools disk: %w", err)
		}
		launchCfg.Tools.Path = addFD(tf)
	}
	if launchCfg.Image != nil && launchCfg.Image.Path != "" && !isProcFD(launchCfg.Image.Path) {
		imgCopy := *launchCfg.Image
		imf, err := openReadOnlyFile(imgCopy.Path)
		if err != nil {
			return fmt.Errorf("sandbox_boot: open root image disk: %w", err)
		}
		imgCopy.Path = addFD(imf)
		launchCfg.Image = &imgCopy
	}
	if launchCfg.AgentsDiskPath != "" && !isProcFD(launchCfg.AgentsDiskPath) {
		af, err := openReadOnlyFile(launchCfg.AgentsDiskPath)
		if err != nil {
			return fmt.Errorf("sandbox_boot: open agents disk: %w", err)
		}
		launchCfg.AgentsDiskPath = addFD(af)
	}
	return nil
}

func isProcFD(p string) bool {
	return strings.HasPrefix(p, "/proc/self/fd/")
}
