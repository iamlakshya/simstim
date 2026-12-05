package chv

import (
	"os"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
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
	return prepareVerifiedLaunchWith(cfg, false)
}

func prepareVerifiedLaunchWith(cfg VMConfig, disableJail bool) (*preparedLaunch, error) {
	shared, err := microvm.PrepareVerifiedLaunch(microvm.VerifyLaunchInput{
		VMMPath:        cfg.VMMPath,
		VMMVerify:      cfg.VMMVerify,
		KernelPath:     cfg.KernelPath,
		KernelVerify:   cfg.KernelVerify,
		RestoreDir:     cfg.RestoreDir,
		PassDiskFDs:    cfg.PassDiskFDs,
		Tools:          cfg.Tools,
		Image:          cfg.Image,
		AgentsDiskPath: cfg.AgentsDiskPath,
		DisableJail:    disableJail,
		OpenVerified:   openVerifiedFile,
		OpenReadOnly:   openReadOnlyFile,
	})
	if err != nil {
		return nil, err
	}
	launchCfg := cfg
	launchCfg.VMMPath = shared.VMMPath
	launchCfg.KernelPath = shared.KernelPath
	launchCfg.Tools = shared.Tools
	launchCfg.Image = shared.Image
	launchCfg.AgentsDiskPath = shared.AgentsDiskPath
	if shared.UseJailRule {
		// Linux rejects landlock_add_rule on MNT_INTERNAL memfd inodes with EBADFD
		// and Cloud Hypervisor's CLI rejects combining --landlock-rules with --restore;
		// rely on internal/jail's Landlock + namespaces + seccomp instead.
		launchCfg.SkipCHVLandlock = true
	}
	return &preparedLaunch{
		vmmExecPath: shared.VMMPath,
		cfg:         launchCfg,
		files:       shared.Files,
		vmmMode:     shared.VMMMode,
		kernelMode:  shared.KernelMode,
		useJailRule: shared.UseJailRule,
	}, nil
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
	if p.useJailRule {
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
