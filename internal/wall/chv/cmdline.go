package chv

import (
	"fmt"
	"path/filepath"
	"strconv"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

// VMConfig holds every parameter needed to construct the Cloud Hypervisor
// command line and guest kernel command line (isolation spec 20.3).
type VMConfig struct {
	VMMPath         string
	CHRemotePath    string
	APISocket       string
	VsockSocket     string
	KernelPath      string
	CPUs            int
	MemoryBytes     int64
	Tools           microvm.DiskVerity
	Image           *microvm.DiskVerity  // nil only for tools-only self-test boot (spec 20.1)
	AgentsDiskPath  string               // optional read-only EROFS/ext4 agents disk (serial=agents)
	SessionDiskPath string               // optional writable ext4 session disk (serial=session)
	SessionDirect   bool                 // direct=on on session disk (spec 20.3)
	SerialConsole   bool                 // false in normal sessions; true only for boot self-test (spec 20.1)
	InitArgs        []string             // defaults to ["wall-init"]
	VMMVerify       *supply.VerifiedSpec // when set, verify VMM and exec via /proc/self/fd/N (spec 20.5)
	KernelVerify    *supply.VerifiedSpec // when set, verify kernel and pass --kernel /proc/self/fd/K (spec 20.5)
	PassDiskFDs     bool                 // open read-only disks as descriptors passed via /proc/self/fd/D (spec 20.5)
	SkipCHVLandlock bool                 // omit --landlock when kernel is a sealed memfd (jail enforces Landlock)
	RestoreDir      string               // when set, restore VM memory and state from this snapshot directory (DX 17)
}

// BuildKernelCmdline builds the guest kernel command line from cfg (spec 20.3).
func BuildKernelCmdline(cfg VMConfig) (string, error) {
	return microvm.BuildKernelCmdline(microvm.CmdlineConfig{
		Tools:         cfg.Tools,
		Image:         cfg.Image,
		SerialConsole: cfg.SerialConsole,
		InitArgs:      cfg.InitArgs,
	})
}

// BuildArgv constructs the full argv (excluding argv[0]) for Cloud Hypervisor
// v55.0 (isolation spec 20.3). Every disk sets image_type=raw and
// backing_files=off, there is no --net device, and --seccomp true --landlock
// are always enabled.
func BuildArgv(cfg VMConfig) ([]string, error) {
	if err := microvm.CheckSafePath("api socket", cfg.APISocket); err != nil {
		return nil, err
	}
	if err := microvm.CheckSafePath("vsock socket", cfg.VsockSocket); err != nil {
		return nil, err
	}
	if err := microvm.CheckSafePath("kernel", cfg.KernelPath); err != nil {
		return nil, err
	}
	if cfg.CPUs < 1 {
		return nil, fmt.Errorf("cpus must be at least 1, got %d. Try: set cpus >= 1", cfg.CPUs)
	}
	memMiB, err := microvm.GuestMemoryMiB(cfg.MemoryBytes)
	if err != nil {
		return nil, err
	}
	cmdline, err := BuildKernelCmdline(cfg)
	if err != nil {
		return nil, err
	}

	disks := make([]string, 0, 4)
	disks = append(disks, rawDiskArg(cfg.Tools.Path, "tools", true, true, false))
	if cfg.Image != nil {
		disks = append(disks, rawDiskArg(cfg.Image.Path, "image", true, true, false))
	}
	if cfg.AgentsDiskPath != "" {
		if err := microvm.CheckSafePath("agents disk", cfg.AgentsDiskPath); err != nil {
			return nil, err
		}
		disks = append(disks, rawDiskArg(cfg.AgentsDiskPath, "agents", true, true, false))
	}
	if cfg.SessionDiskPath != "" {
		if err := microvm.CheckSafePath("session disk", cfg.SessionDiskPath); err != nil {
			return nil, err
		}
		disks = append(disks, rawDiskArg(cfg.SessionDiskPath, "session", false, cfg.SessionDirect, true))
	}

	serialMode := "off"
	if cfg.SerialConsole {
		serialMode = "tty"
	}

	argv := make([]string, 0, 20+len(disks))
	argv = append(argv,
		"--api-socket", "path="+cfg.APISocket,
		"--kernel", cfg.KernelPath,
		"--cmdline", cmdline,
		"--cpus", "boot="+strconv.Itoa(cfg.CPUs),
		"--memory", "size="+strconv.FormatInt(memMiB, 10)+"M",
		"--balloon", "size=0,free_page_reporting=on",
		"--disk",
	)
	argv = append(argv, disks...)
	argv = append(argv,
		"--vsock", fmt.Sprintf("cid=%d,socket=%s", microvm.DefaultVsockCID, cfg.VsockSocket),
		"--serial", serialMode,
		"--console", "off",
		"--seccomp", "true",
	)
	if !cfg.SkipCHVLandlock {
		argv = append(argv, "--landlock")
		if cfg.SessionDiskPath != "" {
			argv = append(argv, "--landlock-rules", "path="+filepath.Dir(cfg.SessionDiskPath)+",access=rw")
		}
	}
	return argv, nil
}

// BuildRestoreArgv constructs Cloud Hypervisor v55.0's argv for restoring a
// paused VM snapshot from cfg.RestoreDir (decision 0067, DX 17).
func BuildRestoreArgv(cfg VMConfig) ([]string, error) {
	if err := microvm.CheckSafePath("api socket", cfg.APISocket); err != nil {
		return nil, err
	}
	if err := microvm.CheckSafePath("restore directory", cfg.RestoreDir); err != nil {
		return nil, err
	}
	return []string{
		"--api-socket", "path=" + cfg.APISocket,
		"--restore", "source_url=file://" + cfg.RestoreDir + ",memory_restore_mode=copyonwrite,resume=true",
		"--seccomp", "true",
	}, nil
}

func rawDiskArg(path, serial string, readonly, direct, sparse bool) string {
	b := "path=" + path +
		",readonly=" + onOff(readonly) +
		",direct=" + onOff(direct) +
		",image_type=raw,backing_files=off"
	if sparse {
		b += ",sparse=on"
	}
	return b + ",serial=" + serial
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

// VMMJailSpec builds the internal/jail.Spec that confines Cloud Hypervisor
// with no network, /dev/kvm, read-only boot artefacts and read-write socket
// and session directories (isolation spec 5.6 and 20.3).
func VMMJailSpec(cfg VMConfig, vmmBin string, vmmArgv []string) jail.Spec {
	roPaths := make([]string, 0, 5)
	addRO := func(p string) {
		if p != "" && !microvm.IsProcFD(p) {
			roPaths = append(roPaths, p)
		}
	}
	addRO(vmmBin)
	addRO(cfg.KernelPath)
	addRO(cfg.Tools.Path)
	if cfg.Image != nil {
		addRO(cfg.Image.Path)
	}
	addRO(cfg.AgentsDiskPath)

	rwDirs := make([]string, 0, 4)
	addRWDir := func(p string) {
		if p != "" {
			rwDirs = append(rwDirs, filepath.Dir(p))
		}
	}
	addRWDir(cfg.APISocket)
	addRWDir(cfg.VsockSocket)
	addRWDir(cfg.SessionDiskPath)
	if cfg.RestoreDir != "" {
		rwDirs = append(rwDirs, cfg.RestoreDir)
	}

	argv := make([]string, 0, 1+len(vmmArgv))
	argv = append(argv, vmmBin)
	argv = append(argv, vmmArgv...)
	return jail.VMMSpec(argv, roPaths, rwDirs)
}

// WrapBwrap wraps vmmBin and vmmArgv in bubblewrap confinement arguments.
func WrapBwrap(cfg VMConfig, vmmBin string, vmmArgv []string) []string {
	args, err := jail.BuildBwrapArgs(VMMJailSpec(cfg, vmmBin, vmmArgv))
	if err != nil {
		return nil
	}
	return args
}
