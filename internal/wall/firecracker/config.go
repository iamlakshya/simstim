package firecracker

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

// Transport selects the virtio transport passed to Firecracker (spec 21.5).
// The firecracker driver always uses TransportMMIO (default) and never passes
// --enable-pci; P6.4's nitro driver passes TransportPCI through the shared client.
type Transport string

const (
	// TransportMMIO is Firecracker's default MMIO transport (never passes --enable-pci).
	TransportMMIO Transport = "mmio"
	// TransportPCI opts into virtio-pci (--enable-pci), reserved for callers such as P6.4 nitro.
	TransportPCI Transport = "pci"
)

// ConfigPath returns the path to a session's Firecracker config file
// (<SessionDir>/fc.json, spec 21.5).
func ConfigPath(id string) string {
	return filepath.Join(paths.SessionDir(id), "fc.json")
}

// VMConfig holds every parameter needed to write <SessionDir>/fc.json and build
// Firecracker's argv and VMM jail specification (isolation spec 21.5).
type VMConfig struct {
	VMMPath         string
	ConfigPath      string // path to <SessionDir>/fc.json
	APISocket       string
	VsockSocket     string
	KernelPath      string
	CPUs            int
	MemoryBytes     int64
	Tools           microvm.DiskVerity
	Image           *microvm.DiskVerity  // nil only for tools-only self-test boot
	AgentsDiskPath  string               // optional read-only EROFS/ext4 agents disk
	SessionDiskPath string               // optional writable ext4 session disk
	SerialConsole   bool                 // false in normal sessions; true only for boot self-test
	InitArgs        []string             // defaults to ["wall-init"]
	Transport       Transport            // defaults to TransportMMIO; firecracker driver forbids TransportPCI
	VMMVerify       *supply.VerifiedSpec // optional P4.2 execution-time digest check for Firecracker binary
	KernelVerify    *supply.VerifiedSpec // optional P4.2 execution-time digest check for guest kernel
	PassDiskFDs     bool                 // pass read-only disk images via /proc/self/fd/N
	RestoreDir      string               // when set, restore VM memory and state from this snapshot directory (DX 17)
}

// VmmConfig is Firecracker's single-file --config-file JSON layout (v1.18.0).
// Network interfaces are intentionally omitted: microvms have no NIC (spec 21.5).
type VmmConfig struct {
	BootSource    BootSourceConfig `json:"boot-source"`
	Drives        []DriveConfig    `json:"drives"`
	MachineConfig MachineConfig    `json:"machine-config"`
	Vsock         VsockConfig      `json:"vsock"`
	Balloon       *BalloonConfig   `json:"balloon,omitempty"`
	Entropy       *EntropyConfig   `json:"entropy,omitempty"`
}

// BootSourceConfig configures Firecracker's guest kernel and command line.
type BootSourceConfig struct {
	KernelImagePath string `json:"kernel_image_path"`
	BootArgs        string `json:"boot_args"`
}

// DriveConfig configures one Firecracker virtio-blk drive.
type DriveConfig struct {
	DriveID      string `json:"drive_id"`
	PathOnHost   string `json:"path_on_host"`
	IsRootDevice bool   `json:"is_root_device"`
	IsReadOnly   bool   `json:"is_read_only"`
	CacheType    string `json:"cache_type,omitempty"`
	IOEngine     string `json:"io_engine,omitempty"`
}

// MachineConfig configures Firecracker's vCPU count and guest memory.
type MachineConfig struct {
	VCPUCount  int   `json:"vcpu_count"`
	MemSizeMiB int64 `json:"mem_size_mib"`
	SMT        bool  `json:"smt"`
}

// VsockConfig configures Firecracker's hybrid virtio-vsock Unix socket.
type VsockConfig struct {
	GuestCID uint32 `json:"guest_cid"`
	UDSPath  string `json:"uds_path"`
}

// BalloonConfig configures Firecracker's virtio-balloon with free page reporting.
type BalloonConfig struct {
	AmountMiB         int  `json:"amount_mib"`
	DeflateOnOOM      bool `json:"deflate_on_oom"`
	FreePageReporting bool `json:"free_page_reporting"`
}

// EntropyConfig enables Firecracker's virtio-rng entropy device.
type EntropyConfig struct{}

// BuildVmmConfig validates cfg and builds Firecracker's JSON configuration.
// Drives are attached strictly in order with is_root_device=false so /dev/vda
// is tools, /dev/vdb is image (when set), and any agents/session disks follow
// with explicit --agents-dev/--session-dev flags passed to wall-init.
func BuildVmmConfig(cfg VMConfig) (VmmConfig, error) {
	if err := microvm.CheckSafePath("kernel", cfg.KernelPath); err != nil {
		return VmmConfig{}, err
	}
	if err := microvm.CheckSafePath("vsock socket", cfg.VsockSocket); err != nil {
		return VmmConfig{}, err
	}
	if cfg.CPUs < 1 {
		return VmmConfig{}, fmt.Errorf("cpus must be at least 1, got %d. Try: set cpus >= 1", cfg.CPUs)
	}
	memMiB, err := microvm.GuestMemoryMiB(cfg.MemoryBytes)
	if err != nil {
		return VmmConfig{}, err
	}

	drives := make([]DriveConfig, 0, 4)
	drives = append(drives, DriveConfig{
		DriveID:      "tools",
		PathOnHost:   cfg.Tools.Path,
		IsRootDevice: false,
		IsReadOnly:   true,
		CacheType:    "Unsafe",
		IOEngine:     "Sync",
	})
	nextIdx := 1
	if cfg.Image != nil {
		drives = append(drives, DriveConfig{
			DriveID:      "image",
			PathOnHost:   cfg.Image.Path,
			IsRootDevice: false,
			IsReadOnly:   true,
			CacheType:    "Unsafe",
			IOEngine:     "Sync",
		})
		nextIdx++
	}

	var agentsDev, sessionDev string
	if cfg.AgentsDiskPath != "" {
		if err := microvm.CheckSafePath("agents disk", cfg.AgentsDiskPath); err != nil {
			return VmmConfig{}, err
		}
		agentsDev = virtioBlockDevName(nextIdx)
		drives = append(drives, DriveConfig{
			DriveID:      "agents",
			PathOnHost:   cfg.AgentsDiskPath,
			IsRootDevice: false,
			IsReadOnly:   true,
			CacheType:    "Unsafe",
			IOEngine:     "Sync",
		})
		nextIdx++
	}
	if cfg.SessionDiskPath != "" {
		if err := microvm.CheckSafePath("session disk", cfg.SessionDiskPath); err != nil {
			return VmmConfig{}, err
		}
		sessionDev = virtioBlockDevName(nextIdx)
		drives = append(drives, DriveConfig{
			DriveID:      "session",
			PathOnHost:   cfg.SessionDiskPath,
			IsRootDevice: false,
			IsReadOnly:   false,
			CacheType:    "Writeback",
			IOEngine:     "Sync",
		})
	}

	initArgs := buildInitArgs(cfg.InitArgs, agentsDev, sessionDev)
	baseCmdline, err := microvm.BuildKernelCmdline(microvm.CmdlineConfig{
		Tools:         cfg.Tools,
		Image:         cfg.Image,
		SerialConsole: cfg.SerialConsole,
		InitArgs:      initArgs,
	})
	if err != nil {
		return VmmConfig{}, err
	}
	bootArgs := buildBootArgs(cfg, baseCmdline)

	return VmmConfig{
		BootSource: BootSourceConfig{
			KernelImagePath: cfg.KernelPath,
			BootArgs:        bootArgs,
		},
		Drives: drives,
		MachineConfig: MachineConfig{
			VCPUCount:  cfg.CPUs,
			MemSizeMiB: memMiB,
			SMT:        false,
		},
		Vsock: VsockConfig{
			GuestCID: microvm.DefaultVsockCID,
			UDSPath:  cfg.VsockSocket,
		},
		Balloon: &BalloonConfig{
			AmountMiB:         0,
			DeflateOnOOM:      true,
			FreePageReporting: true,
		},
		Entropy: &EntropyConfig{},
	}, nil
}

// MarshalVmmConfig encodes BuildVmmConfig(cfg) as indented JSON.
func MarshalVmmConfig(cfg VMConfig) ([]byte, error) {
	vc, err := BuildVmmConfig(cfg)
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(vc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode firecracker config: %w", err)
	}
	return append(b, '\n'), nil
}

// BuildArgv constructs Firecracker's argv (excluding argv[0]) per spec 21.5:
//
//	--config-file <SessionDir>/fc.json --api-sock <VMMSocket(id)>
//
// It appends --enable-pci ONLY when cfg.Transport == TransportPCI. The
// firecracker driver always leaves Transport at TransportMMIO so --enable-pci
// is never passed.
func BuildArgv(cfg VMConfig) ([]string, error) {
	if err := microvm.CheckSafePath("config file", cfg.ConfigPath); err != nil {
		return nil, err
	}
	if err := microvm.CheckSafePath("api socket", cfg.APISocket); err != nil {
		return nil, err
	}
	tr := cfg.Transport
	if tr == "" {
		tr = TransportMMIO
	}
	if tr != TransportMMIO && tr != TransportPCI {
		return nil, fmt.Errorf("unsupported firecracker transport %q. Try: use mmio or pci", tr)
	}
	argv := []string{
		"--config-file", cfg.ConfigPath,
		"--api-sock", cfg.APISocket,
	}
	if tr == TransportPCI {
		argv = append(argv, "--enable-pci")
	}
	return argv, nil
}

// BuildRestoreArgv constructs Firecracker's argv for restoring a VM snapshot
// via PUT /snapshot/load (decision 0067, DX 17). No --config-file is passed
// because the snapshot supplies the full machine and device configuration.
func BuildRestoreArgv(cfg VMConfig) ([]string, error) {
	if err := microvm.CheckSafePath("api socket", cfg.APISocket); err != nil {
		return nil, err
	}
	if err := microvm.CheckSafePath("restore directory", cfg.RestoreDir); err != nil {
		return nil, err
	}
	tr := cfg.Transport
	if tr == "" {
		tr = TransportMMIO
	}
	if tr != TransportMMIO && tr != TransportPCI {
		return nil, fmt.Errorf("unsupported firecracker transport %q. Try: use mmio or pci", tr)
	}
	argv := []string{"--api-sock", cfg.APISocket}
	if tr == TransportPCI {
		argv = append(argv, "--enable-pci")
	}
	return argv, nil
}

// VMMJailSpec builds the internal/jail.Spec confining Firecracker in the same
// vmm jail as Cloud Hypervisor (no network, minimal mount namespace, Landlock,
// seccomp, no core dumps, no Firecracker jailer; spec 5.6 and 21.5).
func VMMJailSpec(cfg VMConfig, vmmBin string, vmmArgv []string) jail.Spec {
	roPaths := make([]string, 0, 6)
	addRO := func(p string) {
		if p != "" && !microvm.IsProcFD(p) {
			roPaths = append(roPaths, p)
		}
	}
	addRO(vmmBin)
	addRO(cfg.KernelPath)
	if cfg.RestoreDir == "" {
		addRO(cfg.ConfigPath)
	}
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

func buildBootArgs(cfg VMConfig, baseCmdline string) string {
	prefix := []string{"reboot=k", "panic=1"}
	if cfg.Transport != TransportPCI {
		prefix = append(prefix, "pci=off")
	}
	if !cfg.SerialConsole {
		prefix = append(prefix, "8250.nr_uarts=0")
	}
	return strings.Join(prefix, " ") + " " + baseCmdline
}

func buildInitArgs(in []string, agentsDev, sessionDev string) []string {
	var out []string
	if len(in) == 0 {
		out = []string{"wall-init"}
	} else {
		out = append([]string(nil), in...)
	}
	if !slices.Contains(out, "--poweroff-reboot") {
		out = append(out, "--poweroff-reboot")
	}
	if agentsDev != "" {
		out = append(out, "--agents-dev="+agentsDev)
	}
	if sessionDev != "" {
		out = append(out, "--session-dev="+sessionDev)
	}
	return out
}

func virtioBlockDevName(idx int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	if idx < 0 || idx >= len(letters) {
		return ""
	}
	return "vd" + letters[idx:idx+1]
}
