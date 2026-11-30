// Package nitro implements the AWS Nitro Sandboxes microvm wall driver on EC2
// (isolation spec 5.1, 11, 21.5). It reuses internal/wall/firecracker's shared
// client and config builders with TransportPCI (--enable-pci), direct enclave
// mode (floating vCPUs, no NSM attestation), no balloon, no network interface
// and a /dev/nitro_enclaves VMM jail.
package nitro

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/iamlakshya/simstim/internal/jail"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// DriverName is the registered wall driver name for AWS Nitro Sandboxes.
const DriverName = wallpins.NitroDriverName

// MinFirecrackerVersion is the minimum Firecracker release for Nitro Sandboxes.
const MinFirecrackerVersion = wallpins.NitroMinFirecrackerVersion

// MaxDrives is the maximum number of virtio-blk drives attached to one Nitro
// Sandbox (tools, image, agents and session).
const MaxDrives = 4

// EnclaveConfig configures Firecracker's Nitro direct-mode enclave block.
type EnclaveConfig struct {
	EnclaveType string `json:"enclave_type"`
}

// VmmConfig is Firecracker's single-file --config-file JSON layout for Nitro
// Sandboxes (Firecracker >= 1.18.0 with --enable-pci). Network interfaces and
// virtio-balloon are intentionally absent: Nitro donates guest memory whole in
// 2 MiB steps (>= 64 MiB) for the life of the sandbox.
type VmmConfig struct {
	BootSource    firecracker.BootSourceConfig `json:"boot-source"`
	Drives        []firecracker.DriveConfig    `json:"drives"`
	MachineConfig firecracker.MachineConfig    `json:"machine-config"`
	Vsock         firecracker.VsockConfig      `json:"vsock"`
	Entropy       *firecracker.EntropyConfig   `json:"entropy,omitempty"`
	Enclave       *EnclaveConfig               `json:"enclave"`
}

// PCIeSlotsNeeded returns the number of Nitro PCIe slots needed for driveCount
// virtio-blk drives plus virtio-vsock and virtio-rng.
func PCIeSlotsNeeded(driveCount int) int {
	if driveCount < 1 {
		driveCount = 1
	}
	return driveCount + 2
}

// BuildVmmConfig validates cfg and builds Firecracker's PCI-only direct-mode
// Nitro configuration. It reuses firecracker.BuildVmmConfig with TransportPCI,
// enforces Nitro's >= 64 MiB / 2 MiB-aligned memory donation rule, strips the
// virtio-balloon device, and attaches the Nitro enclave block.
func BuildVmmConfig(cfg firecracker.VMConfig) (VmmConfig, error) {
	memMiB, err := NormalizeMemoryMiB(cfg.MemoryBytes)
	if err != nil {
		return VmmConfig{}, err
	}
	cfg.MemoryBytes = memMiB << 20
	cfg.Transport = firecracker.TransportPCI

	base, err := firecracker.BuildVmmConfig(cfg)
	if err != nil {
		return VmmConfig{}, err
	}
	if len(base.Drives) > MaxDrives {
		return VmmConfig{}, fmt.Errorf("nitro sandbox accepts at most %d virtio-blk drives, got %d. Try: reduce attached disks", MaxDrives, len(base.Drives))
	}
	base.MachineConfig.MemSizeMiB = memMiB
	return VmmConfig{
		BootSource:    base.BootSource,
		Drives:        base.Drives,
		MachineConfig: base.MachineConfig,
		Vsock:         base.Vsock,
		Entropy:       base.Entropy,
		Enclave:       &EnclaveConfig{EnclaveType: "Nitro"},
	}, nil
}

// MarshalVmmConfig encodes BuildVmmConfig(cfg) as indented JSON.
func MarshalVmmConfig(cfg firecracker.VMConfig) ([]byte, error) {
	vc, err := BuildVmmConfig(cfg)
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(vc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode nitro firecracker config: %w", err)
	}
	return append(b, '\n'), nil
}

// BuildArgv constructs Firecracker's argv for Nitro Sandboxes via the shared
// firecracker.BuildArgv helper, always opting into virtio-pci (--enable-pci).
func BuildArgv(cfg firecracker.VMConfig) ([]string, error) {
	cfg.Transport = firecracker.TransportPCI
	return firecracker.BuildArgv(cfg)
}

// VMMJailSpec builds the internal/jail.Spec confining Firecracker for Nitro:
// no network, /dev/nitro_enclaves device bind (never /dev/kvm), read-only
// artefacts and read-write socket/session directories.
func VMMJailSpec(cfg firecracker.VMConfig, vmmBin string, vmmArgv []string) jail.Spec {
	roPaths := make([]string, 0, 6)
	addRO := func(p string) {
		if p != "" {
			roPaths = append(roPaths, p)
		}
	}
	addRO(vmmBin)
	addRO(cfg.KernelPath)
	addRO(cfg.ConfigPath)
	addRO(cfg.Tools.Path)
	if cfg.Image != nil {
		addRO(cfg.Image.Path)
	}
	addRO(cfg.AgentsDiskPath)

	rwDirs := make([]string, 0, 3)
	addRWDir := func(p string) {
		if p != "" {
			rwDirs = append(rwDirs, filepath.Dir(p))
		}
	}
	addRWDir(cfg.APISocket)
	addRWDir(cfg.VsockSocket)
	addRWDir(cfg.SessionDiskPath)

	argv := make([]string, 0, 1+len(vmmArgv))
	argv = append(argv, vmmBin)
	argv = append(argv, vmmArgv...)
	return jail.VMMSpecWithDevice(wallpins.NitroDevicePath, argv, roPaths, rwDirs)
}

// NormalizeMemoryMiB validates guest memory for Nitro (>= 64 MiB, rounded up
// to a 2 MiB step because Nitro donates whole 2 MiB pages for the sandbox's
// lifetime).
func NormalizeMemoryMiB(bytes int64) (int64, error) {
	if bytes <= 0 {
		return 0, errors.New("nitro memory must be positive. Try: pass at least 64 MiB of guest memory")
	}
	mib := (bytes + (1 << 20) - 1) >> 20
	if mib < wallpins.NitroMinMemoryMiB {
		return 0, fmt.Errorf("nitro sandbox memory %d MiB is below the %d MiB minimum. Try: raise --memory to at least %dM", mib, wallpins.NitroMinMemoryMiB, wallpins.NitroMinMemoryMiB)
	}
	if rem := mib % wallpins.NitroMemoryStepMiB; rem != 0 {
		mib += wallpins.NitroMemoryStepMiB - rem
	}
	return mib, nil
}

// CheckVersionFloor verifies that ver is Firecracker 1.18.0 or later (the
// minimum release with Nitro Sandboxes support; spec 21.5).
func CheckVersionFloor(ver string) error {
	maj, minVal, patch, ok := parseSemver(ver)
	if !ok {
		return fmt.Errorf("firecracker version %q could not be parsed (Nitro requires %s or later). Try: install Firecracker %s or later", ver, MinFirecrackerVersion, MinFirecrackerVersion)
	}
	fmaj, fmin, fpatch, _ := parseSemver(MinFirecrackerVersion)
	if maj < fmaj || (maj == fmaj && minVal < fmin) || (maj == fmaj && minVal == fmin && patch < fpatch) {
		return fmt.Errorf("firecracker %s is too old for Nitro Sandboxes (requires %s or later). Try: upgrade to Firecracker %s or later", ver, MinFirecrackerVersion, MinFirecrackerVersion)
	}
	return nil
}

// UnavailableError is a structured wall_unavailable error carrying a Try hint.
type UnavailableError struct {
	Code    string
	Message string
	Hint    string
	Err     error
}

func (e *UnavailableError) Error() string {
	if e.Hint != "" {
		return e.Message + ". Try: " + e.Hint
	}
	return e.Message
}

// ErrorCode returns the wire error code ("wall_unavailable").
func (e *UnavailableError) ErrorCode() string {
	if e.Code != "" {
		return e.Code
	}
	return "wall_unavailable"
}

// ErrorHint returns the actionable recovery hint.
func (e *UnavailableError) ErrorHint() string { return e.Hint }

// Unwrap returns the underlying cause, if any.
func (e *UnavailableError) Unwrap() error { return e.Err }

// ClassifyStartError maps known Nitro Sandbox start failures (such as an older
// parent kernel reporting "Failed to query hypervisor-supported flags") to a
// clear wall_unavailable error with an actionable Try hint.
func ClassifyStartError(stderr string, err error) error {
	combined := stderr
	if err != nil {
		combined += "\n" + err.Error()
	}
	if strings.Contains(strings.ToLower(combined), "failed to query hypervisor-supported flags") {
		return &UnavailableError{
			Code:    "wall_unavailable",
			Message: "the parent EC2 kernel does not support Nitro Sandboxes (Firecracker failed to query hypervisor-supported flags)",
			Hint:    "update the parent instance to Amazon Linux 2023 kernel6.18 (" + wallpins.NitroMinAL2023KernelRelease + " or later) and reboot",
			Err:     err,
		}
	}
	return err
}

func parseSemver(raw string) (major, minor, patch int, ok bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, "-+ \t"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, 0, false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return 0, 0, 0, false
	}
	minVal, err := strconv.Atoi(parts[1])
	if err != nil || minVal < 0 {
		return 0, 0, 0, false
	}
	p := 0
	if len(parts) == 3 {
		p, err = strconv.Atoi(parts[2])
		if err != nil || p < 0 {
			return 0, 0, 0, false
		}
	}
	return maj, minVal, p, true
}
