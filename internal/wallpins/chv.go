package wallpins

import "fmt"

// CHVDriverName is the registered wall driver name for Cloud Hypervisor.
const CHVDriverName = "chv"

// Pinned Cloud Hypervisor and Kata guest kernel release versions matching
// guest/supply.lock.
const (
	CHVVersion       = "55.0"
	CHVAdvisoryFloor = "52.0"
	CHVKataVersion   = "4.4.0"
	CHVKernelVersion = "6.18.62"
	CHVHostKernel    = ">=6.8"
	CHVRuntimeLabel  = "chv-v" + CHVVersion + "-k" + CHVKernelVersion
)

// FilePin describes one pinned downloadable artefact.
type FilePin struct {
	URL      string
	SHA256   string
	FSVerity string // optional SHA-256 / 4 KiB / no-salt fs-verity digest (spec 20.5)
	Size     int64
}

// KernelPin describes the pinned prebuilt Kata 6.18 guest kernel archive and
// extracted vmlinux image and config for one architecture.
type KernelPin struct {
	Archive        FilePin
	ArchiveMember  string
	ConfigMember   string
	KernelSHA256   string
	KernelFSVerity string // optional SHA-256 / 4 KiB / no-salt fs-verity digest (spec 20.5)
	KernelSize     int64
	ConfigSHA256   string
	ConfigSize     int64
}

// CHVArchPins holds all pinned Cloud Hypervisor runtime artefacts for one arch.
type CHVArchPins struct {
	Arch     string
	VMM      FilePin
	CHRemote FilePin
	Kernel   KernelPin
}

var chvPins = map[string]CHVArchPins{
	"amd64": {
		Arch: "amd64",
		VMM: FilePin{
			URL:      "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v55.0/cloud-hypervisor-static",
			SHA256:   "ce7133bf535ed5a4e2a63ea1f26025445a5b1241f73ddfb81ff2fbcb2e803a59",
			FSVerity: "4ed874fde451e83c419b2752c856335faed0e837b67daa18d8785164af15e773",
			Size:     7709448,
		},
		CHRemote: FilePin{
			URL:      "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v55.0/ch-remote-static",
			SHA256:   "2a77651c6a628a5a0edf9ec07b79a2996104577662489ec670ae65511f17ba69",
			FSVerity: "60fde2bcf87933ad91ba727246c7524e5a1bcf651e5903b52d16b1dd59017ec0",
			Size:     1135192,
		},
		Kernel: KernelPin{
			Archive: FilePin{
				URL:    "https://github.com/kata-containers/kata-containers/releases/download/4.4.0/kata-static-substrate-4.4.0-amd64.tar.zst",
				SHA256: "9f2596cd3aecf524be06036b6edf4991a8978b41a071f8676b3efd2c23d078a7",
				Size:   41962312,
			},
			ArchiveMember:  "./opt/kata/share/kata-containers/vmlinux-6.18.62-211",
			ConfigMember:   "./opt/kata/share/kata-containers/config-6.18.62-211",
			KernelSHA256:   "011100a36d401b7eff9c4ab132bd570c9a4f9bd7a70550d32b0aaa6cb1455027",
			KernelFSVerity: "770d13ac07a2e7f5afe6e174fef2cf4f3af876bdb353d2ee2028cbe9a86c64d2",
			KernelSize:     40868128,
			ConfigSHA256:   "0127c096083a883f9701a44249cb343f1c33f137d05f6e6184d1b3b833f26de6",
			ConfigSize:     97258,
		},
	},
	"arm64": {
		Arch: "arm64",
		VMM: FilePin{
			URL:    "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v55.0/cloud-hypervisor-static-aarch64",
			SHA256: "446de7552dacc83bc86d1137e7ffa7c2d204cdda4850eac4f2d2666d63c0f697",
			Size:   6054008,
		},
		CHRemote: FilePin{
			URL:    "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v55.0/ch-remote-static-aarch64",
			SHA256: "b637ca7ecba7e1cbe020926a1137504ad59ff7936f005fe593a9d0353e8583fb",
			Size:   970744,
		},
		Kernel: KernelPin{
			Archive: FilePin{
				URL:    "https://github.com/kata-containers/kata-containers/releases/download/4.4.0/kata-static-substrate-4.4.0-arm64.tar.zst",
				SHA256: "227cb3de0e98da47d5d9b3c48f263aa81e232345e6b1ce56de4dc374cf178e41",
				Size:   38348343,
			},
			ArchiveMember: "./opt/kata/share/kata-containers/vmlinux-6.18.62-211",
			ConfigMember:  "./opt/kata/share/kata-containers/config-6.18.62-211",
			KernelSHA256:  "daa09cde28472ee6afad203a20c94a6ce1c96c9d8dffafdd4c0e87c59262d64a",
			KernelSize:    18883072,
			ConfigSHA256:  "5a38f40e5bd7003ebfdab61cbf473974364ca6e2bc07611b40b84aa07eb38efe",
			ConfigSize:    95915,
		},
	},
}

// CHVForArch returns the pinned Cloud Hypervisor artefacts for arch
// ("amd64" or "arm64").
func CHVForArch(arch string) (CHVArchPins, error) {
	p, ok := chvPins[arch]
	if !ok {
		return CHVArchPins{}, fmt.Errorf("cloud hypervisor has no pinned runtime for %q. Try: use an amd64 or arm64 Linux host", arch)
	}
	return p, nil
}
