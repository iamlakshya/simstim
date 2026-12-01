package wallpins

import "fmt"

// FirecrackerDriverName is the registered wall driver name for Firecracker.
const FirecrackerDriverName = "firecracker"

// Pinned Firecracker release versions and floors matching guest/supply.lock
// (spec 21.5).
const (
	FirecrackerVersion       = "1.18.0"
	FirecrackerAdvisoryFloor = "1.17.0"
	FirecrackerHostKernels   = "5.10,6.1,6.18"
	FirecrackerRuntimeLabel  = "firecracker-v" + FirecrackerVersion + "-k" + CHVKernelVersion

	fcReleaseBase = "https://github.com/firecracker-microvm/firecracker/releases/download/v" + FirecrackerVersion + "/firecracker-v" + FirecrackerVersion + "-"
)

// ArchiveBinaryPin describes one Firecracker release .tgz archive and the
// verified static firecracker binary extracted from it.
type ArchiveBinaryPin struct {
	URL           string
	ArchiveSHA256 string
	ArchiveSize   int64
	ArchiveMember string
	SHA256        string
	Size          int64
}

// FirecrackerArchPins holds all pinned Firecracker runtime artefacts for one
// arch.
type FirecrackerArchPins struct {
	Arch   string
	VMM    ArchiveBinaryPin
	Kernel KernelPin
}

var firecrackerPins = map[string]FirecrackerArchPins{
	"amd64": {
		Arch: "amd64",
		VMM: ArchiveBinaryPin{
			URL:           fcReleaseBase + "x86_64.tgz",
			ArchiveSHA256: "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd",
			ArchiveSize:   7606252,
			ArchiveMember: "release-v" + FirecrackerVersion + "-x86_64/firecracker-v" + FirecrackerVersion + "-x86_64",
			SHA256:        "b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba",
			Size:          3921872,
		},
		Kernel: chvPins["amd64"].Kernel,
	},
	"arm64": {
		Arch: "arm64",
		VMM: ArchiveBinaryPin{
			URL:           fcReleaseBase + "aarch64.tgz",
			ArchiveSHA256: "2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2",
			ArchiveSize:   7438383,
			ArchiveMember: "release-v" + FirecrackerVersion + "-aarch64/firecracker-v" + FirecrackerVersion + "-aarch64",
			SHA256:        "6f9e08df0a0072e3e7086c51ff434c034d705845e349175a01beb3f9cc025ce3",
			Size:          3623592,
		},
		Kernel: chvPins["arm64"].Kernel,
	},
}

// FirecrackerForArch returns the pinned Firecracker artefacts for arch
// ("amd64" or "arm64").
func FirecrackerForArch(arch string) (FirecrackerArchPins, error) {
	p, ok := firecrackerPins[arch]
	if !ok {
		return FirecrackerArchPins{}, fmt.Errorf("firecracker has no pinned runtime for %q. Try: use an amd64 or arm64 Linux host", arch)
	}
	return p, nil
}
