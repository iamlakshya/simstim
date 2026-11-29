package client

import (
	"fmt"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/firecracker"
	"github.com/iamlakshya/simstim/internal/wall/gvisor"
)

var embeddedRuntimeArches = []string{"amd64", "arm64"}

// defaultRuntimeLabel builds a deterministic H9 runtime label from the compiled
// wall pin versions (chv, Firecracker, guest kernel, gVisor). It never collides
// with the legacy per-driver `wall install` receipts.
func defaultRuntimeLabel() string {
	return fmt.Sprintf("chv%s-fc%s-k%s-gv%s",
		chv.PinnedVMMVersion,
		firecracker.PinnedVMMVersion,
		chv.PinnedKernelVersion,
		gvisor.PinnedVersion,
	)
}

// buildDefaultRuntimeManifest derives the client's embedded runtime manifest
// directly from the compiled-in Cloud Hypervisor, Firecracker and gVisor pins
// (single source of truth; isolation spec 14.9.1 and 20.5).
func buildDefaultRuntimeManifest() api.RuntimeManifest {
	items := make([]api.RuntimeAsset, 0, len(embeddedRuntimeArches)*5)
	for _, arch := range embeddedRuntimeArches {
		if cp, err := chv.PinsForArch(arch); err == nil {
			items = append(items,
				api.RuntimeAsset{
					Kind:       "vmm",
					Name:       "cloud-hypervisor",
					Version:    chv.PinnedVMMVersion,
					Arch:       arch,
					SHA256:     cp.VMM.SHA256,
					FSVerity:   cp.VMM.FSVerity,
					Size:       cp.VMM.Size,
					URL:        cp.VMM.URL,
					HostKernel: ">=6.8",
				},
				api.RuntimeAsset{
					Kind:       "vmm",
					Name:       "ch-remote",
					Version:    chv.PinnedVMMVersion,
					Arch:       arch,
					SHA256:     cp.CHRemote.SHA256,
					FSVerity:   cp.CHRemote.FSVerity,
					Size:       cp.CHRemote.Size,
					URL:        cp.CHRemote.URL,
					HostKernel: ">=6.8",
				},
				api.RuntimeAsset{
					Kind:          "kernel",
					Name:          "guest",
					Version:       chv.PinnedKernelVersion,
					Arch:          arch,
					SHA256:        cp.Kernel.KernelSHA256,
					FSVerity:      cp.Kernel.KernelFSVerity,
					Size:          cp.Kernel.KernelSize,
					URL:           cp.Kernel.Archive.URL,
					ArchiveFormat: "tar.zst",
					ArchiveMember: cp.Kernel.ArchiveMember,
					ArchiveSHA256: cp.Kernel.Archive.SHA256,
					ArchiveSize:   cp.Kernel.Archive.Size,
				},
			)
		}
		if fp, err := firecracker.PinsForArch(arch); err == nil {
			items = append(items, api.RuntimeAsset{
				Kind:          "vmm",
				Name:          "firecracker",
				Version:       firecracker.PinnedVMMVersion,
				Arch:          arch,
				SHA256:        fp.VMM.SHA256,
				Size:          fp.VMM.Size,
				URL:           fp.VMM.URL,
				ArchiveFormat: "tar.gz",
				ArchiveMember: fp.VMM.ArchiveMember,
				ArchiveSHA256: fp.VMM.ArchiveSHA256,
				ArchiveSize:   fp.VMM.ArchiveSize,
				HostKernel:    firecracker.HostKernels,
			})
		}
		if gp, err := gvisor.PinForArch(arch); err == nil && gp.TarballSize > 0 {
			items = append(items, api.RuntimeAsset{
				Kind:          "gvisor",
				Name:          "runsc",
				Version:       gvisor.PinnedVersion,
				Arch:          arch,
				SHA256:        gp.TarballSHA256,
				Size:          gp.TarballSize,
				URL:           gp.TarballURL,
				ArchiveFormat: "tar.bz2",
			})
		}
	}
	return api.RuntimeManifest{
		Release: version.Version,
		Runtime: defaultRuntimeLabel(),
		Items:   items,
	}
}
