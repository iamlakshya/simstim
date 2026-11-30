package wallpins

// NitroDriverName is the registered wall driver name for AWS Nitro Sandboxes
// on EC2 (isolation spec 5.1, 11, 21.5).
const NitroDriverName = "nitro"

// Nitro Sandbox constants and runtime floors (isolation spec 5.1, 14.4.2,
// 14.10.3, 21.5 and ADR 0049).
const (
	// NitroMinFirecrackerVersion is the minimum Firecracker release that
	// supports Nitro Sandboxes (strictly higher than KVM Firecracker's 1.17.0).
	NitroMinFirecrackerVersion = "1.18.0"

	// NitroMinAL2023KernelRelease is the earliest Amazon Linux 2023 kernel6.18
	// release that ships Nitro Sandbox support in /dev/nitro_enclaves.
	NitroMinAL2023KernelRelease = "6.18.51-120.162.amzn2023"

	// NitroDevicePath is the Linux character device for Nitro enclaves/sandboxes.
	NitroDevicePath = "/dev/nitro_enclaves"

	// NitroSysfsDir holds the kernel nitro_enclaves pool and PCIe slot files.
	NitroSysfsDir = "/sys/class/misc/nitro_enclaves"

	// NitroVCPUMultiplier is the floating vCPU oversubscription budget
	// (5x the parent EC2 instance's vCPU count; spec 14.2.4, 14.10.3).
	NitroVCPUMultiplier = 5

	// NitroMinMemoryMiB is the minimum guest memory donation accepted by Nitro.
	NitroMinMemoryMiB = 64

	// NitroMemoryStepMiB is the granularity of Nitro guest memory donations.
	NitroMemoryStepMiB = 2

	// NitroSlotDonationMiBPer8 is the parent memory donated until reboot for
	// every 8 additional Nitro PCIe slots requested via pcie_slots (ADR 0049).
	NitroSlotDonationMiBPer8 = 128

	// NitroDefaultSandboxPCIeSlots is the conservative PCIe slot budget for one
	// sandbox (4 virtio-blk drives + virtio-vsock + virtio-rng).
	NitroDefaultSandboxPCIeSlots = 6

	// NitroMinSandboxPCIeSlots is the minimum PCIe slot count required for a
	// tools-only or single-image sandbox (tools + vsock + entropy).
	NitroMinSandboxPCIeSlots = 3

	// NitroKernelRuntimeName is the filename of the EFI-stub guest kernel
	// required by Nitro Sandboxes (ELF vmlinux cannot boot Nitro).
	NitroKernelRuntimeName = "guest-efi"
)
