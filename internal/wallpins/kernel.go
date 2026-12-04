package wallpins

import (
	"fmt"
	"slices"
	"strings"
)

// KernelVersion identifies a Linux major.minor kernel line.
type KernelVersion struct {
	Major int
	Minor int
}

// String formats v as "major.minor".
func (v KernelVersion) String() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// Structured host-kernel support definitions (single source of truth;
// verified against guest/supply.lock by tests).
var (
	chvMinHostKernel = KernelVersion{Major: 6, Minor: 8}

	firecrackerSupportedHostKernels = []KernelVersion{
		{Major: 5, Minor: 10},
		{Major: 6, Minor: 1},
		{Major: 6, Minor: 18},
	}
)

// CHVMinHostKernel returns the minimum Linux host kernel supported by Cloud
// Hypervisor.
func CHVMinHostKernel() KernelVersion {
	return chvMinHostKernel
}

// FirecrackerSupportedHostKernels returns a fresh copy of the Linux host
// kernel lines supported by Firecracker.
func FirecrackerSupportedHostKernels() []KernelVersion {
	return slices.Clone(firecrackerSupportedHostKernels)
}

// CHVHostKernelSupported reports whether major.minor meets CHVMinHostKernel.
func CHVHostKernelSupported(major, minor int) bool {
	return major > chvMinHostKernel.Major || (major == chvMinHostKernel.Major && minor >= chvMinHostKernel.Minor)
}

// FirecrackerHostKernelSupported reports whether major.minor matches one of
// FirecrackerSupportedHostKernels.
func FirecrackerHostKernelSupported(major, minor int) bool {
	for _, want := range firecrackerSupportedHostKernels {
		if major == want.Major && minor == want.Minor {
			return true
		}
	}
	return false
}

// CHVMinHostKernelConstraint returns the manifest constraint string derived
// from CHVMinHostKernel (e.g. ">=6.8").
func CHVMinHostKernelConstraint() string {
	return ">=" + chvMinHostKernel.String()
}

// FirecrackerHostKernelsConstraint returns the comma-separated manifest
// constraint string derived from FirecrackerSupportedHostKernels.
func FirecrackerHostKernelsConstraint() string {
	parts := make([]string, len(firecrackerSupportedHostKernels))
	for i, k := range firecrackerSupportedHostKernels {
		parts[i] = k.String()
	}
	return strings.Join(parts, ",")
}

// FirecrackerHostKernelsDisplay formats FirecrackerSupportedHostKernels for
// human-facing probe reasons and fix hints (e.g. "5.10, 6.1 or 6.18").
func FirecrackerHostKernelsDisplay() string {
	switch len(firecrackerSupportedHostKernels) {
	case 0:
		return ""
	case 1:
		return firecrackerSupportedHostKernels[0].String()
	default:
		parts := make([]string, len(firecrackerSupportedHostKernels)-1)
		for i, k := range firecrackerSupportedHostKernels[:len(firecrackerSupportedHostKernels)-1] {
			parts[i] = k.String()
		}
		last := firecrackerSupportedHostKernels[len(firecrackerSupportedHostKernels)-1].String()
		return strings.Join(parts, ", ") + " or " + last
	}
}
