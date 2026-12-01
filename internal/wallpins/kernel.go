package wallpins

import (
	"fmt"
	"strconv"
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

// Structured host-kernel support definitions backing CHVHostKernel and
// FirecrackerHostKernels (verified against guest/supply.lock by tests).
var (
	CHVMinHostKernel = KernelVersion{Major: 6, Minor: 8}

	FirecrackerSupportedHostKernels = []KernelVersion{
		{Major: 5, Minor: 10},
		{Major: 6, Minor: 1},
		{Major: 6, Minor: 18},
	}
)

// ParseKernelMajorMinor extracts the leading major and minor version numbers
// from a Linux kernel release string such as "6.12.118+deb13-cloud-amd64".
func ParseKernelMajorMinor(release string) (major, minor int, ok bool) {
	release = strings.TrimSpace(release)
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, ok := parseLeadingInt(parts[0])
	if !ok {
		return 0, 0, false
	}
	minVal, ok := parseLeadingInt(parts[1])
	if !ok {
		return 0, 0, false
	}
	return maj, minVal, true
}

func parseLeadingInt(s string) (int, bool) {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, false
	}
	v, err := strconv.Atoi(s[:end])
	if err != nil {
		return 0, false
	}
	return v, true
}

// CHVHostKernelSupported reports whether release parses and meets
// CHVMinHostKernel.
func CHVHostKernelSupported(release string) bool {
	maj, minVal, ok := ParseKernelMajorMinor(release)
	return ok && (maj > CHVMinHostKernel.Major || (maj == CHVMinHostKernel.Major && minVal >= CHVMinHostKernel.Minor))
}

// CHVHostKernelTooOld reports whether release parses and is strictly older
// than CHVMinHostKernel.
func CHVHostKernelTooOld(release string) bool {
	maj, minVal, ok := ParseKernelMajorMinor(release)
	return ok && (maj < CHVMinHostKernel.Major || (maj == CHVMinHostKernel.Major && minVal < CHVMinHostKernel.Minor))
}

// FirecrackerHostKernelSupported reports whether release matches one of
// FirecrackerSupportedHostKernels.
func FirecrackerHostKernelSupported(release string) bool {
	maj, minVal, ok := ParseKernelMajorMinor(release)
	if !ok {
		return false
	}
	for _, want := range FirecrackerSupportedHostKernels {
		if maj == want.Major && minVal == want.Minor {
			return true
		}
	}
	return false
}

// CHVMinHostKernelConstraint returns the manifest constraint string derived
// from CHVMinHostKernel (e.g. ">=6.8").
func CHVMinHostKernelConstraint() string {
	return ">=" + CHVMinHostKernel.String()
}

// FirecrackerHostKernelsConstraint returns the comma-separated manifest
// constraint string derived from FirecrackerSupportedHostKernels.
func FirecrackerHostKernelsConstraint() string {
	parts := make([]string, len(FirecrackerSupportedHostKernels))
	for i, k := range FirecrackerSupportedHostKernels {
		parts[i] = k.String()
	}
	return strings.Join(parts, ",")
}

// FirecrackerHostKernelsDisplay formats FirecrackerSupportedHostKernels for
// human-facing probe reasons and fix hints (e.g. "5.10, 6.1 or 6.18").
func FirecrackerHostKernelsDisplay() string {
	switch len(FirecrackerSupportedHostKernels) {
	case 0:
		return ""
	case 1:
		return FirecrackerSupportedHostKernels[0].String()
	default:
		parts := make([]string, len(FirecrackerSupportedHostKernels)-1)
		for i, k := range FirecrackerSupportedHostKernels[:len(FirecrackerSupportedHostKernels)-1] {
			parts[i] = k.String()
		}
		last := FirecrackerSupportedHostKernels[len(FirecrackerSupportedHostKernels)-1].String()
		return strings.Join(parts, ", ") + " or " + last
	}
}
