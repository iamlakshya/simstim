//go:build !linux

package supply

import "fmt"

// OpenVerified is only supported on Linux hosts where microvms run.
func OpenVerified(_ string, spec VerifiedSpec) (*VerifiedFile, error) {
	return nil, fmt.Errorf("supply: verified descriptor execution for %q is supported only on Linux. Try: run microvm sessions on a Linux host", spec.Name)
}
