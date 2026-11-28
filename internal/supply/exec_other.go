//go:build !linux

package supply

import (
	"fmt"
	"os"
)

func openRootNoFollow(root *os.Root, name string) (*os.File, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	return f, nil
}

// OpenVerified is only supported on Linux hosts where microvms run.
func OpenVerified(_ string, spec VerifiedSpec) (*VerifiedFile, error) {
	return nil, fmt.Errorf("supply: verified descriptor execution for %q is supported only on Linux. Try: run microvm sessions on a Linux host", spec.Name)
}
