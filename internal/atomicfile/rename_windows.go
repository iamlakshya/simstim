//go:build windows

package atomicfile

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isTransientRenameError reports Windows rename errors that can occur briefly
// when another reader holds the destination file open (matching Go's robustio).
func isTransientRenameError(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}
