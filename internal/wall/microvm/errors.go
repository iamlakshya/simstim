package microvm

import (
	"fmt"
	"strings"
)

// HintError formats an error message paired with a Try hint following
// docs/contributing/style.md.
func HintError(msg, hint string) error {
	return fmt.Errorf("%s. Try: %s", strings.TrimSuffix(msg, "."), hint)
}

// HintWrap wraps err with context msg and a Try hint following
// docs/contributing/style.md.
func HintWrap(msg string, err error, hint string) error {
	return fmt.Errorf("%s: %w. Try: %s", strings.TrimSuffix(msg, "."), err, hint)
}
