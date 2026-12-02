package api

import (
	"fmt"
	"strings"
)

func hintError(msg, hint string) error {
	return fmt.Errorf("%s. Try: %s", strings.TrimSuffix(msg, "."), hint)
}
