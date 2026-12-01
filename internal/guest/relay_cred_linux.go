//go:build linux

package guest

import (
	"fmt"
	"os"
)

func chownOpenFileForAgent(f *os.File) error {
	if os.Geteuid() == 0 {
		if err := f.Chown(GuestAgentUID, GuestAgentGID); err != nil {
			return fmt.Errorf("chown paste file: %w", err)
		}
	}
	return nil
}
