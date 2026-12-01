//go:build linux

package guest

import "os"

func chownOpenFileForAgent(f *os.File) error {
	if os.Geteuid() == 0 {
		return f.Chown(GuestAgentUID, GuestAgentGID)
	}
	return nil
}
