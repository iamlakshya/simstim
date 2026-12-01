//go:build !linux

package guest

import "os"

func chownOpenFileForAgent(*os.File) error { return nil }
