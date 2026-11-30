//go:build !linux

package guest

import "os"

func syncGuestFS() {}

func dropFileCache(*os.File) {}
