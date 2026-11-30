//go:build !linux

package image

import "os"

func dropFileCache(*os.File) {}
