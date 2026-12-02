//go:build !unix

package guest

import (
	"archive/tar"
	"io/fs"
)

type devInoKey struct {
	dev uint64
	ino uint64
}

func isOverlayWhiteout(fs.FileInfo) bool         { return false }
func statHardLink(fs.FileInfo) (devInoKey, bool) { return devInoKey{}, false }
func fillTarOwnership(*tar.Header, fs.FileInfo)  {}
