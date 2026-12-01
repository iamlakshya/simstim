//go:build !unix

package guest

import (
	"archive/tar"
	"fmt"
	"io/fs"
	"os"
)

type devInoKey struct {
	dev uint64
	ino uint64
}

func isOverlayWhiteout(fs.FileInfo) bool         { return false }
func statHardLink(fs.FileInfo) (devInoKey, bool) { return devInoKey{}, false }
func fillTarOwnership(*tar.Header, fs.FileInfo)  {}

func openLayerRegularFile(root *os.Root, rel string) (*os.File, fs.FileInfo, error) {
	f, err := root.OpenFile(rel, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open layer file %s: %w", rel, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat layer file %s: %w", rel, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errLayerNotRegular
	}
	return f, fi, nil
}
