//go:build linux

package host

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/wall"
)

// CloneFileStrict creates dstPath as an O(1) FICLONE copy-on-write clone of
// srcPath (mode 0600). Unlike fork's sparse fallback, checkpoints require real
// reflinks (isolation spec 21.2): when FICLONE is unsupported, dstPath is
// removed and CloneFileStrict returns (false, nil).
func CloneFileStrict(dstPath, srcPath string) (bool, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return false, fmt.Errorf("open source disk: %w", err)
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false, fmt.Errorf("create checkpoint file: %w", err)
	}
	ok := false
	defer func() {
		_ = dst.Close()
		if !ok {
			_ = os.Remove(dstPath)
		}
	}()

	cloned, err := reflinkFile(dst, src)
	if err != nil {
		return false, err
	}
	if !cloned {
		return false, nil
	}
	if err := dst.Sync(); err != nil {
		return false, fmt.Errorf("sync checkpoint file: %w", err)
	}
	if err := dst.Close(); err != nil {
		return false, fmt.Errorf("close checkpoint file: %w", err)
	}
	ok = true
	return true, nil
}

// ProbeDirReflink tests whether the filesystem holding dir supports FICLONE
// reflinks, returning (ok, fsName). It tests FICLONE directly in dir rather
// than guessing from the filesystem name (isolation spec 21.2).
func ProbeDirReflink(dir string) (bool, string) {
	fsName := probeDiskFS(dir)
	return wall.ProbeReflink(dir), fsName
}

// reflinkFile attempts an O(1) FICLONE copy-on-write clone from src to dst.
// It returns (true, nil) on success, (false, nil) when the filesystem does not
// support reflinks so the caller falls back to a sparse copy, or (false, err)
// on a hard I/O failure.
func reflinkFile(dst, src *os.File) (bool, error) {
	err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd()))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EXDEV) ||
		errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EPERM) ||
		errors.Is(err, unix.EISDIR) || errors.Is(err, unix.EBADF) {
		return false, nil
	}
	return false, fmt.Errorf("ficlone ioctl: %w", err)
}

// copySparseExtents copies only allocated data extents of src into dst using
// SEEK_DATA and SEEK_HOLE so large sparse files (such as microvm disk.img)
// stay sparse and skip unallocated holes. It returns (false, nil) when the
// filesystem does not support SEEK_DATA/SEEK_HOLE so the caller can fall back
// to block-wise zero detection.
func copySparseExtents(dst, src *os.File, size int64, onProgress func() error) (bool, error) {
	if size <= 0 {
		return true, nil
	}
	if err := dst.Truncate(size); err != nil {
		return false, fmt.Errorf("truncate sparse target: %w", err)
	}
	srcFD := int(src.Fd())
	buf := make([]byte, sparseChunkBytes)
	var offset int64
	for offset < size {
		dataStart, holeStart, done, supported, err := nextDataExtent(srcFD, offset, size)
		if err != nil {
			return false, err
		}
		if !supported {
			return false, nil
		}
		if done {
			return true, nil
		}
		eof, err := copyFileExtent(dst, src, dataStart, holeStart, buf, onProgress)
		if err != nil {
			return false, err
		}
		if eof {
			return true, nil
		}
		offset = holeStart
	}
	return true, nil
}

func nextDataExtent(srcFD int, offset, size int64) (dataStart, holeStart int64, done, supported bool, err error) {
	dataStart, err = unix.Seek(srcFD, offset, unix.SEEK_DATA)
	if err != nil {
		if errors.Is(err, unix.ENXIO) {
			return 0, 0, true, true, nil
		}
		if offset == 0 && (errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ESPIPE)) {
			return 0, 0, false, false, nil
		}
		return 0, 0, false, true, fmt.Errorf("seek data extent: %w", err)
	}
	if dataStart >= size {
		return 0, 0, true, true, nil
	}
	holeStart, err = unix.Seek(srcFD, dataStart, unix.SEEK_HOLE)
	if err != nil {
		if errors.Is(err, unix.ENXIO) {
			return dataStart, size, false, true, nil
		}
		return 0, 0, false, true, fmt.Errorf("seek hole extent: %w", err)
	}
	if holeStart > size {
		holeStart = size
	}
	return dataStart, holeStart, false, true, nil
}

func copyFileExtent(dst, src *os.File, dataStart, holeStart int64, buf []byte, onProgress func() error) (bool, error) {
	if _, err := src.Seek(dataStart, io.SeekStart); err != nil {
		return false, fmt.Errorf("seek source extent: %w", err)
	}
	if _, err := dst.Seek(dataStart, io.SeekStart); err != nil {
		return false, fmt.Errorf("seek target extent: %w", err)
	}
	rem := holeStart - dataStart
	for rem > 0 {
		n := min(rem, int64(len(buf)))
		nr, rerr := io.ReadFull(src, buf[:n])
		if nr > 0 {
			if _, werr := dst.Write(buf[:nr]); werr != nil {
				return false, fmt.Errorf("write sparse extent: %w", werr)
			}
			rem -= int64(nr)
		}
		if onProgress != nil {
			if perr := onProgress(); perr != nil {
				return false, perr
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				return true, nil
			}
			return false, fmt.Errorf("read sparse extent: %w", rerr)
		}
	}
	return false, nil
}
