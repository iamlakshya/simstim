//go:build linux

package chv

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const (
	holePunchBlockBytes = 4096
	holePunchChunkBytes = 1 << 20 // 1 MiB read buffer (256 x 4 KiB blocks)
)

// punchZeroHoles scans path (bounded to its initial regular file size) for
// 4 KiB-aligned runs of zero bytes and releases their backing disk blocks with
// FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE. Filesystems that do not support
// hole punching return early without error.
func punchZeroHoles(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open snapshot memory for hole punching: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat snapshot memory for hole punching: %w", err)
	}
	size := fi.Size()
	if !fi.Mode().IsRegular() || size < holePunchBlockBytes {
		return nil
	}

	p := holePuncher{fd: int(f.Fd()), runStart: -1}
	buf := make([]byte, holePunchChunkBytes)
	var offset int64
	for offset < size {
		if err := ctx.Err(); err != nil {
			return err
		}
		readLen := int64(len(buf))
		if rem := size - offset; rem < readLen {
			readLen = rem
		}
		n, rerr := f.ReadAt(buf[:readLen], offset)
		if n > 0 {
			unsup, ferr := p.scanChunk(offset, buf[:n])
			if unsup || ferr != nil {
				return ferr
			}
			offset += int64(n)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return fmt.Errorf("read snapshot memory for hole punching: %w", rerr)
		}
	}
	_, err = p.flush()
	return err
}

type holePuncher struct {
	fd       int
	runStart int64
	runLen   int64
}

func (p *holePuncher) scanChunk(offset int64, chunk []byte) (unsupported bool, err error) {
	full := (len(chunk) / holePunchBlockBytes) * holePunchBlockBytes
	for pos := 0; pos < full; pos += holePunchBlockBytes {
		if isAllZero(chunk[pos : pos+holePunchBlockBytes]) {
			if p.runStart < 0 {
				p.runStart = offset + int64(pos)
			}
			p.runLen += holePunchBlockBytes
			continue
		}
		if unsup, ferr := p.flush(); unsup || ferr != nil {
			return unsup, ferr
		}
	}
	if full < len(chunk) {
		return p.flush()
	}
	return false, nil
}

func (p *holePuncher) flush() (unsupported bool, err error) {
	if p.runStart < 0 || p.runLen <= 0 {
		p.runStart, p.runLen = -1, 0
		return false, nil
	}
	err = unix.Fallocate(p.fd, unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, p.runStart, p.runLen)
	p.runStart, p.runLen = -1, 0
	if err == nil {
		return false, nil
	}
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
		return true, nil
	}
	return false, fmt.Errorf("fallocate punch hole: %w", err)
}

func isAllZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
