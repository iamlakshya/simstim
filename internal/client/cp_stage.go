package client

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
)

type stagedTemp struct {
	tmpRel  string
	written int64
	preview []byte
	hasCR   bool
}

// writeTempInRoot writes up to maxBytes from src into a new unique temp file in
// the same folder as destRel inside root, mode 0644. It returns the temp file's
// relative path inside root, the bytes written, the first preview bytes for
// content review (up to previewCap), and whether any byte in the entire stream
// was a carriage return ('\r').
func writeTempInRoot(root *os.Root, destRel string, src io.Reader, fileCap, remainingCap, previewCap int64, createdDirs *[]string) (stagedTemp, error) {
	dir := path.Dir(destRel)
	if dir != "." {
		if err := mkdirAllNoSymlink(root, dir, createdDirs); err != nil {
			return stagedTemp{}, err
		}
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpName := ".cp-tmp-" + hex.EncodeToString(rnd[:])
	tmpRel := tmpName
	if dir != "." {
		tmpRel = dir + "/" + tmpName
	}
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return stagedTemp{}, fmt.Errorf("create temp file for %s: %w", destRel, err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}
	limit := min(fileCap, remainingCap)
	buf := make([]byte, 32<<10)
	res := stagedTemp{tmpRel: tmpRel}
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			res.written += int64(n)
			if res.written > limit {
				cleanup()
				return res, errCopyTooBig
			}
			if _, werr := f.Write(buf[:n]); werr != nil {
				cleanup()
				return res, fmt.Errorf("write temp file for %s: %w", destRel, werr)
			}
			if !res.hasCR && bytes.IndexByte(buf[:n], '\r') >= 0 {
				res.hasCR = true
			}
			if int64(len(res.preview)) < previewCap {
				take := min(int64(n), previewCap-int64(len(res.preview)))
				res.preview = append(res.preview, buf[:take]...)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			cleanup()
			return res, fmt.Errorf("read source for %s: %w", destRel, rerr)
		}
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return res, fmt.Errorf("close temp file for %s: %w", destRel, err)
	}
	return res, nil
}

// commitTempInRoot moves tmpRel to destRel inside root. Without force, it links
// and removes the temp file so a file that appeared concurrently is never
// replaced. With force, it renames, replacing a symlink without following it.
func commitTempInRoot(root *os.Root, tmpRel, destRel string, force bool) error {
	if !force {
		if err := root.Link(tmpRel, destRel); err != nil {
			_ = root.Remove(tmpRel)
			if errors.Is(err, fs.ErrExist) {
				return &UserError{
					Msg:  CleanPath(destRel) + " already exists on your laptop",
					Hint: "Pass -f to replace existing files.",
					Code: "cp_exists",
				}
			}
			return fmt.Errorf("commit %s: %w", destRel, err)
		}
		_ = root.Remove(tmpRel)
		return nil
	}
	if err := root.Rename(tmpRel, destRel); err != nil {
		_ = root.Remove(tmpRel)
		return fmt.Errorf("replace %s: %w", destRel, err)
	}
	return nil
}

var errCopyTooBig = errors.New("copy exceeded size cap")
