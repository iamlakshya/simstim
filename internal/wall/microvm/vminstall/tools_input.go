package vminstall

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall/microvm"
)

const toolsCopyChunkBytes = 256 << 10

type toolsInputSnapshot struct {
	path    string
	sha256  string
	size    int64
	file    *os.File
	tmpPath string
}

func (s *toolsInputSnapshot) close() {
	if s == nil {
		return
	}
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	if s.tmpPath != "" {
		_ = os.Remove(s.tmpPath)
		s.tmpPath = ""
	}
}

func normalizeToolsBuildOptions(helperBin string, opts ToolsBuildOptions, autoDiscoverVT bool) (ToolsBuildOptions, error) {
	if autoDiscoverVT && opts.ShadowVT == "" && !opts.NoAutoShadowVT {
		cand := filepath.Join(filepath.Dir(filepath.Clean(helperBin)), brand.VTBinary)
		if fi, serr := os.Stat(cand); serr == nil && !fi.IsDir() {
			opts.ShadowVT = cand
		}
	}
	if opts.ShadowVT != "" {
		if opts.VTName == "" {
			opts.VTName = brand.VTBinary
		}
		if err := validateVTName(opts.VTName); err != nil {
			return ToolsBuildOptions{}, err
		}
	} else {
		opts.VTName = ""
	}
	return opts, nil
}

func validateVTName(name string) error {
	if name == "" || name == "." || name == ".." ||
		strings.ContainsAny(name, `/\`) ||
		strings.ContainsRune(name, 0) ||
		strings.ContainsFunc(name, unicode.IsControl) ||
		filepath.Base(name) != name {
		return microvm.HintError(
			fmt.Sprintf("invalid shadow terminal name %q for microvm tools image", name),
			"Pass a plain binary filename without path separators.",
		)
	}
	return nil
}

func openToolsInputFile(hostPath string) (*os.File, error) {
	absPath, err := filepath.Abs(filepath.Clean(hostPath))
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", hostPath, err)
	}
	if resolved, rerr := filepath.EvalSymlinks(absPath); rerr == nil {
		absPath = resolved
	}
	f, err := supply.OpenReadOnlyNoFollow(absPath)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", hostPath, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat %s: %w", hostPath, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", hostPath)
	}
	if fi.Size() > maxToolsExt4Bytes {
		_ = f.Close()
		return nil, fmt.Errorf("%s size %d exceeds %d MiB tools image cap", hostPath, fi.Size(), maxToolsExt4Bytes>>20)
	}
	return f, nil
}

func hashToolsInput(ctx context.Context, hostPath string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f, err := openToolsInputFile(hostPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := copyBoundedContext(ctx, h, f, maxToolsExt4Bytes, hostPath); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func snapshotToolsInput(ctx context.Context, hostPath string) (*toolsInputSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := openToolsInputFile(hostPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	tmp, err := os.CreateTemp("", ".tools-src-*")
	if err != nil {
		return nil, fmt.Errorf("create temporary snapshot for %s: %w", hostPath, err)
	}
	snap := &toolsInputSnapshot{
		path:    hostPath,
		file:    tmp,
		tmpPath: tmp.Name(),
	}
	h := sha256.New()
	n, err := copyBoundedContext(ctx, io.MultiWriter(tmp, h), f, maxToolsExt4Bytes, hostPath)
	if err != nil {
		snap.close()
		return nil, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		snap.close()
		return nil, fmt.Errorf("rewind snapshot for %s: %w", hostPath, err)
	}
	snap.sha256 = hex.EncodeToString(h.Sum(nil))
	snap.size = n
	return snap, nil
}

func copyBoundedContext(ctx context.Context, dst io.Writer, src io.Reader, maxBytes int64, label string) (int64, error) {
	buf := make([]byte, toolsCopyChunkBytes)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if total+int64(n) > maxBytes {
				return total, fmt.Errorf("%s exceeds %d MiB tools image cap", label, maxBytes>>20)
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total, fmt.Errorf("copy %s: %w", label, werr)
			}
			total += int64(n)
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, fmt.Errorf("read %s: %w", label, rerr)
		}
	}
}

func writeSnapshotToTar(ctx context.Context, tw *tar.Writer, tarName string, snap *toolsInputSnapshot, mode int64, modTime time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := snap.file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind %s: %w", snap.path, err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg,
		Name:     tarName,
		Size:     snap.size,
		Mode:     mode,
		ModTime:  modTime,
		Format:   tar.FormatPAX,
	}); err != nil {
		return fmt.Errorf("write tar header %s: %w", tarName, err)
	}
	if _, err := copyNContext(ctx, tw, snap.file, snap.size); err != nil {
		return fmt.Errorf("copy %s into tar: %w", snap.path, err)
	}
	return nil
}

func copyNContext(ctx context.Context, dst io.Writer, src io.Reader, n int64) (int64, error) {
	var copied int64
	for rem := n; rem > 0; {
		if err := ctx.Err(); err != nil {
			return copied, err
		}
		step := min(rem, int64(toolsCopyChunkBytes))
		k, err := io.CopyN(dst, src, step)
		copied += k
		rem -= k
		if err != nil {
			return copied, fmt.Errorf("copy tar entry: %w", err)
		}
	}
	return copied, nil
}

func wrapToolsInputReadErr(role string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("read %s for microvm tools image: %w", role, err)
	}
	return microvm.HintWrap(
		fmt.Sprintf("read %s for microvm tools image", role),
		err,
		fmt.Sprintf("Check file permissions or reinstall the host helper with %s host upgrade.", brand.Name),
	)
}
