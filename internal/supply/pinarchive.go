package supply

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/supply/digest"
)

const (
	defaultPinDownloadTimeout = 5 * time.Minute
	defaultPinArchiveMaxBytes = 512 << 20
	tarEntryOverheadBytes     = 4 << 10
)

func formatByteLimit(n int64) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}

// DownloadOptions configures DownloadChecked for a pinned release archive.
type DownloadOptions struct {
	URL         string
	Dir         string
	TempPattern string
	WantSHA256  string
	WantSize    int64
	MaxBytes    int64
}

// DownloadTransportError reports an HTTP request or response-body read failure
// that was not caused by explicit context cancellation.
type DownloadTransportError struct {
	Err error
}

func (e *DownloadTransportError) Error() string { return e.Err.Error() }
func (e *DownloadTransportError) Unwrap() error { return e.Err }

// HTTPStatusError reports a non-200 HTTP response when downloading an archive.
type HTTPStatusError struct {
	StatusCode int
}

func (e *HTTPStatusError) Error() string { return fmt.Sprintf("HTTP %d", e.StatusCode) }

// ArchiveTooLargeError reports a downloaded archive exceeding MaxBytes.
type ArchiveTooLargeError struct {
	MaxBytes int64
}

func (e *ArchiveTooLargeError) Error() string {
	return "archive is larger than " + formatByteLimit(e.MaxBytes)
}

// ArchiveSizeError reports a downloaded archive whose byte length differs from
// the pinned WantSize.
type ArchiveSizeError struct {
	Got  int64
	Want int64
}

func (e *ArchiveSizeError) Error() string {
	return fmt.Sprintf("archive size %d differs from pinned %d", e.Got, e.Want)
}

// ArchiveDigestError reports a SHA-256 mismatch on a downloaded archive.
type ArchiveDigestError struct {
	Got  string
	Want string
}

func (e *ArchiveDigestError) Error() string {
	return fmt.Sprintf("archive SHA-256 did not match: got %s, want %s", e.Got, e.Want)
}

// DownloadChecked downloads opts.URL into a temporary file under opts.Dir,
// enforces opts.MaxBytes, and verifies its SHA-256 digest against
// opts.WantSHA256 before returning the temporary file path. On any error the
// temporary file is removed.
func DownloadChecked(ctx context.Context, hc *http.Client, opts DownloadOptions) (string, error) {
	wantSHA := strings.ToLower(strings.TrimSpace(opts.WantSHA256))
	if !digest.IsLowerSHA256Hex(wantSHA) {
		return "", fmt.Errorf("invalid expected archive SHA-256 %q. Try: check the pinned release digest", opts.WantSHA256)
	}
	if opts.MaxBytes <= 0 {
		return "", fmt.Errorf("invalid archive size limit %d. Try: configure a positive MaxBytes limit", opts.MaxBytes)
	}
	if opts.WantSize > opts.MaxBytes {
		return "", &ArchiveTooLargeError{MaxBytes: opts.MaxBytes}
	}
	if hc == nil {
		hc = &http.Client{Timeout: defaultPinDownloadTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.URL, nil)
	if err != nil {
		return "", fmt.Errorf("build download request: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return "", fmt.Errorf("download archive: %w", ctx.Err())
		}
		return "", &DownloadTransportError{Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", &HTTPStatusError{StatusCode: resp.StatusCode}
	}
	if opts.WantSize > 0 && resp.ContentLength > opts.WantSize {
		return "", fmt.Errorf("Content-Length: %w", &ArchiveSizeError{Got: resp.ContentLength, Want: opts.WantSize})
	}
	if resp.ContentLength > opts.MaxBytes {
		return "", fmt.Errorf("Content-Length: %w", &ArchiveTooLargeError{MaxBytes: opts.MaxBytes})
	}
	pattern := opts.TempPattern
	if pattern == "" {
		pattern = "archive-*.tgz.part"
	}
	f, err := os.CreateTemp(opts.Dir, pattern)
	if err != nil {
		return "", fmt.Errorf("create temporary archive: %w", err)
	}
	tmpPath := f.Name()
	keep := false
	defer func() {
		_ = f.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	h := sha256.New()
	limit := opts.MaxBytes
	if opts.WantSize > 0 && opts.WantSize < limit {
		limit = opts.WantSize
	}
	r := io.LimitReader(resp.Body, limit+1)
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return "", fmt.Errorf("read archive: %w", ctx.Err())
		}
		return "", &DownloadTransportError{Err: err}
	}
	if n > opts.MaxBytes {
		return "", &ArchiveTooLargeError{MaxBytes: opts.MaxBytes}
	}
	if opts.WantSize > 0 && n != opts.WantSize {
		return "", &ArchiveSizeError{Got: n, Want: opts.WantSize}
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close temporary archive: %w", err)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if gotSHA != wantSHA {
		return "", &ArchiveDigestError{Got: gotSHA, Want: opts.WantSHA256}
	}
	keep = true
	return tmpPath, nil
}

// ExtractTarGzOptions configures bounded, os.Root-confined tar.gz extraction.
type ExtractTarGzOptions struct {
	MaxEntries       int
	MaxBytes         int64
	MaxExpandedBytes int64
	AllowSymlinks    bool
}

func resolveExtractTarGzLimits(opts ExtractTarGzOptions) (maxEntries int, maxBytes, maxExpanded int64) {
	maxEntries = opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultMaxArchiveEntries
	}
	maxBytes = opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultPinArchiveMaxBytes
	}
	maxExpanded = opts.MaxExpandedBytes
	if maxExpanded <= 0 {
		overhead := int64(maxEntries) * tarEntryOverheadBytes
		if overhead < 0 || maxBytes > math.MaxInt64-overhead {
			maxExpanded = math.MaxInt64
		} else {
			maxExpanded = maxBytes + overhead
		}
	}
	return maxEntries, maxBytes, maxExpanded
}

// ExtractTarGzDir extracts a verified .tar.gz archive into dst using os.Root
// confinement, enforcing context cancellation, entry count, full-stream
// expanded bytes, extracted bytes, relative-path safety and symlink containment.
func ExtractTarGzDir(ctx context.Context, archivePath, dst string, opts ExtractTarGzOptions) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("extract archive cancelled: %w", err)
	}
	maxEntries, maxBytes, maxExpanded := resolveExtractTarGzLimits(opts)

	f, err := os.Open(filepath.Clean(archivePath))
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(&ctxReader{ctx: ctx, r: f})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("extract archive cancelled: %w", ctxErr)
		}
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()

	absDst, err := filepath.Abs(dst)
	if err != nil {
		return fmt.Errorf("resolve staging folder: %w", err)
	}
	root, err := os.OpenRoot(absDst)
	if err != nil {
		return fmt.Errorf("open staging folder: %w", err)
	}
	defer root.Close()

	bounded := &boundedCtxReader{ctx: ctx, r: gz, limit: maxExpanded}
	tr := tar.NewReader(bounded)
	var totalBytes int64
	entries := 0
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("extract archive cancelled: %w", err)
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("extract archive cancelled: %w", ctxErr)
			}
			if errors.Is(err, errArchiveExpandedLimit) {
				return fmt.Errorf("archive expanded data exceeds %s limit", formatByteLimit(maxExpanded))
			}
			return fmt.Errorf("read tar entry: %w", err)
		}
		entries++
		if entries > maxEntries {
			return fmt.Errorf("archive has more than %d entries", maxEntries)
		}
		rel, err := safeRelPath(hdr.Name)
		if err != nil {
			return err
		}
		if rel == "." {
			continue
		}
		remaining := maxBytes - totalBytes
		written, err := extractTarEntry(ctx, tr, hdr, root, rel, remaining, maxBytes, maxExpanded, opts)
		if err != nil {
			return err
		}
		totalBytes += written
	}
}

func safeRelPath(name string) (string, error) {
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) {
		return "", fmt.Errorf("archive entry %q uses an absolute path", name)
	}
	clean := filepath.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return "", fmt.Errorf("archive entry %q escapes its folder", name)
	}
	return clean, nil
}

func rejectSymlinkComponents(root *os.Root, rel string) error {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := ""
	for _, p := range parts {
		if cur == "" {
			cur = p
		} else {
			cur += "/" + p
		}
		fi, err := root.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("stat %s: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("archive entry %q traverses symlink %q", rel, cur)
		}
	}
	return nil
}

func extractTarEntry(ctx context.Context, r io.Reader, hdr *tar.Header, root *os.Root, rel string, remaining, maxBytes, maxExpanded int64, opts ExtractTarGzOptions) (int64, error) {
	switch hdr.Typeflag {
	case tar.TypeDir:
		if err := rejectSymlinkComponents(root, rel); err != nil {
			return 0, err
		}
		if err := root.MkdirAll(rel, 0o750); err != nil {
			return 0, fmt.Errorf("make directory %s: %w", hdr.Name, err)
		}
		return 0, nil
	case tar.TypeReg:
		return extractTarReg(ctx, r, hdr, root, rel, remaining, maxBytes, maxExpanded)
	case tar.TypeSymlink:
		if !opts.AllowSymlinks {
			return 0, fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
		return 0, extractTarSymlink(hdr, root, rel)
	case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
		return 0, nil
	default:
		return 0, fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
	}
}

func extractTarReg(ctx context.Context, r io.Reader, hdr *tar.Header, root *os.Root, rel string, remaining, maxBytes, maxExpanded int64) (int64, error) {
	if err := rejectSymlinkComponents(root, rel); err != nil {
		return 0, err
	}
	if parent := filepath.Dir(rel); parent != "." {
		if err := root.MkdirAll(parent, 0o750); err != nil {
			return 0, fmt.Errorf("make parent for %s: %w", hdr.Name, err)
		}
	}
	if hdr.Size < 0 || hdr.Size > remaining {
		return 0, fmt.Errorf("archive exceeds %s extracted limit", formatByteLimit(maxBytes))
	}
	mode := os.FileMode(0o644)
	if hdr.Mode&0o111 != 0 {
		mode = 0o755
	}
	out, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if err != nil {
		return 0, fmt.Errorf("create %s: %w", hdr.Name, err)
	}
	src := io.LimitReader(r, remaining+1)
	n, copyErr := io.Copy(out, src)
	closeErr := out.Close()
	if copyErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, fmt.Errorf("extract archive cancelled: %w", ctxErr)
		}
		if errors.Is(copyErr, errArchiveExpandedLimit) {
			return 0, fmt.Errorf("archive expanded data exceeds %s limit", formatByteLimit(maxExpanded))
		}
		return 0, fmt.Errorf("write %s: %w", hdr.Name, copyErr)
	}
	if closeErr != nil {
		return 0, fmt.Errorf("close %s: %w", hdr.Name, closeErr)
	}
	if n > remaining {
		return 0, fmt.Errorf("archive exceeds %s extracted limit", formatByteLimit(maxBytes))
	}
	return n, nil
}

func extractTarSymlink(hdr *tar.Header, root *os.Root, rel string) error {
	if filepath.IsAbs(hdr.Linkname) || strings.HasPrefix(hdr.Linkname, `\`) {
		return fmt.Errorf("symlink %q points to absolute path %q", hdr.Name, hdr.Linkname)
	}
	if err := rejectSymlinkComponents(root, rel); err != nil {
		return err
	}
	resolved := filepath.Clean(filepath.Join(filepath.Dir(rel), hdr.Linkname)) //nolint:gosec // G305: containment inside os.Root and symlink-parent checks are enforced
	if resolved == ".." || strings.HasPrefix(resolved, ".."+string(filepath.Separator)) || filepath.IsAbs(resolved) {
		return fmt.Errorf("symlink %q escapes staging folder", hdr.Name)
	}
	if parent := filepath.Dir(rel); parent != "." {
		if err := root.MkdirAll(parent, 0o750); err != nil {
			return fmt.Errorf("make parent for symlink %s: %w", hdr.Name, err)
		}
	}
	if err := root.Symlink(hdr.Linkname, rel); err != nil {
		return fmt.Errorf("create symlink %s: %w", hdr.Name, err)
	}
	return nil
}
