package microvm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/wall"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

const (
	defaultDownloadMaxBytes = 256 << 20
	maxAtomicCopyBytes      = 512 << 20
)

type httpsOnlyTransport struct {
	base http.RoundTripper
}

func (t httpsOnlyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("refusing non-HTTPS URL %s. Try: use an https:// release URL", req.URL)
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

// DefaultHTTPClient returns an HTTPS-only HTTP client for runtime artefact
// downloads, rejecting plaintext http:// on both initial URLs and redirects.
func DefaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout:   5 * time.Minute,
		Transport: httpsOnlyTransport{base: http.DefaultTransport},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("refusing non-HTTPS redirect to %s. Try: use an https:// release URL", req.URL)
			}
			if len(via) >= 10 {
				return errors.New("too many redirects while downloading runtime. Try: check the pinned release URL")
			}
			return nil
		},
	}
}

// FileSHA256 returns the lowercase hex SHA-256 digest of path via supply.FileDigest.
func FileSHA256(path string) (string, error) {
	got, _, err := supply.FileDigest(path)
	if err != nil {
		return "", fmt.Errorf("sha-256: %w", err)
	}
	return got, nil
}

// VerifyFileSHA256 verifies that path exists as a regular file and its SHA-256
// matches wantHex (case-insensitive).
func VerifyFileSHA256(path, wantHex string) error {
	got, err := FileSHA256(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(got, wantHex) {
		return fmt.Errorf("%s SHA-256 is %s, want %s. Try: remove the corrupted runtime file and fetch it again", path, got, wantHex)
	}
	return nil
}

// EnableFSVerityIgnoreUnsupported applies mode and enables fs-verity on path,
// ignoring filesystems/kernels that do not support fs-verity.
func EnableFSVerityIgnoreUnsupported(path string, mode os.FileMode) error {
	_, err := supply.EnableFSVerity(path, mode)
	if err != nil && !errors.Is(err, supply.ErrFSVerityUnsupported) {
		return err
	}
	return nil
}

// DownloadVerified downloads rawURL into a temporary file inside dir via
// supply.DownloadChecked, capping reads at maxBytes and checking exact size
// (when wantSize > 0) and SHA-256. The caller owns removing or renaming the
// returned temporary path.
func DownloadVerified(ctx context.Context, hc *http.Client, dir, rawURL string, wantSize, maxBytes int64, wantSHA string) (string, error) {
	if hc == nil {
		hc = DefaultHTTPClient()
	}
	if maxBytes <= 0 {
		maxBytes = defaultDownloadMaxBytes
	}
	if wantSize > maxBytes {
		return "", fmt.Errorf("download %s pinned size %d exceeds %d MiB cap. Try: check guest/supply.lock", rawURL, wantSize, maxBytes>>20)
	}
	tmpPath, err := supply.DownloadChecked(ctx, hc, supply.DownloadOptions{
		URL:         rawURL,
		Dir:         dir,
		TempPattern: ".fetch-*",
		WantSHA256:  wantSHA,
		WantSize:    wantSize,
		MaxBytes:    maxBytes,
	})
	if err != nil {
		return "", wrapDownloadError(rawURL, err)
	}
	return tmpPath, nil
}

func wrapDownloadError(rawURL string, err error) error {
	var httpErr *supply.HTTPStatusError
	if errors.As(err, &httpErr) {
		return fmt.Errorf("download %s returned %w. Try: check the pinned release URL", rawURL, err)
	}
	var tooLarge *supply.ArchiveTooLargeError
	if errors.As(err, &tooLarge) {
		return fmt.Errorf("downloaded artefact %s %w. Try: check guest/supply.lock", rawURL, err)
	}
	var sizeErr *supply.ArchiveSizeError
	if errors.As(err, &sizeErr) {
		return fmt.Errorf("download %s %w. Try: retry the download", rawURL, err)
	}
	var digestErr *supply.ArchiveDigestError
	if errors.As(err, &digestErr) {
		return fmt.Errorf("download %s %w. Try: retry or check upstream release integrity", rawURL, err)
	}
	if strings.Contains(err.Error(), "Try:") {
		return fmt.Errorf("download %s: %w", rawURL, err)
	}
	return fmt.Errorf("download %s: %w. Try: check network access to GitHub releases", rawURL, err)
}

// ExtractVerifiedTarInstall extracts member from archivePath (format "tar.zst"
// or "tar.gz") using supply.ExtractVerifiedTarMember, verifies wantSize and
// wantSHA, enables fs-verity with mode, and atomically installs it at dst.
func ExtractVerifiedTarInstall(ctx context.Context, archivePath, format, member, dst string, wantSize int64, wantSHA string, mode os.FileMode) error {
	dir := filepath.Dir(filepath.Clean(dst))
	tmpDir, err := os.MkdirTemp(dir, ".extract-*")
	if err != nil {
		return fmt.Errorf("create temp extract folder: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	tmpPath := filepath.Join(tmpDir, filepath.Base(dst))
	if err := supply.ExtractVerifiedTarMember(ctx, archivePath, format, member, tmpPath, wantSize, wantSHA); err != nil {
		return err
	}
	if err := EnableFSVerityIgnoreUnsupported(tmpPath, mode); err != nil {
		return fmt.Errorf("enable fs-verity / chmod %s: %w", dst, err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("install %s: %w", dst, err)
	}
	return nil
}

// EnsurePinnedKernel verifies or downloads and extracts pin into dst under an
// exclusive destination lock, enabling fs-verity (mode 0444) before rename.
func EnsurePinnedKernel(ctx context.Context, hc *http.Client, dst string, pin wallpins.KernelPin) error {
	cleanDst := filepath.Clean(dst)
	if err := paths.EnsurePrivateDir(filepath.Dir(cleanDst)); err != nil {
		return fmt.Errorf("create kernel directory: %w", err)
	}
	unlock, err := wall.LockFile(ctx, cleanDst+".lock", true)
	if err != nil {
		return fmt.Errorf("lock kernel %s: %w", cleanDst, err)
	}
	defer unlock()
	return ensurePinnedKernelLocked(ctx, hc, cleanDst, pin)
}

func ensurePinnedKernelLocked(ctx context.Context, hc *http.Client, cleanDst string, pin wallpins.KernelPin) error {
	if VerifyFileSHA256(cleanDst, pin.KernelSHA256) == nil {
		return EnableFSVerityIgnoreUnsupported(cleanDst, 0o444)
	}
	archiveTmp, err := DownloadVerified(ctx, hc, filepath.Dir(cleanDst), pin.Archive.URL, pin.Archive.Size, defaultDownloadMaxBytes, pin.Archive.SHA256)
	if err != nil {
		return err
	}
	defer os.Remove(archiveTmp)

	return ExtractVerifiedTarInstall(ctx, archiveTmp, "tar.zst", pin.ArchiveMember, cleanDst, pin.KernelSize, pin.KernelSHA256, 0o444)
}

// EnsureSharedKataKernel verifies or downloads and extracts the pinned Kata
// 6.18 guest kernel into dst for arch (defaulting to runtime.GOARCH) under an
// exclusive destination lock, reusing an already-verified copy in the default
// Cloud Hypervisor runtime dir when present.
func EnsureSharedKataKernel(ctx context.Context, dst, arch string, hc *http.Client) error {
	if arch == "" {
		arch = runtime.GOARCH
	}
	pins, err := wallpins.CHVForArch(arch)
	if err != nil {
		return err
	}
	cleanDst := filepath.Clean(dst)
	if err := paths.EnsurePrivateDir(filepath.Dir(cleanDst)); err != nil {
		return fmt.Errorf("create kernel directory: %w", err)
	}
	unlock, err := wall.LockFile(ctx, cleanDst+".lock", true)
	if err != nil {
		return fmt.Errorf("lock kernel %s: %w", cleanDst, err)
	}
	defer unlock()

	wantSHA := pins.Kernel.KernelSHA256
	if VerifyFileSHA256(cleanDst, wantSHA) == nil {
		return EnableFSVerityIgnoreUnsupported(cleanDst, 0o444)
	}
	chvKernel := filepath.Clean(filepath.Join(paths.ArtefactsRuntimeDir(), wallpins.CHVRuntimeLabel, "vmlinux"))
	if chvKernel != cleanDst && VerifyFileSHA256(chvKernel, wantSHA) == nil {
		if err := copyFileAtomicBounded(chvKernel, cleanDst, 0o444, defaultDownloadMaxBytes, wantSHA); err == nil {
			return nil
		}
	}
	return ensurePinnedKernelLocked(ctx, hc, cleanDst, pins.Kernel)
}

// CopyFileAtomic copies src to a temporary file beside dst with a size cap,
// syncs it, applies mode (plus fs-verity when supported on read-only modes)
// before renaming atomically over dst.
func CopyFileAtomic(src, dst string, mode os.FileMode) error {
	return copyFileAtomicBounded(src, dst, mode, maxAtomicCopyBytes, "")
}

func copyFileAtomicBounded(src, dst string, mode os.FileMode, maxBytes int64, wantSHA string) error {
	absSrc, err := filepath.Abs(filepath.Clean(src))
	if err != nil {
		return fmt.Errorf("resolve %s: %w", src, err)
	}
	if resolved, rerr := filepath.EvalSymlinks(absSrc); rerr == nil {
		absSrc = resolved
	}
	in, err := supply.OpenReadOnlyNoFollow(absSrc)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", src, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("copy %s: not a regular file", src)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return fmt.Errorf("copy %s: size %d exceeds %d MiB cap. Try: check the source artefact", src, fi.Size(), maxBytes>>20)
	}

	cleanDst := filepath.Clean(dst)
	tmp, err := os.CreateTemp(filepath.Dir(cleanDst), ".copy-*")
	if err != nil {
		return fmt.Errorf("create temp copy: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	var r io.Reader = in
	if maxBytes > 0 {
		r = io.LimitReader(in, maxBytes+1)
	}
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy %s: %w", src, err)
	}
	if maxBytes > 0 && n > maxBytes {
		_ = tmp.Close()
		return fmt.Errorf("copy %s: size exceeds %d MiB cap. Try: check the source artefact", src, maxBytes>>20)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpPath, err)
	}
	if wantSHA != "" {
		got := hex.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(got, wantSHA) {
			return fmt.Errorf("copy %s SHA-256 is %s, want %s. Try: remove the corrupted runtime file and fetch it again", src, got, wantSHA)
		}
	}
	if mode&0o222 == 0 {
		if err := EnableFSVerityIgnoreUnsupported(tmpPath, mode); err != nil {
			return fmt.Errorf("enable fs-verity / chmod %s: %w", cleanDst, err)
		}
	} else if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", cleanDst, err)
	}
	if err := os.Rename(tmpPath, cleanDst); err != nil {
		return fmt.Errorf("install %s: %w", cleanDst, err)
	}
	cleanup = false
	return nil
}
