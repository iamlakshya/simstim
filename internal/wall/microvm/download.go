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
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// DefaultHTTPClient returns an HTTPS-only HTTP client for runtime artefact downloads.
func DefaultHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("refusing non-HTTPS redirect to %s", req.URL)
			}
			if len(via) >= 10 {
				return errors.New("too many redirects while downloading runtime")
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

// DownloadVerified downloads rawURL into a temporary file inside dir, capping
// reads at maxBytes and checking exact size (when wantSize > 0) and SHA-256.
// The caller owns removing or renaming the returned temporary path.
func DownloadVerified(ctx context.Context, hc *http.Client, dir, rawURL string, wantSize, maxBytes int64, wantSHA string) (string, error) {
	if hc == nil {
		hc = DefaultHTTPClient()
	}
	if maxBytes <= 0 {
		maxBytes = 256 << 20
	}
	if wantSize > maxBytes {
		return "", fmt.Errorf("download %s pinned size %d exceeds %d MiB cap. Try: check guest/supply.lock", rawURL, wantSize, maxBytes>>20)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("build download request: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w. Try: check network access to GitHub releases", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s returned HTTP %d. Try: check the pinned release URL", rawURL, resp.StatusCode)
	}
	if wantSize > 0 && resp.ContentLength > wantSize {
		return "", fmt.Errorf("download %s Content-Length %d exceeds pinned %d. Try: check guest/supply.lock", rawURL, resp.ContentLength, wantSize)
	}
	if resp.ContentLength > maxBytes {
		return "", fmt.Errorf("download %s Content-Length %d exceeds %d MiB cap. Try: check guest/supply.lock", rawURL, resp.ContentLength, maxBytes>>20)
	}
	tmp, err := os.CreateTemp(dir, ".fetch-*")
	if err != nil {
		return "", fmt.Errorf("create temp download file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	limit := wantSize
	if limit <= 0 || limit > maxBytes {
		limit = maxBytes
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, limit+1))
	closeErr := tmp.Close()
	if err != nil {
		return "", fmt.Errorf("write %s: %w", rawURL, err)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close %s: %w", tmpPath, closeErr)
	}
	if n > maxBytes {
		return "", fmt.Errorf("downloaded artefact exceeds %d MiB cap. Try: check guest/supply.lock", maxBytes>>20)
	}
	if wantSize > 0 && n != wantSize {
		return "", fmt.Errorf("download %s size %d differs from pinned %d. Try: retry the download", rawURL, n, wantSize)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		return "", fmt.Errorf("download %s SHA-256 %s differs from pinned %s. Try: retry or check upstream release integrity", rawURL, got, wantSHA)
	}
	cleanup = false
	return tmpPath, nil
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

// EnsurePinnedKernel verifies or downloads and extracts pin into dst, enabling
// fs-verity (mode 0444) when supported.
func EnsurePinnedKernel(ctx context.Context, hc *http.Client, dst string, pin wallpins.KernelPin) error {
	if VerifyFileSHA256(dst, pin.KernelSHA256) == nil {
		return EnableFSVerityIgnoreUnsupported(dst, 0o444)
	}
	if err := paths.EnsurePrivateDir(filepath.Dir(dst)); err != nil {
		return fmt.Errorf("create kernel directory: %w", err)
	}
	archiveTmp, err := DownloadVerified(ctx, hc, filepath.Dir(dst), pin.Archive.URL, pin.Archive.Size, 256<<20, pin.Archive.SHA256)
	if err != nil {
		return err
	}
	defer os.Remove(archiveTmp)

	return ExtractVerifiedTarInstall(ctx, archiveTmp, "tar.zst", pin.ArchiveMember, dst, pin.KernelSize, pin.KernelSHA256, 0o444)
}

// EnsureSharedKataKernel verifies or downloads and extracts the pinned Kata
// 6.18 guest kernel into dst for arch (defaulting to runtime.GOARCH), reusing
// an already-verified copy in the default Cloud Hypervisor runtime dir when
// present.
func EnsureSharedKataKernel(ctx context.Context, dst, arch string, hc *http.Client) error {
	if arch == "" {
		arch = runtime.GOARCH
	}
	pins, err := wallpins.CHVForArch(arch)
	if err != nil {
		return err
	}
	wantSHA := pins.Kernel.KernelSHA256
	if VerifyFileSHA256(dst, wantSHA) == nil {
		return EnableFSVerityIgnoreUnsupported(dst, 0o444)
	}
	if err := paths.EnsurePrivateDir(filepath.Dir(dst)); err != nil {
		return fmt.Errorf("create kernel directory: %w", err)
	}
	chvKernel := filepath.Join(paths.ArtefactsRuntimeDir(), wallpins.CHVRuntimeLabel, "vmlinux")
	if chvKernel != dst && VerifyFileSHA256(chvKernel, wantSHA) == nil {
		if err := CopyFileAtomic(chvKernel, dst, 0o444); err == nil && VerifyFileSHA256(dst, wantSHA) == nil {
			return EnableFSVerityIgnoreUnsupported(dst, 0o444)
		}
	}
	return EnsurePinnedKernel(ctx, hc, dst, pins.Kernel)
}

// CopyFileAtomic copies src to a temporary file beside dst, syncs it, applies
// mode (plus fs-verity when supported on read-only modes) and renames over dst.
func CopyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(filepath.Clean(src))
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".copy-*")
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
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy %s: %w", src, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", dst, err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("install %s: %w", dst, err)
	}
	cleanup = false
	return nil
}
