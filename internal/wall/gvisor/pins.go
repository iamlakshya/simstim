// Package gvisor implements the W2 gVisor wall on Linux using pinned upstream
// runsc releases with no patches (isolation spec 21.4, decision 0053).
package gvisor

import (
	"archive/tar"
	"compress/bzip2"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	"github.com/iamlakshya/simstim/internal/wallpins"
)

const (
	// PinnedRelease is the pinned upstream gVisor release tag (guest/supply.lock).
	PinnedRelease = wallpins.GVisorRelease
	// PinnedVersion is the upstream storage path release identifier.
	PinnedVersion = wallpins.GVisorVersion
	// PinnedCommit is the git commit of PinnedRelease in google/gvisor.
	PinnedCommit = wallpins.GVisorCommit

	// RuntimeArtifactName is the directory and receipt stem under artefacts/runtime/.
	RuntimeArtifactName = wallpins.GVisorRuntimeArtifactName

	maxBinaryBytes  = 128 << 20 // 128 MiB per extracted binary
	maxTarballBytes = 256 << 20 // 256 MiB for compressed release archive
)

// RuntimePin describes the pinned upstream gVisor tarball and required runtime
// binaries for one CPU architecture.
type RuntimePin = wallpins.GVisorPin

// PinForArch returns the pinned upstream gVisor release metadata for arch.
func PinForArch(arch string) (RuntimePin, error) {
	return wallpins.GVisorForArch(arch)
}

// RuntimeDir returns the artefact store directory holding the pinned runsc
// binary and its gvisor-bin sidecars on this host.
func RuntimeDir() string {
	return filepath.Join(paths.ArtefactsDir(), "runtime", RuntimeArtifactName)
}

// FindPinnedRunsc checks that the pinned upstream runsc binary and all of its
// required gvisor-bin sidecars exist under RuntimeDir() with matching SHA-256
// digests, returning the absolute path to runsc.
func FindPinnedRunsc(arch string) (string, error) {
	return VerifyRuntimeDir(RuntimeDir(), arch)
}

// VerifyRuntimeDir checks every pinned binary under dir against arch's SHA-256
// digests and returns the path to runsc.
func VerifyRuntimeDir(dir, arch string) (string, error) {
	pin, err := PinForArch(arch)
	if err != nil {
		return "", err
	}
	for _, rel := range wallpins.GVisorRequiredBinaries() {
		want := pin.Binaries[rel]
		p := filepath.Join(dir, filepath.FromSlash(rel))
		got, herr := fileSHA256(p)
		if herr != nil {
			if errors.Is(herr, os.ErrNotExist) {
				return "", fmt.Errorf("gvisor: pinned runsc %s (%s) is missing from %s: %w. Try: install the pinned gVisor runtime on this host", pin.Release, rel, dir, herr)
			}
			return "", fmt.Errorf("gvisor: read pinned binary %s: %w. Try: reinstall the pinned gVisor runtime", rel, herr)
		}
		if got != want {
			return "", fmt.Errorf("gvisor: SHA-256 mismatch for %s (got %s, want %s). Try: reinstall the pinned gVisor runtime", rel, got, want)
		}
	}
	return filepath.Join(dir, "runsc"), nil
}

// EnsureRuntime ensures the pinned upstream gVisor runtime for arch is present
// and verified in RuntimeDir(), downloading and verifying the official tarball
// from storage.googleapis.com if needed.
func EnsureRuntime(ctx context.Context, arch string) (string, error) {
	if arch == "" {
		arch = runtime.GOARCH
	}
	if p, err := FindPinnedRunsc(arch); err == nil {
		return p, nil
	}
	pin, err := PinForArch(arch)
	if err != nil {
		return "", err
	}
	incoming := paths.ArtefactsIncomingDir()
	if err := paths.EnsurePrivateDir(incoming); err != nil {
		return "", err
	}
	tmpFile, err := os.CreateTemp(incoming, "gvisor-*.tar.bz2")
	if err != nil {
		return "", fmt.Errorf("create download temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if err := downloadHTTPS(ctx, pin.TarballURL, tmpFile); err != nil {
		_ = tmpFile.Close()
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("close downloaded archive: %w", err)
	}
	if err := InstallFromTarball(tmpPath, RuntimeDir(), arch); err != nil {
		return "", err
	}
	if err := writeRuntimeReceipt(filepath.Dir(RuntimeDir()), pin); err != nil {
		return "", err
	}
	return filepath.Join(RuntimeDir(), "runsc"), nil
}

// InstallFromArtefact ensures RuntimeDir() holds the verified runsc binary and
// gvisor-bin sidecars extracted from a verified gvisor.tar.bz2 in H9's artefact
// store, writing the runtime receipt beside RuntimeDir().
func InstallFromArtefact(tarballPath, arch string) error {
	if arch == "" {
		arch = runtime.GOARCH
	}
	if _, err := FindPinnedRunsc(arch); err == nil {
		return nil
	}
	pin, err := PinForArch(arch)
	if err != nil {
		return err
	}
	if err := InstallFromTarball(tarballPath, RuntimeDir(), arch); err != nil {
		return err
	}
	return writeRuntimeReceipt(filepath.Dir(RuntimeDir()), pin)
}

// InstallFromTarball verifies tarballPath against arch's pinned SHA-256 digest,
// extracts only the allowlisted runsc and gvisor-bin binaries into destDir, and
// verifies every extracted binary's SHA-256 digest.
func InstallFromTarball(tarballPath, destDir, arch string) error {
	pin, err := PinForArch(arch)
	if err != nil {
		return err
	}
	gotTar, err := fileSHA256(tarballPath)
	if err != nil {
		return fmt.Errorf("hash gVisor archive: %w", err)
	}
	if gotTar != pin.TarballSHA256 {
		return fmt.Errorf("gvisor: archive SHA-256 mismatch (got %s, want %s). Try: retry the download", gotTar, pin.TarballSHA256)
	}

	parent := filepath.Dir(destDir)
	if err := paths.EnsurePrivateDir(parent); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(parent, ".gvisor-stage-*")
	if err != nil {
		return fmt.Errorf("create gVisor staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	if err := extractAllowlistedTarBZ2(tarballPath, stage, pin.Binaries); err != nil {
		return err
	}
	if _, err := VerifyRuntimeDir(stage, arch); err != nil {
		return err
	}
	_ = os.RemoveAll(destDir)
	if err := os.Rename(stage, destDir); err != nil {
		return fmt.Errorf("install gVisor runtime at %s: %w", destDir, err)
	}
	return nil
}

func extractAllowlistedTarBZ2(tarballPath, stageDir string, want map[string]string) error {
	f, err := os.Open(tarballPath)
	if err != nil {
		return fmt.Errorf("open gVisor archive: %w", err)
	}
	defer f.Close()

	tr := tar.NewReader(bzip2.NewReader(f))
	extracted := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read gVisor archive: %w", err)
		}
		clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(hdr.Name)), "./")
		wantDigest, ok := want[clean]
		if !ok {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("gvisor: archive entry %s is not a regular file", clean)
		}
		if err := writeVerifiedEntry(stageDir, clean, tr, wantDigest); err != nil {
			return err
		}
		extracted[clean] = true
	}
	for _, rel := range wallpins.GVisorRequiredBinaries() {
		if !extracted[rel] {
			return fmt.Errorf("gvisor: archive missing required binary %s", rel)
		}
	}
	return nil
}

func writeVerifiedEntry(stageDir, rel string, r io.Reader, wantDigest string) error {
	dest := filepath.Join(stageDir, filepath.FromSlash(rel))
	if err := paths.EnsurePrivateDir(filepath.Dir(dest)); err != nil {
		return err
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700) //nolint:gosec // G304: rel is from fixed allowlist inside stageDir
	if err != nil {
		return fmt.Errorf("create %s: %w", rel, err)
	}
	h := sha256.New()
	limited := io.LimitReader(r, maxBinaryBytes+1)
	n, copyErr := io.Copy(io.MultiWriter(out, h), limited)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("extract %s: %w", rel, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close %s: %w", rel, closeErr)
	}
	if n > maxBinaryBytes {
		return fmt.Errorf("gvisor: extracted binary %s exceeds size limit", rel)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantDigest {
		return fmt.Errorf("gvisor: SHA-256 mismatch for %s (got %s, want %s)", rel, got, wantDigest)
	}
	return nil
}

func downloadHTTPS(ctx context.Context, rawURL string, dst io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("prepare gVisor download: %w", err)
	}
	cl := &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !strings.EqualFold(r.URL.Scheme, "https") {
				return fmt.Errorf("refusing non-HTTPS redirect to %s", r.URL.Scheme)
			}
			return nil
		},
	}
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("download gVisor runtime: %w. Try: check outbound HTTPS access to storage.googleapis.com", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download gVisor runtime: HTTP %d. Try: check outbound HTTPS access to storage.googleapis.com", resp.StatusCode)
	}
	n, err := io.Copy(dst, io.LimitReader(resp.Body, maxTarballBytes+1))
	if err != nil {
		return fmt.Errorf("save gVisor archive: %w", err)
	}
	if n > maxTarballBytes {
		return errors.New("gvisor: downloaded archive exceeds size limit")
	}
	return nil
}

func writeRuntimeReceipt(runtimeRoot string, pin RuntimePin) error {
	doc := struct {
		Kind          string            `json:"kind"`
		Name          string            `json:"name"`
		Release       string            `json:"release"`
		Commit        string            `json:"commit"`
		Arch          string            `json:"arch"`
		TarballSHA256 string            `json:"tarball_sha256"`
		Binaries      map[string]string `json:"binaries"`
	}{
		Kind:          "gvisor",
		Name:          "runsc",
		Release:       pin.Release,
		Commit:        PinnedCommit,
		Arch:          pin.Arch,
		TarballSHA256: pin.TarballSHA256,
		Binaries:      pin.Binaries,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode gVisor receipt: %w", err)
	}
	root, err := os.OpenRoot(runtimeRoot)
	if err != nil {
		return fmt.Errorf("open runtime dir: %w", err)
	}
	defer root.Close()
	if err := root.WriteFile(RuntimeArtifactName+".json", append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("write gVisor receipt: %w", err)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
