// Package gvisor implements the W2 gVisor wall on Linux using pinned upstream
// runsc releases with no patches (isolation spec 21.4, decision 0053).
package gvisor

import (
	"context"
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
	"github.com/iamlakshya/simstim/internal/wall/procrun"
	"github.com/iamlakshya/simstim/internal/wallpins"
)

// ErrDigestMismatch indicates a pinned gVisor archive or binary failed SHA-256
// verification.
var ErrDigestMismatch = errors.New("SHA-256 mismatch")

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
	return verifyRuntimeDirWithPin(dir, pin)
}

func verifyRuntimeDirWithPin(dir string, pin RuntimePin) (string, error) {
	for _, rel := range wallpins.GVisorRequiredBinaries() {
		want := pin.Binaries[rel]
		p := filepath.Join(dir, filepath.FromSlash(rel))
		got, _, herr := supply.FileDigest(p)
		if herr != nil {
			if errors.Is(herr, os.ErrNotExist) {
				return "", fmt.Errorf("gvisor: pinned runsc %s (%s) is missing from %s: %w. Try: install the pinned gVisor runtime on this host", pin.Release, rel, dir, herr)
			}
			return "", fmt.Errorf("gvisor: read pinned binary %s: %w. Try: reinstall the pinned gVisor runtime", rel, herr)
		}
		if got != want {
			return "", fmt.Errorf("gvisor: %w for %s (got %s, want %s). Try: reinstall the pinned gVisor runtime", ErrDigestMismatch, rel, got, want)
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

	if err := downloadHTTPS(ctx, pin.TarballURL, pin.TarballSize, tmpFile); err != nil {
		_ = tmpFile.Close()
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("close downloaded archive: %w", err)
	}
	destDir := RuntimeDir()
	if err := installFromTarballWithPin(ctx, tmpPath, destDir, pin, true); err != nil {
		return "", err
	}
	return filepath.Join(destDir, "runsc"), nil
}

// InstallFromArtefact ensures RuntimeDir() holds the verified runsc binary and
// gvisor-bin sidecars extracted from a verified gvisor.tar.bz2 in H9's artefact
// store, writing the runtime receipt beside RuntimeDir().
func InstallFromArtefact(ctx context.Context, tarballPath, arch string) error {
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
	return installFromTarballWithPin(ctx, tarballPath, RuntimeDir(), pin, true)
}

// InstallFromTarball verifies tarballPath against arch's pinned SHA-256 digest,
// extracts only the allowlisted runsc and gvisor-bin binaries into destDir, and
// verifies every extracted binary's SHA-256 digest.
func InstallFromTarball(tarballPath, destDir, arch string) error {
	return InstallFromTarballContext(context.Background(), tarballPath, destDir, arch)
}

// InstallFromTarballContext is the context-aware form of InstallFromTarball.
// It serialises publication under an exclusive lock, retains an already
// verified destination, supports cancellation during extraction, and publishes
// destDir via atomic backup-and-swap without deleting a working installation
// before the replacement is ready.
func InstallFromTarballContext(ctx context.Context, tarballPath, destDir, arch string) error {
	pin, err := PinForArch(arch)
	if err != nil {
		return err
	}
	return installFromTarballWithPin(ctx, tarballPath, destDir, pin, false)
}

func installFromTarballWithPin(ctx context.Context, tarballPath, destDir string, pin RuntimePin, withReceipt bool) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("install gVisor runtime cancelled: %w", err)
	}
	cleanDest := filepath.Clean(destDir)
	parent := filepath.Dir(cleanDest)
	if err := paths.EnsurePrivateDir(parent); err != nil {
		return err
	}

	unlock, err := wall.LockFile(ctx, filepath.Join(parent, ".gvisor-install.lock"), true)
	if err != nil {
		return err
	}
	defer unlock()

	// Recheck under the lock so a concurrent winner is retained intact instead
	// of torn down or overwritten.
	if _, err := verifyRuntimeDirWithPin(cleanDest, pin); err == nil {
		if withReceipt {
			return writeRuntimeReceipt(parent, pin)
		}
		return nil
	}

	gotTar, gotSize, err := supply.FileDigest(tarballPath)
	if err != nil {
		return fmt.Errorf("hash gVisor archive: %w", err)
	}
	if gotTar != pin.TarballSHA256 {
		return fmt.Errorf("gvisor: archive %w (got %s, want %s). Try: retry the download", ErrDigestMismatch, gotTar, pin.TarballSHA256)
	}
	if pin.TarballSize > 0 && gotSize != pin.TarballSize {
		return fmt.Errorf("gvisor: archive size mismatch (got %d, want %d). Try: retry the download", gotSize, pin.TarballSize)
	}

	stage, err := os.MkdirTemp(parent, ".gvisor-stage-*")
	if err != nil {
		return fmt.Errorf("create gVisor staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stage) }()

	if err := extractAllowlistedTarBZ2(ctx, tarballPath, stage, pin.Binaries); err != nil {
		return err
	}
	if _, err := verifyRuntimeDirWithPin(stage, pin); err != nil {
		return err
	}
	if err := procrun.PublishDirAtomic(stage, cleanDest); err != nil {
		return fmt.Errorf("install gVisor runtime at %s: %w", cleanDest, err)
	}
	if withReceipt {
		return writeRuntimeReceipt(parent, pin)
	}
	return nil
}

func extractAllowlistedTarBZ2(ctx context.Context, tarballPath, stageDir string, want map[string]string) error {
	required := wallpins.GVisorRequiredBinaries()
	members := make([]supply.TarMemberSpec, 0, len(required))
	for _, rel := range required {
		digest, ok := want[rel]
		if !ok {
			return fmt.Errorf("gvisor: missing pinned digest for required binary %s. Try: update the pinned gVisor release table", rel)
		}
		members = append(members, supply.TarMemberSpec{
			Name:      rel,
			DstPath:   filepath.Join(stageDir, filepath.FromSlash(rel)),
			Mode:      0o700,
			ExactSize: -1,
			MaxSize:   maxBinaryBytes,
			WantSHA:   digest,
		})
	}
	if err := supply.ExtractVerifiedTarMembers(ctx, tarballPath, "tar.bz2", members); err != nil {
		if errors.Is(err, supply.ErrArchiveDigestMismatch) {
			return fmt.Errorf("gvisor: %w: %v", ErrDigestMismatch, err)
		}
		return fmt.Errorf("gvisor: %w", err)
	}
	return nil
}

func downloadHTTPS(ctx context.Context, rawURL string, wantSize int64, dst io.Writer) error {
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
	limit := int64(maxTarballBytes)
	if wantSize > 0 && wantSize < limit {
		limit = wantSize
	}
	n, err := io.Copy(dst, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("save gVisor archive: %w", err)
	}
	if n > limit {
		return errors.New("gvisor: downloaded archive exceeds size limit. Try: retry the download")
	}
	if wantSize > 0 && n != wantSize {
		return fmt.Errorf("gvisor: downloaded archive size mismatch (got %d, want %d). Try: retry the download", n, wantSize)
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
	if err := wall.WriteJSONAtomic(filepath.Join(runtimeRoot, RuntimeArtifactName+".json"), doc, 0o600); err != nil {
		return fmt.Errorf("write gVisor receipt: %w", err)
	}
	return nil
}
