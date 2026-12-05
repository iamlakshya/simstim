package lima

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

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/supply"
)

// PinnedVersion is the exact Lima release pinned for local Mac hosts.
const PinnedVersion = "2.3.0"

// maxArchiveBytes caps the downloaded Lima release archive (Lima 2.3.0 is ~50 MiB).
const maxArchiveBytes = 150 << 20

// maxExtractedBytes caps the uncompressed bytes written when extracting Lima.
const maxExtractedBytes = 512 << 20

// maxArchiveEntries caps the number of files extracted from a Lima archive.
const maxArchiveEntries = 2048

const verifyBinaryTimeout = 10 * time.Second

type pinnedArchive struct {
	file   string
	sha256 string
}

// pinnedArchives holds the official SHA256SUMS digests from Lima v2.3.0.
var pinnedArchives = map[string]pinnedArchive{
	"darwin/arm64": {
		file:   "lima-2.3.0-Darwin-arm64.tar.gz",
		sha256: "b7af444bd8f91d3c307477e562f2cf3bd7595d62b9429185e4fa841563578cfc",
	},
	"darwin/amd64": {
		file:   "lima-2.3.0-Darwin-x86_64.tar.gz",
		sha256: "d58bc7d6b8158d638720d8c8fdb17eb58527dfead6a29a5b60f48a35ee4a65a6",
	},
	"linux/arm64": {
		file:   "lima-2.3.0-Linux-aarch64.tar.gz",
		sha256: "7e295d243d9b9439fa05628500daff4371a6861cc7e995ac4af4a0781f736cc6",
	},
	"linux/amd64": {
		file:   "lima-2.3.0-Linux-x86_64.tar.gz",
		sha256: "cc8ba97f1c801b899f7c9eda9919dfc4ce4fa2c140c53e5add15aa2d0a1936f9",
	},
}

// Test hooks for architecture, download URL and HTTP client.
var (
	goarch        = runtime.GOARCH
	pinnedBaseURL = "https://github.com/lima-vm/lima/releases/download/v" + PinnedVersion
	pinnedClient  = &http.Client{Timeout: 5 * time.Minute}
)

// PinnedDir is where this client keeps its pinned Lima installation.
func PinnedDir() string {
	return filepath.Join(paths.DataDir(), "lima", PinnedVersion)
}

// PinnedBinary is the pinned limactl executable inside PinnedDir.
func PinnedBinary() string {
	return filepath.Join(PinnedDir(), "bin", "limactl")
}

// limaCommand returns the pinned limactl path if installed, else "limactl" on PATH.
func limaCommand() string {
	p := PinnedBinary()
	if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
		return p
	}
	return "limactl"
}

// quotedLimaCommand returns limaCommand quoted for shell copy-paste in hints.
func quotedLimaCommand() string {
	return client.ShellQuote(limaCommand())
}

// EnsurePinned installs the pinned Lima release into PinnedDir if it is not
// already present, checking the archive's SHA-256 digest before extracting.
// It returns the path to the pinned limactl binary.
func EnsurePinned(ctx context.Context, out io.Writer) (string, error) {
	if out == nil {
		out = io.Discard
	}
	bin := PinnedBinary()
	if fi, err := os.Stat(bin); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
		return bin, nil
	}
	spec, ok := pinnedArchives[goos+"/"+goarch]
	if !ok {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("no pinned Lima %s release for %s/%s", PinnedVersion, goos, goarch),
			Hint: install,
			Code: "lima_unsupported",
		}
	}
	parent := filepath.Dir(PinnedDir())
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", fmt.Errorf("make %s: %w", parent, err)
	}
	url := strings.TrimRight(pinnedBaseURL, "/") + "/" + spec.file
	fmt.Fprintf(out, "  Downloading Lima %s (%s)…\n", PinnedVersion, spec.file)
	tgz, err := downloadChecked(ctx, parent, url, spec.sha256)
	if err != nil {
		return "", err
	}
	defer os.Remove(tgz)

	stage, err := os.MkdirTemp(parent, "lima-stage-*")
	if err != nil {
		return "", fmt.Errorf("make staging folder: %w", err)
	}
	defer os.RemoveAll(stage)

	if err := extractTarGz(ctx, tgz, stage); err != nil {
		return "", fmt.Errorf("extract Lima %s: %w", PinnedVersion, err)
	}
	stagedBin := filepath.Join(stage, "bin", "limactl")
	if fi, err := os.Stat(stagedBin); err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
		return "", fmt.Errorf("the Lima %s archive has no executable bin/limactl", PinnedVersion)
	}
	if err := verifyPinnedBinary(ctx, stagedBin); err != nil {
		return "", err
	}
	dst := PinnedDir()
	if err := os.Rename(stage, dst); err != nil {
		// Another process may have installed the same pinned version meanwhile.
		if fi, serr := os.Stat(bin); serr == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return bin, nil
		}
		return "", fmt.Errorf("install Lima %s into %s: %w", PinnedVersion, dst, err)
	}
	fmt.Fprintf(out, "  ✓ Lima %s ready (SHA-256 verified) at %s\n", PinnedVersion, dst)
	return bin, nil
}

func downloadChecked(ctx context.Context, dir, url, wantSHA string) (string, error) {
	tmpPath, err := supply.DownloadChecked(ctx, pinnedClient, supply.DownloadOptions{
		URL:         url,
		Dir:         dir,
		TempPattern: "lima-*.tgz.part",
		WantSHA256:  wantSHA,
		MaxBytes:    maxArchiveBytes,
	})
	if err == nil {
		return tmpPath, nil
	}
	var transportErr *supply.DownloadTransportError
	var statusErr *supply.HTTPStatusError
	var largeErr *supply.ArchiveTooLargeError
	var digestErr *supply.ArchiveDigestError
	switch {
	case errors.As(err, &transportErr):
		return "", &client.UserError{
			Msg:  fmt.Sprintf("could not download Lima %s: %v", PinnedVersion, transportErr.Err),
			Hint: "Check your internet connection and try again, or install Lima " + PinnedVersion + " from https://lima-vm.io/docs/installation/.",
			Code: "lima_download",
		}
	case errors.As(err, &statusErr):
		return "", &client.UserError{
			Msg:  fmt.Sprintf("downloading Lima %s failed with HTTP %d", PinnedVersion, statusErr.StatusCode),
			Hint: "Try again later, or install Lima " + PinnedVersion + " from https://lima-vm.io/docs/installation/.",
			Code: "lima_download",
		}
	case errors.As(err, &largeErr):
		return "", &client.UserError{
			Msg:  fmt.Sprintf("Lima %s archive is larger than %d MiB", PinnedVersion, largeErr.MaxBytes>>20),
			Hint: "Check the download source and try again.",
			Code: "lima_digest",
		}
	case errors.As(err, &digestErr):
		return "", &client.UserError{
			Msg:  fmt.Sprintf("Lima %s archive SHA-256 did not match: got %s, want %s", PinnedVersion, digestErr.Got, digestErr.Want),
			Hint: "Do not use this download; check your network or try again later.",
			Code: "lima_digest",
		}
	default:
		return "", fmt.Errorf("download Lima %s: %w", PinnedVersion, err)
	}
}

func extractTarGz(ctx context.Context, archivePath, dst string) error {
	return supply.ExtractTarGzDir(ctx, archivePath, dst, supply.ExtractTarGzOptions{
		MaxEntries:    maxArchiveEntries,
		MaxBytes:      maxExtractedBytes,
		AllowSymlinks: true,
	})
}

func verifyPinnedBinary(ctx context.Context, bin string) error {
	vctx, cancel := context.WithTimeout(ctx, verifyBinaryTimeout)
	defer cancel()
	out, err := provider.Exec(vctx, install, bin, "--version")
	if err != nil {
		return fmt.Errorf("check pinned limactl: %w", err)
	}
	v, err := parseLimaVersion(strings.TrimSpace(string(out)))
	if err != nil {
		return fmt.Errorf("read pinned limactl version: %w", err)
	}
	if v.before(minLimaVersion()) {
		return tooOld(v.text, goos)
	}
	return nil
}
