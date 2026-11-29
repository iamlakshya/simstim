// Package mutagen manages the pinned Mutagen binary and live two-way folder
// sync sessions over the client's SSH proxy path (decision 0061).
package mutagen

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/paths"
)

// PinnedVersion is the exact Mutagen release (MIT) pinned for --sync.
const PinnedVersion = "0.18.1"

const (
	// Mutagen v0.18.1 release archives are ~98 MiB (binary + agents bundle).
	maxArchiveBytes   = 150 << 20
	maxExtractedBytes = 256 << 20
	maxArchiveEntries = 64
	agentsBundleName  = "mutagen-agents.tar.gz"
)

type pinnedArchive struct {
	file   string
	sha256 string
}

// pinnedArchives holds the official SHA256SUMS digests from Mutagen v0.18.1.
var pinnedArchives = map[string]pinnedArchive{
	"darwin/amd64": {
		file:   "mutagen_darwin_amd64_v0.18.1.tar.gz",
		sha256: "7d06f7d8fcfe90bc7e55cc834a2f2f20c2e0af9ea9bc35911fc4341ad56a9bbf",
	},
	"darwin/arm64": {
		file:   "mutagen_darwin_arm64_v0.18.1.tar.gz",
		sha256: "6f810416d9e5fc4fd5e18431146f8b3c5a2056ba5a24f76c1e66da86eb3257e2",
	},
	"linux/amd64": {
		file:   "mutagen_linux_amd64_v0.18.1.tar.gz",
		sha256: "7735286c778cc438418209f24d03a64f3a0151c8065ef0fe079cfaf093af6f8f",
	},
	"linux/arm64": {
		file:   "mutagen_linux_arm64_v0.18.1.tar.gz",
		sha256: "bcba735aebf8cbc11da9b3742118a665599ac697fa06bc5751cac8dcd540db8a",
	},
	"windows/amd64": {
		file:   "mutagen_windows_amd64_v0.18.1.tar.gz",
		sha256: "3e237e77f69959ed520a0f877330a431507bb0a85d9da7919764ba0c87b702c7",
	},
	"windows/arm64": {
		file:   "mutagen_windows_arm64_v0.18.1.tar.gz",
		sha256: "9ac53447e46f019be9d37f49c00eeed8635966b885ed29ef06b3ff19afdee532",
	},
}

// Test hooks for platform, download URL and HTTP client.
var (
	goos          = runtime.GOOS
	goarch        = runtime.GOARCH
	pinnedBaseURL = "https://github.com/mutagen-io/mutagen/releases/download/v" + PinnedVersion
	pinnedClient  = &http.Client{Timeout: 5 * time.Minute}
)

// PinnedDir returns where this client stores its pinned Mutagen installation.
func PinnedDir() string {
	return filepath.Join(paths.DataDir(), "mutagen", PinnedVersion)
}

// PinnedBinary returns the path to the pinned mutagen executable.
func PinnedBinary() string {
	name := "mutagen"
	if goos == "windows" {
		name = "mutagen.exe"
	}
	return filepath.Join(PinnedDir(), name)
}

// EnsurePinned downloads and SHA-256 verifies the pinned Mutagen release into
// PinnedDir if not already present, returning the path to the executable.
func EnsurePinned(ctx context.Context, out io.Writer) (string, error) {
	if out == nil {
		out = io.Discard
	}
	bin := PinnedBinary()
	if pinnedReady(PinnedDir(), bin) {
		return bin, nil
	}
	spec, ok := pinnedArchives[goos+"/"+goarch]
	if !ok {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("no pinned Mutagen %s release for %s/%s", PinnedVersion, goos, goarch),
			Hint: "Run without --sync to bring changes home with pull instead.",
			Code: "mutagen_unsupported",
		}
	}
	parent := filepath.Dir(PinnedDir())
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", parent, err)
	}
	url := strings.TrimRight(pinnedBaseURL, "/") + "/" + spec.file
	fmt.Fprintf(out, "Downloading Mutagen %s (%s)…\n", PinnedVersion, spec.file)
	tgz, err := downloadChecked(ctx, parent, url, spec.sha256)
	if err != nil {
		return "", err
	}
	defer os.Remove(tgz)

	stage, err := os.MkdirTemp(parent, "mutagen-stage-*")
	if err != nil {
		return "", fmt.Errorf("create Mutagen staging folder: %w", err)
	}
	defer os.RemoveAll(stage)

	if err := extractTarGz(tgz, stage); err != nil {
		return "", fmt.Errorf("extract Mutagen %s: %w", PinnedVersion, err)
	}
	stagedBin := filepath.Join(stage, filepath.Base(bin))
	if !pinnedReady(stage, stagedBin) {
		return "", fmt.Errorf("mutagen %s archive is missing %s or %s", PinnedVersion, filepath.Base(bin), agentsBundleName)
	}
	if err := verifyPinnedVersion(ctx, stagedBin); err != nil {
		return "", err
	}
	dst := PinnedDir()
	if err := os.Rename(stage, dst); err != nil {
		if pinnedReady(dst, bin) {
			return bin, nil
		}
		return "", fmt.Errorf("install Mutagen %s into %s: %w", PinnedVersion, dst, err)
	}
	fmt.Fprintf(out, "Mutagen %s ready (SHA-256 verified).\n", PinnedVersion)
	return bin, nil
}

func pinnedReady(dir, bin string) bool {
	fi, err := os.Stat(bin)
	if err != nil || fi.IsDir() {
		return false
	}
	if goos != "windows" && fi.Mode()&0o111 == 0 {
		return false
	}
	afi, err := os.Stat(filepath.Join(dir, agentsBundleName))
	return err == nil && !afi.IsDir() && afi.Size() > 0
}

func downloadChecked(ctx context.Context, dir, url, wantSHA string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("build Mutagen download request: %w", err)
	}
	resp, err := pinnedClient.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return "", fmt.Errorf("download Mutagen %s: %w", PinnedVersion, ctx.Err())
		}
		return "", &client.UserError{
			Msg:  fmt.Sprintf("could not download Mutagen %s: %v", PinnedVersion, err),
			Hint: "Check your internet connection and try again, or omit --sync to use pull.",
			Code: "mutagen_download",
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("downloading Mutagen %s failed with HTTP %d", PinnedVersion, resp.StatusCode),
			Hint: "Try again later, or omit --sync to use pull.",
			Code: "mutagen_download",
		}
	}
	f, err := os.CreateTemp(dir, "mutagen-*.tgz.part")
	if err != nil {
		return "", fmt.Errorf("create temporary Mutagen archive: %w", err)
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
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxArchiveBytes+1))
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return "", fmt.Errorf("read Mutagen %s archive: %w", PinnedVersion, ctx.Err())
		}
		return "", &client.UserError{
			Msg:  fmt.Sprintf("could not download Mutagen %s: %v", PinnedVersion, err),
			Hint: "Check your internet connection and try again, or omit --sync to use pull.",
			Code: "mutagen_download",
		}
	}
	if n > maxArchiveBytes {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("Mutagen %s archive is larger than %d MiB", PinnedVersion, maxArchiveBytes>>20),
			Hint: "Do not use this download; check your network and try again.",
			Code: "mutagen_digest",
		}
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close temporary Mutagen archive: %w", err)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotSHA, wantSHA) {
		return "", &client.UserError{
			Msg:  fmt.Sprintf("Mutagen %s archive SHA-256 did not match: got %s, want %s", PinnedVersion, gotSHA, wantSHA),
			Hint: "Do not use this download; check your network or try again later.",
			Code: "mutagen_digest",
		}
	}
	keep = true
	return tmpPath, nil
}

func extractTarGz(archivePath, dst string) error {
	f, err := os.Open(filepath.Clean(archivePath))
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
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

	tr := tar.NewReader(gz)
	var totalBytes int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		entries++
		if entries > maxArchiveEntries {
			return fmt.Errorf("archive has more than %d entries", maxArchiveEntries)
		}
		rel, err := safeRelPath(hdr.Name)
		if err != nil {
			return err
		}
		if rel == "." {
			continue
		}
		n, err := extractEntry(tr, hdr, root, rel, maxExtractedBytes-totalBytes)
		if err != nil {
			return err
		}
		totalBytes += n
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

func extractEntry(r io.Reader, hdr *tar.Header, root *os.Root, rel string, remaining int64) (int64, error) {
	switch hdr.Typeflag {
	case tar.TypeDir:
		if err := root.MkdirAll(rel, 0o750); err != nil {
			return 0, fmt.Errorf("create directory %s: %w", hdr.Name, err)
		}
		return 0, nil
	case tar.TypeReg:
		if parent := filepath.Dir(rel); parent != "." {
			if err := root.MkdirAll(parent, 0o750); err != nil {
				return 0, fmt.Errorf("create parent for %s: %w", hdr.Name, err)
			}
		}
		if hdr.Size < 0 || hdr.Size > remaining {
			return 0, fmt.Errorf("archive exceeds %d MiB extracted limit", maxExtractedBytes>>20)
		}
		mode := os.FileMode(hdr.Mode & 0o755)
		if mode == 0 {
			mode = 0o644
		}
		out, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return 0, fmt.Errorf("create %s: %w", hdr.Name, err)
		}
		n, copyErr := io.Copy(out, io.LimitReader(r, remaining+1))
		closeErr := out.Close()
		if copyErr != nil {
			return 0, fmt.Errorf("write %s: %w", hdr.Name, copyErr)
		}
		if closeErr != nil {
			return 0, fmt.Errorf("close %s: %w", hdr.Name, closeErr)
		}
		if n > remaining {
			return 0, fmt.Errorf("archive exceeds %d MiB extracted limit", maxExtractedBytes>>20)
		}
		return n, nil
	case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
		return 0, nil
	default:
		return 0, fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
	}
}

func verifyPinnedVersion(ctx context.Context, bin string) error {
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(vctx, bin, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("check pinned Mutagen %s: %w (%s)", PinnedVersion, err, strings.TrimSpace(string(out)))
	}
	got := strings.TrimSpace(string(out))
	if !strings.Contains(got, PinnedVersion) {
		return fmt.Errorf("pinned Mutagen reported version %q, want %s", got, PinnedVersion)
	}
	return nil
}
