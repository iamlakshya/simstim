package host

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/feed"
	"github.com/iamlakshya/simstim/internal/paths"
)

const maxFeedUploadBytes = 32 << 20

// InstallFeed verifies an uploaded malicious-package feed part inside
// artefacts/incoming/ against its expected size and SHA-256, checks that it
// decodes as a valid gzipped OSV feed document, and atomically installs it at
// paths.FeedFile() (spec 7.11).
func InstallFeed(args api.FeedInstallArgs) (api.FeedInstallResult, error) {
	normHex, ok := api.NormalizeSHA256Hex(args.SHA256)
	if !ok {
		return api.FeedInstallResult{}, UserError("bad_request", "invalid SHA-256 digest for malicious-package feed", "Update the client.")
	}
	if args.Size <= 0 || args.Size > maxFeedUploadBytes {
		return api.FeedInstallResult{}, UserError("bad_request", fmt.Sprintf("invalid feed size %d bytes", args.Size), "Retry `host upgrade --feed`.")
	}
	part := strings.TrimSpace(args.Part)
	if part == "" || strings.ContainsAny(part, `/\`) || strings.Contains(part, "..") || !strings.HasSuffix(part, ".part") {
		return api.FeedInstallResult{}, UserError("bad_request", fmt.Sprintf("invalid feed part name %q", args.Part), "Update the client.")
	}
	if err := paths.EnsurePrivateDir(paths.ArtefactsIncomingDir()); err != nil {
		return api.FeedInstallResult{}, err
	}
	if err := paths.EnsurePrivateDir(paths.FeedDir()); err != nil {
		return api.FeedInstallResult{}, err
	}

	inRoot, err := os.OpenRoot(paths.ArtefactsIncomingDir())
	if err != nil {
		return api.FeedInstallResult{}, fmt.Errorf("open incoming directory: %w", err)
	}
	defer func() { _ = inRoot.Close() }()

	partPath := filepath.Join(paths.ArtefactsIncomingDir(), part)
	removePart := true
	defer func() {
		if removePart {
			_ = os.Remove(partPath)
		}
	}()

	fi, err := inRoot.Lstat(part)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return api.FeedInstallResult{}, UserError("bad_request", "uploaded feed part is missing on the host", "Retry `host upgrade --feed`.")
		}
		return api.FeedInstallResult{}, fmt.Errorf("stat feed part: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return api.FeedInstallResult{}, UserError("bad_request", "uploaded feed part is not a regular file", "Retry `host upgrade --feed`.")
	}
	if fi.Size() != args.Size {
		return api.FeedInstallResult{}, UserError("digest_mismatch", fmt.Sprintf("uploaded feed size mismatch (%d != %d bytes)", fi.Size(), args.Size), "Retry `host upgrade --feed`.")
	}

	f, err := inRoot.Open(part)
	if err != nil {
		return api.FeedInstallResult{}, fmt.Errorf("open feed part: %w", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, args.Size+1))
	_ = f.Close()
	if readErr != nil {
		return api.FeedInstallResult{}, fmt.Errorf("read feed part: %w", readErr)
	}
	if int64(len(raw)) != args.Size {
		return api.FeedInstallResult{}, UserError("digest_mismatch", fmt.Sprintf("uploaded feed size mismatch (%d != %d bytes)", len(raw), args.Size), "Retry `host upgrade --feed`.")
	}
	sum := sha256.Sum256(raw)
	gotHex := hex.EncodeToString(sum[:])
	if gotHex != normHex {
		return api.FeedInstallResult{}, UserError("digest_mismatch", fmt.Sprintf("malicious-package feed SHA-256 mismatch (got %s, want %s)", gotHex[:12], normHex[:12]), "Retry `host upgrade --feed`.")
	}
	doc, err := feed.ParseBytes(raw)
	if err != nil {
		return api.FeedInstallResult{}, UserError("bad_request", fmt.Sprintf("malicious-package feed is invalid: %v", err), "Retry `host upgrade --feed`.")
	}
	if err := os.Chmod(partPath, 0o600); err != nil {
		return api.FeedInstallResult{}, fmt.Errorf("chmod feed file: %w", err)
	}
	dst := paths.FeedFile()
	if err := os.Rename(partPath, dst); err != nil {
		return api.FeedInstallResult{}, fmt.Errorf("install malicious-package feed: %w", err)
	}
	removePart = false
	return api.FeedInstallResult{
		SHA256: normHex,
		Size:   args.Size,
		Count:  len(doc.Records),
		Path:   dst,
	}, nil
}
