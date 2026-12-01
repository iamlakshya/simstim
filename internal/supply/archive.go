package supply

import (
	"archive/tar"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/iamlakshya/simstim/internal/supply/launch"
)

const (
	defaultMaxArchiveEntries       = 10000
	defaultMaxArchiveExpandedBytes = 2 << 30 // 2 GiB cap on total expanded bytes scanned
	archiveExtraHeadroomBytes      = 64 << 20
)

var errArchiveExpandedLimit = errors.New("archive expanded size limit exceeded")

// ExtractVerifiedTarMember extracts one regular file named member from the
// compressed tar archive at archivePath ("tar.zst", "tar.gz", or "tar.bz2")
// into dstPath (mode 0600), checking its exact byte size and SHA-256 digest.
func ExtractVerifiedTarMember(ctx context.Context, archivePath, format, member, dstPath string, wantSize int64, wantSHA string) error {
	maxExpanded := int64(defaultMaxArchiveExpandedBytes)
	if wantSize > 0 && wantSize > maxExpanded-archiveExtraHeadroomBytes {
		maxExpanded = wantSize + archiveExtraHeadroomBytes
	}
	return extractVerifiedTarMemberBounded(ctx, archivePath, format, member, dstPath, wantSize, wantSHA, defaultMaxArchiveEntries, maxExpanded)
}

func extractVerifiedTarMemberBounded(
	ctx context.Context,
	archivePath, format, member, dstPath string,
	wantSize int64,
	wantSHA string,
	maxEntries int,
	maxExpanded int64,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("extract %s cancelled: %w", member, err)
	}
	if wantSize < 0 {
		return fmt.Errorf("supply: invalid expected size %d for %s. Try: check the pinned release manifest", wantSize, member)
	}
	normSHA := strings.ToLower(strings.TrimSpace(wantSHA))
	if !launch.IsLowerSHA256Hex(normSHA) {
		return fmt.Errorf("supply: invalid expected SHA-256 %q for %s. Try: check the pinned release manifest", wantSHA, member)
	}

	f, err := os.Open(filepath.Clean(archivePath))
	if err != nil {
		return fmt.Errorf("open archive %s: %w", filepath.Base(archivePath), err)
	}
	defer f.Close()

	r, closeStream, err := openArchiveReader(&ctxReader{ctx: ctx, r: f}, format)
	if err != nil {
		return err
	}
	defer closeStream()

	wantMember := cleanArchiveMember(member)
	bounded := &boundedCtxReader{ctx: ctx, r: r, limit: maxExpanded}
	tr := tar.NewReader(bounded)
	for entries := 0; ; {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("extract %s cancelled: %w", member, err)
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("archive did not contain %s. Try: check the pinned release manifest", member)
		}
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("extract %s cancelled: %w", member, ctxErr)
			}
			if errors.Is(err, errArchiveExpandedLimit) {
				return fmt.Errorf("extract %s: archive expanded data exceeds %d-byte limit. Try: check the pinned release manifest", member, maxExpanded)
			}
			return fmt.Errorf("read archive entry: %w. Try: retry the download", err)
		}
		entries++
		if maxEntries > 0 && entries > maxEntries {
			return fmt.Errorf("extract %s: archive exceeds %d entries. Try: check the pinned release manifest", member, maxEntries)
		}
		if cleanArchiveMember(hdr.Name) != wantMember {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("archive member %s is not a regular file", member)
		}
		return writeVerifiedExtractedFile(ctx, tr, dstPath, member, wantSize, normSHA, maxExpanded)
	}
}

func openArchiveReader(f io.Reader, format string) (io.Reader, func(), error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "tar.zst":
		zr, err := zstd.NewReader(f)
		if err != nil {
			return nil, func() {}, fmt.Errorf("open zstd archive: %w", err)
		}
		return zr, zr.Close, nil
	case "tar.gz", "tgz":
		gr, err := gzip.NewReader(f)
		if err != nil {
			return nil, func() {}, fmt.Errorf("open gzip archive: %w", err)
		}
		return gr, func() { _ = gr.Close() }, nil
	case "tar.bz2":
		return bzip2.NewReader(f), func() {}, nil
	default:
		return nil, func() {}, fmt.Errorf("unsupported archive format %q. Try: update the client", format)
	}
}

func writeVerifiedExtractedFile(ctx context.Context, r io.Reader, dstPath, member string, wantSize int64, wantSHA string, maxExpanded int64) error {
	out, err := os.OpenFile(filepath.Clean(dstPath), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create extracted part file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(dstPath)
		}
	}()

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(&ctxReader{ctx: ctx, r: r}, wantSize+1))
	closeErr := out.Close()
	if copyErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("extract %s cancelled: %w", member, ctxErr)
		}
		if errors.Is(copyErr, errArchiveExpandedLimit) {
			return fmt.Errorf("extract %s: archive expanded data exceeds %d-byte limit. Try: check the pinned release manifest", member, maxExpanded)
		}
		return fmt.Errorf("extract %s: %w", member, copyErr)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("extract %s cancelled: %w", member, ctxErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close extracted %s: %w", member, closeErr)
	}
	if n != wantSize {
		return fmt.Errorf("extracted %s size %d differs from manifest %d. Try: retry the download", member, n, wantSize)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantSHA {
		return fmt.Errorf("extracted %s SHA-256 %s differs from manifest %s. Try: retry or check the release manifest", member, shortHex(got), shortHex(wantSHA))
	}
	cleanup = false
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p) //nolint:wrapcheck // preserves io.EOF and underlying stream errors for io.Reader callers
}

type boundedCtxReader struct {
	ctx   context.Context
	r     io.Reader
	read  int64
	limit int64
}

func (b *boundedCtxReader) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := b.r.Read(p)
	if n > 0 {
		b.read += int64(n)
		if b.limit > 0 && b.read > b.limit {
			return 0, errArchiveExpandedLimit
		}
	}
	if err != nil {
		return n, err //nolint:wrapcheck // preserves io.EOF and underlying stream errors for tar.Reader
	}
	if ctxErr := b.ctx.Err(); ctxErr != nil {
		return n, ctxErr
	}
	return n, nil
}

func cleanArchiveMember(name string) string {
	return strings.TrimPrefix(filepath.ToSlash(filepath.Clean(name)), "./")
}
