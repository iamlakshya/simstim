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
)

// ExtractVerifiedTarMember extracts one regular file named member from the
// compressed tar archive at archivePath ("tar.zst", "tar.gz", or "tar.bz2")
// into dstPath (mode 0600), checking its exact byte size and SHA-256 digest.
func ExtractVerifiedTarMember(ctx context.Context, archivePath, format, member, dstPath string, wantSize int64, wantSHA string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("extract %s cancelled: %w", member, err)
	}
	f, err := os.Open(filepath.Clean(archivePath))
	if err != nil {
		return fmt.Errorf("open archive %s: %w", filepath.Base(archivePath), err)
	}
	defer f.Close()

	r, closeStream, err := openArchiveReader(f, format)
	if err != nil {
		return err
	}
	defer closeStream()

	wantMember := cleanArchiveMember(member)
	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("extract %s cancelled: %w", member, err)
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("archive did not contain %s. Try: check the pinned release manifest", member)
		}
		if err != nil {
			return fmt.Errorf("read archive entry: %w. Try: retry the download", err)
		}
		if cleanArchiveMember(hdr.Name) != wantMember {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("archive member %s is not a regular file", member)
		}
		return writeVerifiedExtractedFile(tr, dstPath, member, wantSize, wantSHA)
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

func writeVerifiedExtractedFile(r io.Reader, dstPath, member string, wantSize int64, wantSHA string) error {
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
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(r, wantSize+1))
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("extract %s: %w", member, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close extracted %s: %w", member, closeErr)
	}
	if n != wantSize {
		return fmt.Errorf("extracted %s size %d differs from manifest %d. Try: retry the download", member, n, wantSize)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("extracted %s SHA-256 %s differs from manifest %s. Try: retry or check the release manifest", member, got[:12], wantSHA[:12])
	}
	cleanup = false
	return nil
}

func cleanArchiveMember(name string) string {
	return strings.TrimPrefix(filepath.ToSlash(filepath.Clean(name)), "./")
}
