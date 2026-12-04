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
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/iamlakshya/simstim/internal/supply/digest"
)

const (
	defaultMaxArchiveEntries       = 10000
	defaultMaxArchiveExpandedBytes = 2 << 30 // 2 GiB cap on total expanded bytes scanned
	archiveExtraHeadroomBytes      = 64 << 20
)

var (
	// ErrArchiveDigestMismatch indicates an extracted tar member's SHA-256
	// differs from the expected digest.
	ErrArchiveDigestMismatch = errors.New("archive member SHA-256 mismatch")

	errArchiveExpandedLimit = errors.New("archive expanded size limit exceeded")
)

// TarMemberSpec describes one regular file to extract and verify from a
// compressed tar archive via ExtractVerifiedTarMembers.
type TarMemberSpec struct {
	Name    string      // archive member path (cleaned relative slash path)
	DstPath string      // destination path on disk
	Mode    os.FileMode // file permissions (defaults to 0o600 when 0)
	// ExactSize requires an exact byte size when >= 0. When < 0, MaxSize caps
	// the extracted file size instead.
	ExactSize int64
	MaxSize   int64
	WantSHA   string
}

// ExtractVerifiedTarMember extracts one regular file named member from the
// compressed tar archive at archivePath ("tar.zst", "tar.gz", or "tar.bz2")
// into dstPath (mode 0600), checking its exact byte size and SHA-256 digest.
func ExtractVerifiedTarMember(ctx context.Context, archivePath, format, member, dstPath string, wantSize int64, wantSHA string) error {
	maxExpanded := expandedLimitWithHeadroom(defaultMaxArchiveExpandedBytes, max(0, wantSize))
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
	if wantSize < 0 {
		return fmt.Errorf("supply: invalid expected size %d for %s. Try: check the pinned release manifest", wantSize, member)
	}
	return extractVerifiedTarMembersBounded(ctx, archivePath, format, []TarMemberSpec{{
		Name:      member,
		DstPath:   dstPath,
		Mode:      0o600,
		ExactSize: wantSize,
		WantSHA:   wantSHA,
	}}, maxEntries, maxExpanded)
}

// ExtractVerifiedTarMembers extracts and verifies every allowlisted regular
// file in members from archivePath ("tar.zst", "tar.gz", or "tar.bz2") under
// aggregate entry-count and expanded-byte limits across both extracted and
// skipped entries.
func ExtractVerifiedTarMembers(ctx context.Context, archivePath, format string, members []TarMemberSpec) error {
	var sumSize int64
	for _, m := range members {
		size := m.ExactSize
		if size < 0 {
			size = m.MaxSize
		}
		if size > 0 {
			if sumSize > math.MaxInt64-size {
				sumSize = math.MaxInt64
			} else {
				sumSize += size
			}
		}
	}
	maxExpanded := expandedLimitWithHeadroom(defaultMaxArchiveExpandedBytes, sumSize)
	return extractVerifiedTarMembersBounded(ctx, archivePath, format, members, defaultMaxArchiveEntries, maxExpanded)
}

func expandedLimitWithHeadroom(base, sumSize int64) int64 {
	if sumSize <= base-archiveExtraHeadroomBytes {
		return base
	}
	if sumSize > math.MaxInt64-archiveExtraHeadroomBytes {
		return math.MaxInt64
	}
	return sumSize + archiveExtraHeadroomBytes
}

type validatedMember struct {
	spec      TarMemberSpec
	cleanName string
	normSHA   string
	mode      os.FileMode
	limit     int64
}

func prepareTarMembers(members []TarMemberSpec) ([]validatedMember, map[string]*validatedMember, error) {
	if len(members) == 0 {
		return nil, nil, errors.New("supply: no archive members requested. Try: check the pinned release manifest")
	}
	ordered := make([]validatedMember, 0, len(members))
	seenNames := make(map[string]struct{}, len(members))
	seenDsts := make(map[string]struct{}, len(members))
	for _, m := range members {
		clean := cleanArchiveMember(m.Name)
		if clean == "" || clean == "." {
			return nil, nil, fmt.Errorf("supply: invalid archive member name %q. Try: check the pinned release manifest", m.Name)
		}
		if _, dup := seenNames[clean]; dup {
			return nil, nil, fmt.Errorf("supply: duplicate archive member %s requested. Try: check the pinned release manifest", m.Name)
		}
		seenNames[clean] = struct{}{}
		if strings.TrimSpace(m.DstPath) == "" {
			return nil, nil, fmt.Errorf("supply: empty destination path for %s. Try: check the pinned release manifest", m.Name)
		}
		cleanDst := filepath.Clean(m.DstPath)
		if _, dup := seenDsts[cleanDst]; dup {
			return nil, nil, fmt.Errorf("supply: duplicate destination path %s requested. Try: check the pinned release manifest", m.DstPath)
		}
		seenDsts[cleanDst] = struct{}{}
		var limit int64
		if m.ExactSize >= 0 {
			limit = m.ExactSize
		} else {
			if m.MaxSize <= 0 {
				return nil, nil, fmt.Errorf("supply: invalid max size %d for %s. Try: check the pinned release manifest", m.MaxSize, m.Name)
			}
			limit = m.MaxSize
		}
		normSHA := strings.ToLower(strings.TrimSpace(m.WantSHA))
		if !digest.IsLowerSHA256Hex(normSHA) {
			return nil, nil, fmt.Errorf("supply: invalid expected SHA-256 %q for %s. Try: check the pinned release manifest", m.WantSHA, m.Name)
		}
		mode := m.Mode
		if mode == 0 {
			mode = 0o600
		}
		ordered = append(ordered, validatedMember{
			spec:      m,
			cleanName: clean,
			normSHA:   normSHA,
			mode:      mode,
			limit:     limit,
		})
	}
	byName := make(map[string]*validatedMember, len(ordered))
	for i := range ordered {
		byName[ordered[i].cleanName] = &ordered[i]
	}
	return ordered, byName, nil
}

func extractVerifiedTarMembersBounded(
	ctx context.Context,
	archivePath, format string,
	members []TarMemberSpec,
	maxEntries int,
	maxExpanded int64,
) error {
	label := "archive"
	if len(members) == 1 && members[0].Name != "" {
		label = members[0].Name
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("extract %s cancelled: %w", label, err)
	}
	ordered, byName, err := prepareTarMembers(members)
	if err != nil {
		return err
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

	bounded := &boundedCtxReader{ctx: ctx, r: r, limit: maxExpanded}
	tr := tar.NewReader(bounded)
	extracted := make(map[string]bool, len(ordered))
	var createdPaths []string
	cleanupCreated := func() {
		for _, p := range createdPaths {
			_ = os.Remove(p)
		}
	}
	if err := scanTarMembers(ctx, tr, byName, extracted, &createdPaths, label, maxEntries, maxExpanded); err != nil {
		cleanupCreated()
		return err
	}
	for _, m := range ordered {
		if !extracted[m.cleanName] {
			cleanupCreated()
			return fmt.Errorf("archive did not contain %s. Try: check the pinned release manifest", m.spec.Name)
		}
	}
	return nil
}

func scanTarMembers(
	ctx context.Context,
	tr *tar.Reader,
	byName map[string]*validatedMember,
	extracted map[string]bool,
	createdPaths *[]string,
	label string,
	maxEntries int,
	maxExpanded int64,
) error {
	for entries := 0; ; {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("extract %s cancelled: %w", label, err)
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return classifyTarReadErr(ctx, err, label, maxExpanded)
		}
		entries++
		if maxEntries > 0 && entries > maxEntries {
			return fmt.Errorf("extract %s: archive exceeds %d entries. Try: check the pinned release manifest", label, maxEntries)
		}
		if err := extractMatchingTarEntry(ctx, tr, hdr, byName, extracted, createdPaths, maxExpanded); err != nil {
			return err
		}
	}
}

func classifyTarReadErr(ctx context.Context, err error, label string, maxExpanded int64) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("extract %s cancelled: %w", label, ctxErr)
	}
	if errors.Is(err, errArchiveExpandedLimit) {
		return fmt.Errorf("extract %s: archive expanded data exceeds %d-byte limit. Try: check the pinned release manifest", label, maxExpanded)
	}
	return fmt.Errorf("read archive entry: %w. Try: retry the download", err)
}

func extractMatchingTarEntry(
	ctx context.Context,
	tr *tar.Reader,
	hdr *tar.Header,
	byName map[string]*validatedMember,
	extracted map[string]bool,
	createdPaths *[]string,
	maxExpanded int64,
) error {
	clean := cleanArchiveMember(hdr.Name)
	want, ok := byName[clean]
	if !ok {
		return nil
	}
	if extracted[clean] {
		return fmt.Errorf("archive contains duplicate member %s. Try: check the pinned release manifest", want.spec.Name)
	}
	if hdr.Typeflag != tar.TypeReg {
		return fmt.Errorf("archive member %s is not a regular file", want.spec.Name)
	}
	if err := writeVerifiedMemberFile(ctx, tr, want, maxExpanded); err != nil {
		return err
	}
	extracted[clean] = true
	*createdPaths = append(*createdPaths, filepath.Clean(want.spec.DstPath))
	return nil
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

func writeVerifiedMemberFile(ctx context.Context, r io.Reader, want *validatedMember, maxExpanded int64) error {
	dstPath := filepath.Clean(want.spec.DstPath)
	member := want.spec.Name
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return fmt.Errorf("prepare directory for %s: %w", member, err)
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, want.mode)
	if err != nil {
		return fmt.Errorf("create extracted part file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(dstPath)
		}
	}()
	if err := out.Chmod(want.mode); err != nil {
		_ = out.Close()
		return fmt.Errorf("chmod extracted %s: %w", member, err)
	}

	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(&ctxReader{ctx: ctx, r: r}, want.limit+1))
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
	if want.spec.ExactSize >= 0 {
		if n != want.spec.ExactSize {
			return fmt.Errorf("extracted %s size %d differs from manifest %d. Try: retry the download", member, n, want.spec.ExactSize)
		}
	} else if n > want.limit {
		return fmt.Errorf("extracted %s exceeds %d-byte size limit. Try: check the pinned release manifest", member, want.limit)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want.normSHA {
		return fmt.Errorf("extracted %s %w (%s differs from manifest %s). Try: retry or check the release manifest", member, ErrArchiveDigestMismatch, shortHex(got), shortHex(want.normSHA))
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
