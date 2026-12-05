package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/supply/digest"
)

const rootfsTouchWindow = time.Hour

// RootfsRecord records the unpacked read-only root filesystem stored beside
// rootfs.img in the host's content-addressed image cache (decision 0061).
type RootfsRecord struct {
	PlatformDigest string    `json:"platform_digest"`
	RootHash       string    `json:"root_hash,omitempty"`
	TarSHA256      string    `json:"tar_sha256"`
	Entries        int64     `json:"entries"`
	Bytes          int64     `json:"bytes"`
	ExtractedAt    time.Time `json:"extracted_at"`
}

// RootfsPath returns the read-only unpacked rootfs directory for a validated
// 64-hex platform digest.
func (s *Store) RootfsPath(hexDigest string) string {
	return filepath.Join(s.Dir, hexDigest, "rootfs")
}

func (s *Store) rootfsRecordPath(hexDigest string) string {
	return filepath.Join(s.Dir, hexDigest, "rootfs.json")
}

// HasRootfs reports whether digest (either 64-hex or "sha256:<hex>") has a
// complete, unpacked read-only rootfs directory and valid rootfs.json record.
func (s *Store) HasRootfs(digest string) (RootfsRecord, bool) {
	hexDigest := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(digest)), "sha256:")
	if !isHex64(hexDigest) {
		return RootfsRecord{}, false
	}
	fi, err := os.Lstat(s.RootfsPath(hexDigest))
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return RootfsRecord{}, false
	}
	rec, err := s.readRootfsRecord(hexDigest)
	if err != nil {
		return RootfsRecord{}, false
	}
	if rec.PlatformDigest != "sha256:"+hexDigest {
		return RootfsRecord{}, false
	}
	return rec, true
}

// VerifiedRootfs locates a stored image by digest or reference and checks that
// its unpacked read-only rootfs exists and matches expectedRootHash (when set).
// It never touches the network.
func (s *Store) VerifiedRootfs(query, expectedRootHash string) (api.ImageRecord, string, error) {
	rec, _, err := s.Find(query, runtime.GOARCH)
	if err != nil {
		return api.ImageRecord{}, "", err
	}
	platHex, err := ParseSHA256(rec.PlatformDigest)
	if err != nil {
		return api.ImageRecord{}, "", digestMismatch(rec.Ref, err.Error(), err)
	}
	rf, ok := s.HasRootfs(platHex)
	if !ok {
		return api.ImageRecord{}, "", &Error{
			Code:    CodeNotFound,
			Message: fmt.Sprintf("unpacked root file system for %s is missing from the host store", shortDigest(rec.PlatformDigest)),
			Hint:    "Run `" + brand.Name + " image pull default <host>` (or re-pull the image).",
		}
	}
	wantHash := expectedRootHash
	if wantHash == "" {
		wantHash = rec.RootHash
	}
	if wantHash != "" {
		if !strings.EqualFold(rec.RootHash, wantHash) {
			return api.ImageRecord{}, "", rootMismatchStored(rec.Ref, rec.RootHash, wantHash)
		}
		if !strings.EqualFold(rf.RootHash, wantHash) {
			return api.ImageRecord{}, "", rootMismatchStored(rec.Ref, rf.RootHash, wantHash)
		}
	}
	return rec, s.RootfsPath(platHex), nil
}

// Find locates a stored image by digest, unambiguous hex prefix, or reference
// name for arch (when arch is non-empty). Reference lookup delegates to
// FindByRef so every wall picks the newest ConvertedAt image consistently.
func (s *Store) Find(query, arch string) (api.ImageRecord, string, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return api.ImageRecord{}, "", &Error{
			Code:    CodeNotFound,
			Message: "image reference or digest is empty",
			Hint:    "Run `" + brand.Name + " image ls` to see stored images.",
		}
	}
	if rec, imgPath, err := s.Get(q); err == nil {
		if arch == "" || rec.Arch == "" || rec.Arch == arch {
			return rec, imgPath, nil
		}
	}
	rec, imgPath, err := s.FindByRef(q, arch)
	found := err == nil
	if alt, altPath, aerr := s.FindByRef("docker.io/library/"+q, arch); aerr == nil {
		if !found || alt.ConvertedAt.After(rec.ConvertedAt) {
			rec, imgPath, found = alt, altPath, true
		}
	}
	if found {
		return rec, imgPath, nil
	}
	if ie, ok := AsError(err); ok && ie.Code == CodeNotFound {
		return api.ImageRecord{}, "", &Error{
			Code:    CodeNotFound,
			Message: fmt.Sprintf("no stored image matches %q", q),
			Hint:    "Run `" + brand.Name + " image pull " + q + " <host>`.",
		}
	}
	return api.ImageRecord{}, "", err
}

// EnsureRootfs returns the verified read-only unpacked rootfs directory for
// req. On a cache hit it performs no network I/O and avoids rewriting
// image.json when UsedAt is recent. If the pinned default image is missing (or
// was previously stored as rootfs.img only), it fetches by pinned digest and
// unpacks rootfs/ into the content-addressed store under its per-digest lock.
func (s *Store) EnsureRootfs(ctx context.Context, req PullRequest) (api.ImageRecord, string, error) {
	arch := req.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	ref, pinnedDefault, isDefault := ResolveDefault(req.Ref)
	digest := req.Digest
	if digest == "" && isDefault {
		digest = pinnedDefault
	}
	expectedRoot := req.ExpectedRootHash
	if expectedRoot == "" && isDefault {
		if dp, err := DefaultForArch(arch); err == nil {
			expectedRoot = dp.RootHash
		}
	}

	// Fast path: check for an already stored image with an unpacked rootfs.
	if rec, ok, err := s.findForRootfs(req.Ref, req.Digest, digest, arch, isDefault); err != nil {
		return api.ImageRecord{}, "", err
	} else if ok {
		platHex := strings.TrimPrefix(rec.PlatformDigest, "sha256:")
		if rf, has := s.HasRootfs(platHex); has {
			wantHash := expectedRoot
			if wantHash == "" {
				wantHash = rec.RootHash
			}
			if wantHash != "" {
				if !strings.EqualFold(rec.RootHash, wantHash) {
					return api.ImageRecord{}, "", rootMismatchStored(rec.Ref, rec.RootHash, wantHash)
				}
				if !strings.EqualFold(rf.RootHash, wantHash) {
					return api.ImageRecord{}, "", rootMismatchStored(rec.Ref, rf.RootHash, wantHash)
				}
			}
			s.touchIfStale(ctx, platHex, rec)
			return rec, s.RootfsPath(platHex), nil
		}
		// Stored rootfs.img exists without an unpacked rootfs/ (for example,
		// pulled before rootfs unpacking was added). Fetch strictly by the
		// stored pinned platform digest and unpack rootfs/ under lock.
		if err := s.unpackStoredImage(ctx, rec, expectedRoot, req.PullOptions, req.Limits); err != nil {
			return api.ImageRecord{}, "", err
		}
		return rec, s.RootfsPath(platHex), nil
	}

	if !isDefault {
		return api.ImageRecord{}, "", &Error{
			Code:    CodeNotFound,
			Message: fmt.Sprintf("image %q is not stored on this host", strings.TrimSpace(req.Ref)),
			Hint:    "Run `" + brand.Name + " image pull " + strings.TrimSpace(req.Ref) + " <host>`.",
		}
	}

	req.Ref = ref
	req.Digest = digest
	req.Arch = arch
	req.ExpectedRootHash = expectedRoot
	rec, err := s.Pull(ctx, req)
	if err != nil {
		return api.ImageRecord{}, "", err
	}
	platHex := strings.TrimPrefix(rec.PlatformDigest, "sha256:")
	return rec, s.RootfsPath(platHex), nil
}

func (s *Store) findForRootfs(rawRef, explicitDigest, digest, arch string, isDefault bool) (api.ImageRecord, bool, error) {
	if explicitDigest != "" {
		return s.findStored(explicitDigest, arch)
	}
	if isDefault {
		if dp, err := DefaultForArch(arch); err == nil {
			if rec, ok, ferr := s.findStored(dp.PlatformDigest, arch); ferr != nil || ok {
				return rec, ok, ferr
			}
		}
		if digest != "" {
			return s.findStored(digest, arch)
		}
		return api.ImageRecord{}, false, nil
	}
	rec, _, err := s.Find(rawRef, arch)
	if err != nil {
		if ie, ok := AsError(err); ok && ie.Code == CodeNotFound {
			return api.ImageRecord{}, false, nil
		}
		return api.ImageRecord{}, false, err
	}
	return rec, true, nil
}

func (s *Store) touchIfStale(ctx context.Context, platHex string, rec api.ImageRecord) {
	now := s.now()
	if !rec.UsedAt.IsZero() && now.Sub(rec.UsedAt) < rootfsTouchWindow {
		return
	}
	if ctx.Err() != nil {
		return
	}
	unlock, err := lockFileContext(ctx, s.lockPath(platHex), true)
	if err != nil {
		return
	}
	defer unlock()
	cur, err := s.readRecord(platHex)
	if err != nil {
		return
	}
	cur.UsedAt = now
	_ = s.writeRecord(platHex, cur)
}

func (s *Store) unpackStoredImage(ctx context.Context, rec api.ImageRecord, expectedRoot string, popts PullOptions, lim Limits) error {
	platHex, err := ParseSHA256(rec.PlatformDigest)
	if err != nil {
		return digestMismatch(rec.Ref, err.Error(), err)
	}
	unlock, err := lockFileContext(ctx, s.lockPath(platHex), true)
	if err != nil {
		return err
	}
	defer unlock()

	wantRoot := expectedRoot
	if wantRoot == "" {
		wantRoot = rec.RootHash
	}
	if expectedRoot != "" && !strings.EqualFold(rec.RootHash, expectedRoot) {
		return rootMismatchStored(rec.Ref, rec.RootHash, expectedRoot)
	}
	if rf, ok := s.HasRootfs(platHex); ok {
		if wantRoot != "" && !strings.EqualFold(rf.RootHash, wantRoot) {
			return rootMismatchStored(rec.Ref, rf.RootHash, wantRoot)
		}
		return nil
	}

	img, gotPlat, err := Fetch(ctx, rec.Ref, rec.PlatformDigest, rec.Arch, popts)
	if err != nil {
		return err
	}
	if gotPlat != rec.PlatformDigest {
		return digestMismatch(rec.Ref, fmt.Sprintf("platform manifest %s does not match stored %s", gotPlat, rec.PlatformDigest), nil)
	}

	rfDest := s.RootfsPath(platHex)
	rfStageParent := filepath.Dir(rfDest)
	if err := os.MkdirAll(rfStageParent, 0o700); err != nil {
		return fmt.Errorf("create rootfs parent directory: %w", err)
	}
	rfStage, err := os.MkdirTemp(rfStageParent, ".rootfs-unpack-*")
	if err != nil {
		return fmt.Errorf("create rootfs unpack stage: %w", err)
	}
	defer func() {
		if rfStage != "" {
			_ = RemoveTree(rfStage)
		}
	}()

	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		_, ferr := Flatten(img, rec.Ref, lim, pw)
		_ = pw.CloseWithError(ferr)
		errCh <- ferr
	}()
	rfRec, extErr := ExtractRootfs(pr, rec.Ref, rfStage, lim)
	_ = pr.Close()
	flatErr := <-errCh
	if err := pickUnpackError(flatErr, extErr); err != nil {
		return err
	}
	if err := installRootfsDir(rfStage, rfDest); err != nil {
		return err
	}
	rfStage = ""
	rfRec.PlatformDigest = rec.PlatformDigest
	rfRec.RootHash = wantRoot
	rfRec.ExtractedAt = s.now()
	if err := s.writeRootfsRecord(platHex, rfRec); err != nil {
		_ = RemoveTree(rfDest)
		return err
	}
	return nil
}

func pickUnpackError(flatErr, extErr error) error {
	if flatErr != nil && !errors.Is(flatErr, io.ErrClosedPipe) {
		return flatErr
	}
	if extErr != nil {
		return extErr
	}
	return flatErr
}

func (s *Store) readRootfsRecord(hexDigest string) (RootfsRecord, error) {
	b, err := os.ReadFile(s.rootfsRecordPath(hexDigest))
	if err != nil {
		return RootfsRecord{}, fmt.Errorf("read rootfs record: %w", err)
	}
	var rec RootfsRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return RootfsRecord{}, fmt.Errorf("decode rootfs record: %w", err)
	}
	return rec, nil
}

func (s *Store) writeRootfsRecord(hexDigest string, rec RootfsRecord) error {
	return writeJSONAtomic(s.rootfsRecordPath(hexDigest), rec)
}

func (s *Store) readRecord(hexDigest string) (api.ImageRecord, error) {
	b, err := os.ReadFile(s.recordPath(hexDigest))
	if err != nil {
		return api.ImageRecord{}, fmt.Errorf("read image record: %w", err)
	}
	var rec api.ImageRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return api.ImageRecord{}, fmt.Errorf("decode image record: %w", err)
	}
	return rec, nil
}

func (s *Store) writeRecord(hexDigest string, rec api.ImageRecord) error {
	return writeJSONAtomic(s.recordPath(hexDigest), rec)
}

func isHex64(s string) bool {
	return digest.IsLowerSHA256Hex(s)
}
