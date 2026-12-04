package host

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
)

// enableRuntimeFSVerity turns on fs-verity for VMM and kernel store files
// (spec 20.5). Tests replace it to assert ioctl calls on any filesystem.
var enableRuntimeFSVerity = supply.EnableFSVerity

type activeRuntimeTransfer struct {
	id     string
	sha256 string
	name   string
	size   int64
	bytes  atomic.Int64
}

// runtimeTransferTracker tracks in-flight runtime and pinned-agent downloads
// for a concrete owner (such as a bridge instance) without package-global
// mutable state. A nil tracker is a safe no-op.
type runtimeTransferTracker struct {
	mu        sync.Mutex
	transfers map[string]*activeRuntimeTransfer
}

func newRuntimeTransferTracker() *runtimeTransferTracker {
	return &runtimeTransferTracker{transfers: map[string]*activeRuntimeTransfer{}}
}

func (r *runtimeTransferTracker) register(shaHex, name string, size int64) *activeRuntimeTransfer {
	if r == nil {
		return nil
	}
	t := &activeRuntimeTransfer{
		id:     randomHex(),
		sha256: shaHex,
		name:   name,
		size:   size,
	}
	r.mu.Lock()
	if r.transfers == nil {
		r.transfers = map[string]*activeRuntimeTransfer{}
	}
	r.transfers[t.id] = t
	r.mu.Unlock()
	return t
}

func (r *runtimeTransferTracker) unregister(t *activeRuntimeTransfer) {
	if r == nil || t == nil {
		return
	}
	r.mu.Lock()
	delete(r.transfers, t.id)
	r.mu.Unlock()
}

func (r *runtimeTransferTracker) snapshot() []api.RuntimeTransfer {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	active := make([]api.RuntimeTransfer, 0, len(r.transfers))
	for _, tr := range r.transfers {
		active = append(active, api.RuntimeTransfer{
			SHA256: tr.sha256,
			Name:   tr.name,
			Bytes:  tr.bytes.Load(),
			Size:   tr.size,
		})
	}
	r.mu.Unlock()
	sort.Slice(active, func(i, j int) bool { return active[i].SHA256 < active[j].SHA256 })
	return active
}

type runtimeTransfersCtxKey struct{}

func withRuntimeTransfers(ctx context.Context, r *runtimeTransferTracker) context.Context {
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, runtimeTransfersCtxKey{}, r)
}

func runtimeTransfersFromContext(ctx context.Context) *runtimeTransferTracker {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(runtimeTransfersCtxKey{}).(*runtimeTransferTracker)
	return r
}

type progressWriter struct {
	t *activeRuntimeTransfer
}

func (w progressWriter) Write(p []byte) (int, error) {
	if w.t != nil {
		w.t.bytes.Add(int64(len(p)))
	}
	return len(p), nil
}

func ensureArtefactDirs() error {
	for _, dir := range []string{
		paths.ArtefactsDir(),
		paths.ArtefactsIncomingDir(),
		paths.ArtefactsSHA256Dir(),
		paths.ArtefactsRuntimeDir(),
		paths.ArtefactsAgentsDir(),
	} {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			return err
		}
	}
	return nil
}

func validateRuntimeAsset(raw api.RuntimeAsset, needURL bool) (api.RuntimeAsset, error) {
	normHex, ok := api.NormalizeSHA256Hex(raw.SHA256)
	if !ok {
		return api.RuntimeAsset{}, UserError("bad_request", fmt.Sprintf("invalid SHA-256 digest for runtime item %q", raw.Name), "Update the client.")
	}
	if raw.Size <= 0 || raw.Size > maxRuntimeAssetBytes {
		return api.RuntimeAsset{}, UserError("bad_request", fmt.Sprintf("invalid size %d for runtime item %q", raw.Size, raw.Name), "Update the client.")
	}
	if needURL {
		u, err := url.Parse(strings.TrimSpace(raw.URL))
		if err != nil || u.Host == "" {
			return api.RuntimeAsset{}, UserError("bad_request", fmt.Sprintf("invalid download URL for runtime item %q", raw.Name), "Update the client.")
		}
		if !allowInsecureRuntimeURL && !strings.EqualFold(u.Scheme, "https") {
			return api.RuntimeAsset{}, UserError("bad_request", fmt.Sprintf("runtime download URL for %q must use HTTPS", raw.Name), "Use an HTTPS release URL or --images laptop.")
		}
	}
	raw.SHA256 = normHex
	if strings.TrimSpace(raw.FSVerity) != "" {
		fsvHex, ok := api.NormalizeSHA256Hex(raw.FSVerity)
		if !ok {
			return api.RuntimeAsset{}, UserError("bad_request", fmt.Sprintf("invalid fs-verity digest for runtime item %q", raw.Name), "Update the client.")
		}
		raw.FSVerity = fsvHex
	}
	if raw.IsMemberArchive() {
		archHex, ok := api.NormalizeSHA256Hex(raw.ArchiveSHA256)
		if !ok {
			return api.RuntimeAsset{}, UserError("bad_request", fmt.Sprintf("invalid archive SHA-256 digest for runtime item %q", raw.Name), "Update the client.")
		}
		if raw.ArchiveSize <= 0 || raw.ArchiveSize > maxRuntimeAssetBytes {
			return api.RuntimeAsset{}, UserError("bad_request", fmt.Sprintf("invalid archive size %d for runtime item %q", raw.ArchiveSize, raw.Name), "Update the client.")
		}
		raw.ArchiveSHA256 = archHex
	}
	return raw, nil
}

// placeVerifiedArtefact enables fs-verity (when wantVerity is true), sets mode
// on partPath, and moves it into dst. Per spec 14.9.3 and 20.5, when a valid
// file is already at dst, the existing file wins (with fs-verity enabled if
// requested) and partPath is removed; otherwise partPath replaces dst atomically.
func placeVerifiedArtefact(partPath, dst, wantHex string, wantSize int64, mode os.FileMode, wantVerity bool) (bool, error) {
	fsvOn, err := finalizeRuntimeFile(partPath, mode, wantVerity)
	if err != nil {
		return false, err
	}
	if err := os.Link(partPath, dst); err == nil {
		_ = os.Remove(partPath)
		return fsvOn, nil
	} else if errors.Is(err, os.ErrExist) {
		if verifyExistingArtefact(dst, wantHex, wantSize) {
			existFSV, ferr := finalizeRuntimeFile(dst, mode, wantVerity)
			_ = os.Remove(partPath)
			return existFSV, ferr
		}
	}
	if err := os.Rename(partPath, dst); err != nil {
		return false, fmt.Errorf("install runtime artefact %s: %w", dst, err)
	}
	return fsvOn, nil
}

// shouldEnableFSVerity reports whether item gets kernel fs-verity at install
// time: VMM binaries and guest kernels only, never disks (spec 20.5).
func shouldEnableFSVerity(item api.RuntimeAsset) bool {
	return item.Kind == "vmm" || item.Kind == "kernel"
}

func finalizeRuntimeFile(path string, mode os.FileMode, wantVerity bool) (bool, error) {
	if wantVerity {
		enabled, err := enableRuntimeFSVerity(path, mode)
		if err != nil && !errors.Is(err, supply.ErrFSVerityUnsupported) {
			return false, err
		}
		return enabled, nil
	}
	if err := os.Chmod(path, mode); err != nil {
		return false, fmt.Errorf("chmod runtime file: %w", err)
	}
	return false, nil
}

func verifyExistingArtefact(path, wantHex string, wantSize int64) bool {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	fi, err := root.Lstat(name)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != wantSize {
		return false
	}
	f, err := root.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, wantSize+1))
	if err != nil || n != wantSize {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == wantHex
}

func runtimeFileMode(item api.RuntimeAsset) os.FileMode {
	if item.Executable() {
		return 0o555
	}
	return 0o444
}

func randomHex() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
