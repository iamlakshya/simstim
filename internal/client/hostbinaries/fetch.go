package hostbinaries

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/filelock"
	"github.com/iamlakshya/simstim/internal/release"
)

const (
	maxChecksumsBytes = 1 << 20
	maxSignatureBytes = 64 << 10
	maxBundleBytes    = 128 << 20
	maxTarEntries     = 64
	tarHeaderSlack    = (maxTarEntries + 4) * 1024
)

// Test hooks for trusted signers and size limits.
var (
	trusted                     = release.Signers
	maxHelperBytes        int64 = 64 << 20
	maxTotalExpandedBytes int64 = 256 << 20
)

var errExpandedLimit = errors.New("helper bundle exceeds expanded size limit")

func (s *Store) acquireFetch(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case s.fetchGate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-s.fetchGate
			return nil, err
		}
		return func() { <-s.fetchGate }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// LoadCached loads previously verified and completely published helpers from
// cacheDir into s without touching the network. It reports whether any host
// helpers are now available (embedded, already loaded, or loaded from cacheDir).
func (s *Store) LoadCached(ctx context.Context, version, cacheDir string) bool {
	return s.loadCached(version, cacheDir, func(dir, lockPath string) (map[string][]byte, bool) {
		return tryLoadCacheLocked(ctx, dir, lockPath)
	})
}

// LoadCachedFromDir behaves like LoadCached without requiring a context, for
// non-context metadata accessors that read cached helper versions on demand.
func (s *Store) LoadCachedFromDir(version, cacheDir string) bool {
	return s.loadCached(version, cacheDir, tryLoadCacheNoCtx)
}

func (s *Store) loadCached(version, cacheDir string, loadFn func(dir, lockPath string) (map[string][]byte, bool)) bool {
	if s.Embedded() || s.hasFetchedHostHelper() {
		return true
	}
	if version == "" || cacheDir == "" {
		return false
	}
	_, dir, lockPath := cachePaths(cacheDir, version)
	files, ok := loadFn(dir, lockPath)
	if !ok {
		return false
	}
	s.mu.Lock()
	if !hasHostHelper(s.fetched) {
		s.setFetchedLocked(files)
	}
	s.mu.Unlock()
	return true
}

func hasHostHelper(files map[string][]byte) bool {
	for n, b := range files {
		if strings.HasPrefix(n, "host-") && len(b) > 0 {
			return true
		}
	}
	return false
}

// Fetch makes sure helpers are available in s. A store that embeds them needs
// nothing. Otherwise it loads a complete verified set from the cache, or
// downloads the release bundle for version from base, verifies its SSH
// signature and SHA-256, and publishes it atomically in cacheDir under a
// cross-process lock.
func (s *Store) Fetch(ctx context.Context, version, base, cacheDir string) error {
	if s.Embedded() || s.hasFetchedHostHelper() {
		return nil
	}
	releaseGate, err := s.acquireFetch(ctx)
	if err != nil {
		return err
	}
	defer releaseGate()
	if s.hasFetchedHostHelper() {
		return nil
	}

	parent, dir, lockPath := cachePaths(cacheDir, version)
	if cacheDir != "" && version != "" {
		if files, ok := tryLoadCacheLocked(ctx, dir, lockPath); ok {
			s.mu.Lock()
			s.setFetchedLocked(files)
			s.mu.Unlock()
			return nil
		}
	}

	files, err := download(ctx, version, base)
	if err != nil {
		return err
	}
	if cacheDir != "" && version != "" {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("cache helpers: %w", err)
		}
		unlock, err := filelock.LockContext(ctx, lockPath, cacheLockWait, true)
		if err != nil {
			return fmt.Errorf("lock helper cache: %w", err)
		}
		err = publishCacheDir(dir, files)
		unlock()
		if err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.setFetchedLocked(files)
	s.mu.Unlock()
	return nil
}

// BundleName is the release asset that holds the helpers for version.
func BundleName(version string) string { return "helpers_" + version + ".tar.gz" }

func download(ctx context.Context, version, base string) (map[string][]byte, error) {
	get := func(name string, limit int64) ([]byte, error) {
		return httpGet(ctx, strings.TrimSuffix(base, "/")+"/"+name, limit)
	}
	sums, err := get("checksums.txt", maxChecksumsBytes)
	if err != nil {
		return nil, err
	}
	sig, err := get("checksums.txt.sig", maxSignatureBytes)
	if err != nil {
		return nil, err
	}
	if err := release.VerifyChecksums(ctx, sums, sig, trusted); err != nil {
		return nil, err
	}
	bundle, err := get(BundleName(version), maxBundleBytes)
	if err != nil {
		return nil, err
	}
	want := release.ChecksumOf(sums, BundleName(version))
	got := sha256.Sum256(bundle)
	if want == "" || want != hex.EncodeToString(got[:]) {
		return nil, errors.New("the helper bundle's checksum does not match the signed checksums.txt")
	}
	return untar(ctx, bundle)
}

func httpGet(ctx context.Context, url string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: %s", url, resp.Status)
	}
	b, err := readBounded(ctx, resp.Body, limit)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	return b, nil
}

func readBounded(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	return readBoundedCancel(ctx.Err, r, limit)
}

func readBoundedCancel(checkErr func() error, r io.Reader, limit int64) ([]byte, error) {
	var out bytes.Buffer
	buf := make([]byte, 32<<10)
	for {
		if checkErr != nil {
			if err := checkErr(); err != nil {
				return nil, err
			}
		}
		n, err := r.Read(buf)
		if n > 0 {
			if int64(out.Len())+int64(n) > limit {
				return nil, fmt.Errorf("payload exceeds size limit of %d bytes", limit)
			}
			out.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			return out.Bytes(), nil
		}
		if err != nil {
			return nil, fmt.Errorf("read payload: %w", err)
		}
	}
}

type boundedStreamReader struct {
	r     io.Reader
	read  int64
	limit int64
}

func (b *boundedStreamReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read += int64(n)
	if b.read > b.limit {
		return 0, fmt.Errorf("%w (%d bytes)", errExpandedLimit, b.limit)
	}
	return n, err //nolint:wrapcheck // pass-through io.Reader for archive/tar
}

func untar(ctx context.Context, bundle []byte) (map[string][]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(bundle))
	if err != nil {
		return nil, fmt.Errorf("open the helper bundle: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(&boundedStreamReader{
		r:     zr,
		limit: maxTotalExpandedBytes + tarHeaderSlack,
	})
	files := map[string][]byte{}
	entries := 0
	var totalExpanded int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("extract helper bundle: %w", err)
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read the helper bundle: %w", err)
		}
		entries++
		if entries > maxTarEntries {
			return nil, fmt.Errorf("helper bundle exceeds entry limit of %d", maxTarEntries)
		}
		if err := extractTarEntry(ctx, tr, h, &totalExpanded, files); err != nil {
			return nil, err
		}
	}
	if !hasHostHelper(files) {
		return nil, errors.New("the helper bundle holds no host helpers")
	}
	return files, nil
}

func extractTarEntry(ctx context.Context, tr *tar.Reader, h *tar.Header, totalExpanded *int64, files map[string][]byte) error {
	if h.Size < 0 {
		return fmt.Errorf("helper bundle entry %q has negative size", h.Name)
	}
	if h.Size > maxTotalExpandedBytes-*totalExpanded {
		return fmt.Errorf("%w (%d bytes)", errExpandedLimit, maxTotalExpandedBytes)
	}
	if h.Typeflag != tar.TypeReg {
		*totalExpanded += h.Size
		return nil
	}
	name, keep := tarHelperLeaf(h.Name)
	if !keep {
		*totalExpanded += h.Size
		return nil
	}
	if _, dup := files[name]; dup {
		return fmt.Errorf("helper bundle contains duplicate helper %q", name)
	}
	if h.Size > maxHelperBytes {
		return fmt.Errorf("helper %s exceeds size limit of %d bytes", name, maxHelperBytes)
	}
	b, err := readBounded(ctx, tr, maxHelperBytes)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	*totalExpanded += int64(len(b))
	if *totalExpanded > maxTotalExpandedBytes {
		return fmt.Errorf("%w (%d bytes)", errExpandedLimit, maxTotalExpandedBytes)
	}
	files[name] = b
	return nil
}

func tarHelperLeaf(archiveName string) (string, bool) {
	if !filepath.IsLocal(archiveName) || strings.Contains(archiveName, `\`) {
		return "", false
	}
	return helperLeaf(filepath.Base(archiveName))
}

// helperLeaf returns a canonical cache name, never an archive path.
func helperLeaf(name string) (string, bool) {
	switch name {
	case "host-linux-amd64":
		return "host-linux-amd64", true
	case "host-linux-arm64":
		return "host-linux-arm64", true
	case "vt-linux-amd64":
		return "vt-linux-amd64", true
	case "vt-linux-arm64":
		return "vt-linux-arm64", true
	default:
		return "", false
	}
}
