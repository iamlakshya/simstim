// Package hostbinaries embeds and caches the host helper binaries that the
// client installs on hosts.
//
// The binaries are build output and are not in git. `just helpers` (or the
// release build) writes them here before the client is built. A client built
// without them (go install) fetches them from its release with Fetch, and can
// still talk to hosts that already have a matching helper.
package hostbinaries

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
)

//go:embed *
var embeddedFiles embed.FS

// helperMeta caches derived metadata for the active embedded or fetched helper
// set so hot paths (client.Dial, HelperVersion, Digests) do not re-read and
// re-hash tens of megabytes of helper binaries on every call. Instances are
// immutable once published.
type helperMeta struct {
	embeddedFS embed.FS
	fetchedGen uint64
	embedded   bool
	version    string
	platforms  []string
	digests    []HelperDigest
}

// Store owns an embedded and/or fetched set of host helper binaries,
// serialising fetch operations and caching derived metadata.
type Store struct {
	fetchGate  chan struct{}
	mu         sync.RWMutex
	embeddedFS embed.FS
	fetched    map[string][]byte
	fetchedGen uint64
	meta       *helperMeta
}

// NewStore creates an isolated Store backed by embedded (which may be an empty
// embed.FS).
func NewStore(embedded embed.FS) *Store {
	return &Store{
		fetchGate:  make(chan struct{}, 1),
		embeddedFS: embedded,
	}
}

var defaultStore = NewStore(embeddedFiles)

func (s *Store) setFetchedLocked(m map[string][]byte) {
	s.fetched = m
	s.fetchedGen++
}

func (s *Store) hasFetchedHostHelper() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return hasHostHelper(s.fetched)
}

// read returns a defensive copy of a helper by name: from this store's embedded
// binaries, or else from the binaries Fetch or LoadCached loaded.
func (s *Store) read(name string) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if b, err := fs.ReadFile(s.embeddedFS, name); err == nil && len(b) > 0 {
		return b, true
	}
	b, ok := s.fetched[name]
	if !ok || len(b) == 0 {
		return nil, false
	}
	return slices.Clone(b), true
}

func (s *Store) fsGlobLocked(pattern string) ([]string, error) {
	names, err := fs.Glob(s.embeddedFS, pattern)
	if err != nil {
		return nil, fmt.Errorf("glob %s: %w", pattern, err)
	}
	return names, nil
}

func (s *Store) allNamesLocked(pattern string) []string {
	if names, _ := s.fsGlobLocked(pattern); len(names) > 0 {
		return names
	}
	var names []string
	for n := range s.fetched {
		if ok, _ := filepath.Match(pattern, n); ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

func (s *Store) copyHelperLocked(name string, dst io.Writer) (int64, error) {
	if f, err := s.embeddedFS.Open(name); err == nil {
		defer f.Close()
		if st, err := f.Stat(); err == nil && st.Size() > 0 {
			n, cerr := io.Copy(dst, f)
			if cerr != nil {
				return 0, fmt.Errorf("copy embedded helper %s: %w", name, cerr)
			}
			return n, nil
		}
	}
	if b := s.fetched[name]; len(b) > 0 {
		n, werr := dst.Write(b)
		if werr != nil {
			return 0, fmt.Errorf("write cached helper %s: %w", name, werr)
		}
		return int64(n), nil
	}
	return 0, nil
}

func (s *Store) snapshot() *helperMeta {
	s.mu.RLock()
	m := s.meta
	curFiles, curGen := s.embeddedFS, s.fetchedGen
	s.mu.RUnlock()
	if m != nil && m.embeddedFS == curFiles && m.fetchedGen == curGen {
		return m
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.meta != nil && s.meta.embeddedFS == s.embeddedFS && s.meta.fetchedGen == s.fetchedGen {
		return s.meta
	}
	s.meta = s.computeMetaLocked()
	return s.meta
}

func (s *Store) computeMetaLocked() *helperMeta {
	embedHosts, _ := s.fsGlobLocked("host-*")
	hostNames := s.allNamesLocked("host-*")
	vtNames := s.allNamesLocked("vt-*")
	all := make([]string, 0, len(hostNames)+len(vtNames))
	all = append(all, hostNames...)
	all = append(all, vtNames...)
	sort.Strings(all)

	verHash := sha256.New()
	digestBy := make(map[string]string, len(hostNames))
	hashedCount := 0
	for _, n := range all {
		verHash.Write([]byte(n))
		if strings.HasPrefix(n, "host-") {
			fh := sha256.New()
			if nbytes, err := s.copyHelperLocked(n, io.MultiWriter(verHash, fh)); err == nil && nbytes > 0 {
				digestBy[n] = hex.EncodeToString(fh.Sum(nil))
				hashedCount++
			}
			continue
		}
		if nbytes, err := s.copyHelperLocked(n, verHash); err == nil && nbytes > 0 {
			hashedCount++
		}
	}
	ver := ""
	if hashedCount > 0 {
		ver = hex.EncodeToString(verHash.Sum(nil))[:12]
	}
	digests := make([]HelperDigest, 0, len(hostNames))
	for _, n := range hostNames {
		rest, ok := strings.CutPrefix(n, "host-")
		if !ok {
			continue
		}
		goos, goarch, ok := strings.Cut(rest, "-")
		if !ok || goos == "" || goarch == "" {
			continue
		}
		sum, ok := digestBy[n]
		if !ok {
			continue
		}
		digests = append(digests, HelperDigest{OS: goos, Arch: goarch, SHA256: sum})
	}
	return &helperMeta{
		embeddedFS: s.embeddedFS,
		fetchedGen: s.fetchedGen,
		embedded:   len(embedHosts) > 0,
		version:    ver,
		platforms:  hostNames,
		digests:    digests,
	}
}

// Embedded reports whether s carries embedded host helpers.
func (s *Store) Embedded() bool { return s.snapshot().embedded }

// For returns the helper binary for a host platform, such as "linux", "amd64".
func (s *Store) For(goos, goarch string) ([]byte, bool) { return s.read("host-" + goos + "-" + goarch) }

// VT returns the shadow-terminal binary for a host platform, if available.
func (s *Store) VT(goos, goarch string) ([]byte, bool) { return s.read("vt-" + goos + "-" + goarch) }

// Version identifies this store's set of helpers.
func (s *Store) Version() string { return s.snapshot().version }

// Platforms lists the host platforms there are helpers for.
func (s *Store) Platforms() []string { return slices.Clone(s.snapshot().platforms) }

// Digests returns the expected SHA-256 digests of every host helper in s,
// sorted by platform.
func (s *Store) Digests() []HelperDigest { return slices.Clone(s.snapshot().digests) }

// HelperDigest names one host helper binary and its expected SHA-256 digest
// (lowercase hex).
type HelperDigest struct {
	OS     string
	Arch   string
	SHA256 string
}

// Embedded is true when this build carries its helpers.
func Embedded() bool { return defaultStore.Embedded() }

// For returns the helper binary for a host platform, such as "linux", "amd64".
func For(goos, goarch string) ([]byte, bool) { return defaultStore.For(goos, goarch) }

// VT returns the shadow-terminal binary for a host platform, if this build has it.
func VT(goos, goarch string) ([]byte, bool) { return defaultStore.VT(goos, goarch) }

// Version identifies this set of helpers. It changes whenever any helper changes,
// so each build installs into its own folder on the host and running sessions
// keep their own binary.
func Version() string { return defaultStore.Version() }

// Platforms lists the host platforms there are helpers for.
func Platforms() []string { return defaultStore.Platforms() }

// Digests returns the expected SHA-256 digests of every host helper this build
// embeds or has loaded from the cache, sorted by platform.
func Digests() []HelperDigest { return defaultStore.Digests() }
