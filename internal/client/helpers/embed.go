// Package helpers embeds the host helper binaries that the client installs on hosts.
//
// The binaries are build output and are not in git. `just helpers` (or the release
// build) writes them here before the client is built. A client built without them
// (go install) fetches them from its release with Fetch, and can still talk to
// hosts that already have a matching helper.
package helpers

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
)

//go:embed *
var files embed.FS

// helperMeta caches derived metadata for the active embedded or fetched helper
// set so hot paths (client.Dial, HelperVersion, Digests) do not re-read and
// re-hash tens of megabytes of helper binaries on every call. Instances are
// immutable once published.
type helperMeta struct {
	files      embed.FS
	fetchedGen uint64
	embedded   bool
	version    string
	platforms  []string
	digests    []HelperDigest
	digestBy   map[string]string
}

var meta *helperMeta

// read returns a defensive copy of a helper by name: from this build, or else
// from the helpers Fetch downloaded.
func read(name string) ([]byte, bool) {
	fetchMu.RLock()
	defer fetchMu.RUnlock()
	if b, err := fs.ReadFile(files, name); err == nil && len(b) > 0 {
		return b, true
	}
	b, ok := fetched[name]
	if !ok || len(b) == 0 {
		return nil, false
	}
	return slices.Clone(b), true
}

// fsGlob lists helpers by pattern: this build's, or else the fetched ones.
func fsGlob(pattern string) ([]string, error) {
	names, err := fs.Glob(files, pattern)
	if err != nil {
		return nil, fmt.Errorf("glob %s: %w", pattern, err)
	}
	return names, nil
}

func allNamesLocked(pattern string) []string {
	if names, _ := fsGlob(pattern); len(names) > 0 {
		return names
	}
	var names []string
	for n := range fetched {
		if ok, _ := filepath.Match(pattern, n); ok {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

func copyHelperLocked(name string, dst io.Writer) (int64, error) {
	if f, err := files.Open(name); err == nil {
		defer f.Close()
		if st, err := f.Stat(); err == nil && st.Size() > 0 {
			n, cerr := io.Copy(dst, f)
			if cerr != nil {
				return 0, fmt.Errorf("copy embedded helper %s: %w", name, cerr)
			}
			return n, nil
		}
	}
	if b := fetched[name]; len(b) > 0 {
		n, werr := dst.Write(b)
		if werr != nil {
			return 0, fmt.Errorf("write cached helper %s: %w", name, werr)
		}
		return int64(n), nil
	}
	return 0, nil
}

func snapshot() *helperMeta {
	fetchMu.RLock()
	m := meta
	curFiles, curGen := files, fetchedGen
	fetchMu.RUnlock()
	if m != nil && m.files == curFiles && m.fetchedGen == curGen {
		return m
	}
	fetchMu.Lock()
	defer fetchMu.Unlock()
	if meta != nil && meta.files == files && meta.fetchedGen == fetchedGen {
		return meta
	}
	meta = computeMetaLocked()
	return meta
}

func computeMetaLocked() *helperMeta {
	embedHosts, _ := fsGlob("host-*")
	hostNames := allNamesLocked("host-*")
	vtNames := allNamesLocked("vt-*")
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
			if nbytes, err := copyHelperLocked(n, io.MultiWriter(verHash, fh)); err == nil && nbytes > 0 {
				digestBy[n] = hex.EncodeToString(fh.Sum(nil))
				hashedCount++
			}
			continue
		}
		if nbytes, err := copyHelperLocked(n, verHash); err == nil && nbytes > 0 {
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
		files:      files,
		fetchedGen: fetchedGen,
		embedded:   len(embedHosts) > 0,
		version:    ver,
		platforms:  hostNames,
		digests:    digests,
		digestBy:   digestBy,
	}
}

// For returns the helper binary for a host platform, such as "linux", "amd64".
func For(goos, goarch string) ([]byte, bool) { return read("host-" + goos + "-" + goarch) }

// VT returns the shadow-terminal binary for a host platform, if this build has it.
func VT(goos, goarch string) ([]byte, bool) { return read("vt-" + goos + "-" + goarch) }

// Version identifies this set of helpers. It changes whenever any helper changes,
// so each build installs into its own folder on the host and running sessions
// keep their own binary.
func Version() string { return snapshot().version }

// Platforms lists the host platforms there are helpers for.
func Platforms() []string { return slices.Clone(snapshot().platforms) }

// HelperDigest names one host helper binary and its expected SHA-256 digest
// (lowercase hex).
type HelperDigest struct {
	OS     string
	Arch   string
	SHA256 string
}

// DigestFor returns the expected SHA-256 digest (lowercase hex) of the host
// helper for goos/goarch, from this build's embedded helpers or the cache.
func DigestFor(goos, goarch string) (string, bool) {
	sum, ok := snapshot().digestBy["host-"+goos+"-"+goarch]
	return sum, ok
}

// Digests returns the expected SHA-256 digests of every host helper this build
// embeds or has loaded from the cache, sorted by platform.
func Digests() []HelperDigest { return slices.Clone(snapshot().digests) }
