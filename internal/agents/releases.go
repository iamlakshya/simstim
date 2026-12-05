package agents

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"
)

//go:embed releases.toml
var releasesTOML string

// ReleaseFormat describes how a pinned agent release artefact is packaged.
type ReleaseFormat string

const (
	// ReleaseBinary is a standalone Linux ELF executable verified directly by
	// SHA-256 and mounted read-only from the content-addressed artefact store.
	ReleaseBinary ReleaseFormat = "binary"
	// ReleaseTarGz is a gzip-compressed tar archive containing a single pinned
	// Linux executable named by ArchiveMember.
	ReleaseTarGz ReleaseFormat = "tar.gz"
	// ReleaseNPM is a self-contained npm tarball verified by SHA-256 and SRI
	// integrity (sha512-...), extracted read-only and launched via Entrypoint.
	ReleaseNPM ReleaseFormat = "npm"
)

// ReleaseAsset describes one verified downloadable artefact for a pinned agent.
type ReleaseAsset struct {
	URL           string `toml:"url" json:"url"`
	SHA256        string `toml:"sha256" json:"sha256"`
	Size          int64  `toml:"size" json:"size"`
	Integrity     string `toml:"integrity" json:"integrity,omitempty"`
	ArchiveMember string `toml:"archive_member" json:"archive_member,omitempty"`
	Entrypoint    string `toml:"entrypoint" json:"entrypoint,omitempty"`
}

// Release pins an agent's verified upstream release for walled sessions
// (decision 0061).
type Release struct {
	Kind        string                  `toml:"kind" json:"-"`
	Version     string                  `toml:"version" json:"version"`
	Format      ReleaseFormat           `toml:"format" json:"format"`
	Binary      string                  `toml:"binary" json:"binary"`
	Platforms   map[string]ReleaseAsset `toml:"platforms" json:"platforms,omitempty"`
	Tarball     *ReleaseAsset           `toml:"tarball" json:"tarball,omitempty"`
	Watch       string                  `toml:"watch" json:"-"`
	Repo        string                  `toml:"repo" json:"-"`
	Ref         string                  `toml:"ref" json:"-"`
	Commit      string                  `toml:"commit" json:"-"`
	Tag         string                  `toml:"tag" json:"-"`
	Package     string                  `toml:"package" json:"package,omitempty"`
	UpstreamURL string                  `toml:"upstream_url" json:"-"`
}

// ReleasePlatform is the JSON representation of one platform entry inside a
// pinned Release so machine output uses snake_case keys throughout.
type ReleasePlatform struct {
	Platform string `json:"platform"`
	ReleaseAsset
}

// MarshalJSON encodes Release with deterministic, snake_case JSON keys (listing
// per-platform assets as an ordered array instead of slash-keyed map entries).
func (r Release) MarshalJSON() ([]byte, error) {
	type jsonRelease struct {
		Version   string            `json:"version"`
		Format    ReleaseFormat     `json:"format"`
		Binary    string            `json:"binary"`
		Package   string            `json:"package,omitempty"`
		Platforms []ReleasePlatform `json:"platforms,omitempty"`
		Tarball   *ReleaseAsset     `json:"tarball,omitempty"`
	}
	out := jsonRelease{
		Version: r.Version,
		Format:  r.Format,
		Binary:  r.Binary,
		Package: r.Package,
		Tarball: r.Tarball,
	}
	if len(r.Platforms) > 0 {
		keys := slices.Collect(maps.Keys(r.Platforms))
		sort.Strings(keys)
		out.Platforms = make([]ReleasePlatform, 0, len(keys))
		for _, k := range keys {
			out.Platforms = append(out.Platforms, ReleasePlatform{
				Platform:     k,
				ReleaseAsset: r.Platforms[k],
			})
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("encode agent release %s: %w", r.Kind, err)
	}
	return b, nil
}

// BinaryName returns the pinned executable name, falling back to fallback when
// Binary is unset.
func (r *Release) BinaryName(fallback string) string {
	if r != nil && strings.TrimSpace(r.Binary) != "" {
		return strings.TrimSpace(r.Binary)
	}
	return strings.TrimSpace(fallback)
}

// AssetFor returns the pinned release asset for goos/goarch (for example
// "linux", "amd64"). Platform-independent npm tarballs serve both linux/amd64
// and linux/arm64.
func (r *Release) AssetFor(goos, goarch string) (ReleaseAsset, bool) {
	if r == nil {
		return ReleaseAsset{}, false
	}
	key := goos + "/" + goarch
	if asset, ok := r.Platforms[key]; ok {
		return asset, true
	}
	if r.Tarball != nil && goos == "linux" && (goarch == "amd64" || goarch == "arm64") {
		return *r.Tarball, true
	}
	return ReleaseAsset{}, false
}

// SupportedPlatforms returns the sorted platform keys ("linux/amd64",
// "linux/arm64", ...) that r provides.
func (r *Release) SupportedPlatforms() []string {
	if r == nil {
		return nil
	}
	if len(r.Platforms) > 0 {
		keys := slices.Collect(maps.Keys(r.Platforms))
		sort.Strings(keys)
		return keys
	}
	if r.Tarball != nil {
		return []string{"linux/amd64", "linux/arm64"}
	}
	return nil
}

// PinnedSHA256Hexes returns every lowercase SHA-256 hex digest pinned across
// the built-in agent table so host artefact pruning retains all active pinned
// agent releases.
func PinnedSHA256Hexes() []string {
	table, err := loadTableCached()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, a := range table {
		if a.Release == nil {
			continue
		}
		if a.Release.Tarball != nil {
			add(a.Release.Tarball.SHA256)
		}
		for _, asset := range a.Release.Platforms {
			add(asset.SHA256)
		}
	}
	sort.Strings(out)
	return out
}

type releaseFile struct {
	Version int       `toml:"version"`
	Agents  []Release `toml:"agent"`
}

var (
	tableOnce   sync.Once
	cachedTable []Agent
	errTable    error
)

func loadTableCached() ([]Agent, error) {
	tableOnce.Do(func() {
		cachedTable, errTable = loadTableFromTOML(builtinTable(), []byte(releasesTOML))
	})
	return cachedTable, errTable
}

func loadTableFromTOML(base []Agent, raw []byte) ([]Agent, error) {
	var parsed releaseFile
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("internal/agents/releases.toml: decode: %w", err)
	}
	if parsed.Version != 1 {
		return nil, fmt.Errorf("internal/agents/releases.toml: unsupported version %d", parsed.Version)
	}
	byKind := make(map[string]*Release, len(parsed.Agents))
	for i := range parsed.Agents {
		rel := parsed.Agents[i]
		if _, dup := byKind[rel.Kind]; dup {
			return nil, fmt.Errorf("internal/agents/releases.toml: duplicate agent %q", rel.Kind)
		}
		byKind[rel.Kind] = &rel
	}
	out := cloneAgents(base)
	for i := range out {
		if rel, ok := byKind[out[i].Kind]; ok {
			out[i].Release = cloneRelease(rel)
			delete(byKind, out[i].Kind)
		}
	}
	if len(byKind) > 0 {
		unknown := slices.Collect(maps.Keys(byKind))
		sort.Strings(unknown)
		return nil, fmt.Errorf("internal/agents/releases.toml: unknown agent kind(s): %s", strings.Join(unknown, ", "))
	}
	return out, nil
}
