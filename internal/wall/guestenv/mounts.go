package guestenv

import (
	"errors"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/wall"
)

// HomeSubMount describes one host-to-guest bind mount under guestHome for
// either a kept StateDir or a kept CacheDir.
type HomeSubMount struct {
	Rel       string
	HostPath  string
	GuestPath string
	IsCache   bool
}

// PlanHomeSubMounts merges StateDirs and CacheDirs and orders them together so
// parent directories always mount before nested children (for example a cache
// at .local/share mounts before an agent state dir at .local/share/opencode),
// preventing a parent cache mount from shadowing a child state mount. When the
// exact same path appears in both lists, state takes precedence over cache.
func PlanHomeSubMounts(stateHost string, stateDirs []string, cacheHost string, cacheDirs []string, guestHome string) (mounts []HomeSubMount, statePaths, cachePaths []string) {
	seen := make(map[string]bool, len(stateDirs)+len(cacheDirs))
	mounts = make([]HomeSubMount, 0, len(stateDirs)+len(cacheDirs))
	statePaths = make([]string, 0, len(stateDirs))
	cachePaths = make([]string, 0, len(cacheDirs))

	for _, rel := range stateDirs {
		clean := filepath.Clean(rel)
		slash := path.Clean(filepath.ToSlash(clean))
		if seen[slash] {
			continue
		}
		seen[slash] = true
		hostPath := filepath.Join(stateHost, clean)
		statePaths = append(statePaths, hostPath)
		mounts = append(mounts, HomeSubMount{
			Rel:       slash,
			HostPath:  hostPath,
			GuestPath: guestHome + "/" + slash,
			IsCache:   false,
		})
	}
	for _, rel := range cacheDirs {
		clean := filepath.Clean(rel)
		slash := path.Clean(filepath.ToSlash(clean))
		if seen[slash] {
			continue
		}
		seen[slash] = true
		hostPath := filepath.Join(cacheHost, clean)
		cachePaths = append(cachePaths, hostPath)
		mounts = append(mounts, HomeSubMount{
			Rel:       slash,
			HostPath:  hostPath,
			GuestPath: guestHome + "/" + slash,
			IsCache:   true,
		})
	}

	sort.Slice(mounts, func(i, j int) bool {
		di := strings.Count(mounts[i].Rel, "/")
		dj := strings.Count(mounts[j].Rel, "/")
		if di != dj {
			return di < dj
		}
		if mounts[i].Rel != mounts[j].Rel {
			return mounts[i].Rel < mounts[j].Rel
		}
		// Cache before state on identical depth+path (already deduplicated above).
		return mounts[i].IsCache && !mounts[j].IsCache
	})
	return mounts, statePaths, cachePaths
}

// PreparedMount is one host-to-guest bind mount partitioned from wall.Spec.
type PreparedMount struct {
	Source   string
	Dest     string
	ReadOnly bool
}

// PreparedSession holds the host directories and partitioned mounts prepared
// from a wall.Spec for process and gVisor drivers.
type PreparedSession struct {
	Rootfs         string
	WorkspaceHost  string
	WorkspaceGuest string
	StateHost      string
	CacheHost      string
	ExtraRO        []PreparedMount
	ExtraRW        []PreparedMount
}

// PrepareSessionDirs validates ID/SessionDir, partitions wspec.Mounts into
// workspace + extra RO/RW mounts, and creates SessionDir, scratch work dir
// (when no /work/* writable mount was given), state dir, and cache dir.
func PrepareSessionDirs(wallLabel string, wspec wall.Spec) (PreparedSession, error) {
	if strings.TrimSpace(wspec.ID) == "" || strings.TrimSpace(wspec.SessionDir) == "" {
		return PreparedSession{}, errors.New(wallLabel + ": ID and SessionDir are required. Try: start sessions through the host helper")
	}
	if err := paths.EnsurePrivateDir(wspec.SessionDir); err != nil {
		return PreparedSession{}, err
	}
	wsHost := filepath.Join(wspec.SessionDir, "work")
	wsGuest := "/work/scratch"
	var extraRO, extraRW []PreparedMount
	for _, m := range wspec.Mounts {
		if m.Write && strings.HasPrefix(m.Guest, "/work/") && wsGuest == "/work/scratch" {
			wsHost = m.Host
			wsGuest = m.Guest
			continue
		}
		pm := PreparedMount{Source: m.Host, Dest: m.Guest, ReadOnly: !m.Write}
		if m.Write {
			extraRW = append(extraRW, pm)
		} else {
			extraRO = append(extraRO, pm)
		}
	}
	if wsGuest == "/work/scratch" {
		if err := paths.EnsurePrivateDir(wsHost); err != nil {
			return PreparedSession{}, err
		}
	}
	stateHost := filepath.Join(wspec.SessionDir, "state")
	if err := paths.EnsurePrivateDir(stateHost); err != nil {
		return PreparedSession{}, err
	}
	cacheHost := filepath.Join(wspec.SessionDir, "caches")
	if len(wspec.CacheDirs) > 0 {
		if err := paths.EnsurePrivateDir(cacheHost); err != nil {
			return PreparedSession{}, err
		}
	}
	var rootfs string
	if wspec.Image != nil {
		rootfs = wspec.Image.Path
	}
	return PreparedSession{
		Rootfs:         rootfs,
		WorkspaceHost:  wsHost,
		WorkspaceGuest: wsGuest,
		StateHost:      stateHost,
		CacheHost:      cacheHost,
		ExtraRO:        extraRO,
		ExtraRW:        extraRW,
	}, nil
}
