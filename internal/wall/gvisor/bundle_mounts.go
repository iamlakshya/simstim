package gvisor

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

func validateSeedStageHost(seedStageHost, hostHome string) error {
	if seedStageHost == "" {
		return nil
	}
	if !filepath.IsAbs(seedStageHost) {
		return errors.New("gvisor wall: seed stage folder must be an absolute path. Try: check session state paths")
	}
	if isForbiddenHostSource(seedStageHost, hostHome) {
		return fmt.Errorf("gvisor wall: refusing to mount host folder %q into the sandbox. Try: use the session image and session workspace only", seedStageHost)
	}
	return nil
}

func appendSeedStageMount(mounts []ociMount, seedStageHost, guestRun string) []ociMount {
	if seedStageHost == "" {
		return mounts
	}
	return append(mounts, ociMount{
		Destination: guestRun + "/seed-stage",
		Type:        "bind",
		Source:      seedStageHost,
		Options:     []string{"rbind", "ro"},
	})
}

// appendHomeParentTmpfs mounts agent-owned tmpfs directories for every
// intermediate parent directory strictly between guestHome and any bind mount
// under guestHome (StateDirs, CacheDirs, or a nested mirrored workspace).
//
// Without this, runsc creates missing parent mountpoints (such as ~/.claude,
// ~/.codex, ~/.cache, or ~/src) inside the HOME tmpfs as Sentry UID 0 (0755),
// preventing wall-init and the agent (running as UID 1000) from writing
// mirrored settings or sibling files in those directories.
func appendHomeParentTmpfs(mounts []ociMount, guestHome string, bindDests []string, uidOpt, gidOpt string) []ociMount {
	homeClean := path.Clean(guestHome)
	prefix := homeClean + "/"
	bindSet := make(map[string]bool, len(bindDests))
	for _, dst := range bindDests {
		bindSet[path.Clean(dst)] = true
	}
	seen := make(map[string]bool)
	var parents []string
	for _, dst := range bindDests {
		clean := path.Clean(dst)
		rel, ok := strings.CutPrefix(clean, prefix)
		if !ok || rel == "" {
			continue
		}
		segs := strings.Split(rel, "/")
		cur := homeClean
		for _, seg := range segs[:len(segs)-1] {
			cur += "/" + seg
			if bindSet[cur] || seen[cur] {
				continue
			}
			seen[cur] = true
			parents = append(parents, cur)
		}
	}
	sort.Slice(parents, func(i, j int) bool {
		di := strings.Count(parents[i], "/")
		dj := strings.Count(parents[j], "/")
		if di != dj {
			return di < dj
		}
		return parents[i] < parents[j]
	})
	for _, p := range parents {
		mounts = append(mounts, ociMount{
			Destination: p,
			Type:        "tmpfs",
			Source:      "tmpfs",
			Options:     []string{"nosuid", "nodev", "mode=0700", uidOpt, gidOpt},
		})
	}
	return mounts
}
