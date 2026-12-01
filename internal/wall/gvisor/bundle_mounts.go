package gvisor

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/sandbox"
	"github.com/iamlakshya/simstim/internal/wall/guestenv"
)

func validateKeepSpec(spec Spec, hostHome string) error {
	for _, rel := range spec.KeepFiles {
		if _, err := sandbox.CheckKeepPath(rel); err != nil {
			return fmt.Errorf("gvisor wall: %s (%w). Try: remove startup files from sandbox.keep", api.KeepRefusedCode, err)
		}
	}
	if len(spec.KeepFiles) == 0 {
		return nil
	}
	if !filepath.IsAbs(spec.KeepHost) {
		return errors.New("gvisor wall: keep folder must be an absolute path when keep files are set. Try: check session state paths")
	}
	if guestenv.IsForbiddenHostSource(spec.KeepHost, hostHome) {
		return fmt.Errorf("gvisor wall: refusing to mount host folder %q into the sandbox. Try: use the session image and session workspace only", spec.KeepHost)
	}
	return nil
}

func appendKeepMount(mounts []ociMount, statePaths []string, spec Spec, guestRun string) ([]ociMount, []string) {
	if spec.KeepHost == "" || len(spec.KeepFiles) == 0 {
		return mounts, statePaths
	}
	statePaths = append(statePaths, spec.KeepHost)
	mounts = append(mounts, ociMount{
		Destination: guestRun + "/keep",
		Type:        "bind",
		Source:      spec.KeepHost,
		Options:     []string{"rbind", "rw"},
	})
	return mounts, statePaths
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
