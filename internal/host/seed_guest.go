package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

// sandboxHostHasGit reports whether the host has a usable git binary for
// host-side process/gvisor repository seeding. Tests may override it to
// exercise zero-git host staging inside process and gvisor walls.
var sandboxHostHasGit = func() bool { return haveGit() && gitVersionGate(context.Background()) == nil }

// GuestSeedStageDir returns the session's transient staging folder mounted
// read-only into process and gVisor walls when the host has no usable git and
// wall-init extracts seeded repositories with the session image's git.
func GuestSeedStageDir(id string) string {
	return filepath.Join(paths.SessionDir(id), "seed-stage")
}

// HasGuestSeedStage reports whether session id has a pending guest-side git
// seed plan waiting to be extracted on its first sandbox start.
func HasGuestSeedStage(id string) bool {
	if id == "" {
		return false
	}
	fi, err := os.Stat(filepath.Join(GuestSeedStageDir(id), "plan.json"))
	return err == nil && fi.Mode().IsRegular()
}

// RemoveGuestSeedStage deletes all staged bundles, patches, untracked files
// and plan.json after guest-side seeding completes so restarts keep the
// workspace untouched and staged data does not linger on host disk.
func RemoveGuestSeedStage(id string) {
	if id == "" {
		return
	}
	dir := GuestSeedStageDir(id)
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			_ = removeSessionDir(filepath.Join(dir, e.Name()))
		}
	}
	_ = removeSessionDir(dir)
}

// stageSandboxedReposForGuest prepares staged git bundles, uncommitted patches
// and untracked files under GuestSeedStageDir(m.ID) so wall-init extracts them
// inside the process or gVisor wall with the session image's git when the host
// has no usable git binary (decision 0061).
func stageSandboxedReposForGuest(m *Manifest, stageDir string, seeds []api.SeedRepoSpec) (func(), error) {
	workBase := paths.WorkDir(m.ID)
	if err := paths.EnsurePrivateDir(workBase); err != nil {
		return nil, err
	}
	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return nil, UserError("seed_failed", "staged seed bundles are missing", "Run the command again.")
	}
	defer stageRoot.Close()

	seedStageDir := GuestSeedStageDir(m.ID)
	_ = os.RemoveAll(seedStageDir)
	if err := paths.EnsurePrivateDir(seedStageDir); err != nil {
		return nil, fmt.Errorf("create sandbox seed-stage folder: %w", err)
	}
	var createdDirs []string
	rollback := func() {
		RemoveGuestSeedStage(m.ID)
		for _, d := range createdDirs {
			_ = removeSessionDir(d)
		}
	}
	handedOff := false
	defer func() {
		if !handedOff {
			rollback()
		}
	}()
	dstRoot, err := os.OpenRoot(seedStageDir)
	if err != nil {
		return nil, fmt.Errorf("open sandbox seed-stage folder: %w", err)
	}
	defer dstRoot.Close()

	seenNames := map[string]bool{}
	plan := make([]api.GuestSeedItem, 0, len(seeds))
	records := make([]api.SeedRepoRecord, 0, len(seeds))
	var budget stageCopyBudget
	for i, s := range seeds {
		if err := validateRepoBaseName(s.Name); err != nil {
			return nil, err
		}
		if seenNames[s.Name] {
			return nil, UserError("seed_conflict", fmt.Sprintf("two seeded repositories share the name %q", s.Name),
				"Seed repositories with distinct folder names.")
		}
		seenNames[s.Name] = true
		destDir := filepath.Join(workBase, s.Name)
		if _, statErr := os.Lstat(destDir); errors.Is(statErr, os.ErrNotExist) {
			createdDirs = append(createdDirs, destDir)
		}
		if err := paths.EnsurePrivateDir(destDir); err != nil {
			return nil, fmt.Errorf("create seed workspace folder %s: %w", s.Name, err)
		}
		item, head, err := copyOneSeedForGuest(stageRoot, dstRoot, i, s, false, "", &budget)
		if err != nil {
			return nil, err
		}
		plan = append(plan, item)
		records = append(records, api.SeedRepoRecord{
			Name:     s.Name,
			Dir:      destDir,
			Branch:   s.Branch,
			SeedHead: head,
		})
	}

	m.SeedRepos = records
	attachSeedWorkspaces(m, workBase, records)
	recordSeedHeads(m, records)

	cwdRel := ""
	if len(records) == 1 && isMirroredWorkspace(m) && m.Wall != nil && m.Wall.WorkspaceGuest != "" && m.Cwd != "" {
		if rel, matched := trimGuestPrefix(path.Clean(m.Cwd), path.Clean(m.Wall.WorkspaceGuest)); matched {
			cwdRel = rel
		}
	}
	for i := range plan {
		plan[i].DestRel = ""
		plan[i].DestGuest = hostToGuestPath(m, records[i].Dir)
	}
	if len(plan) == 1 && cwdRel != "" {
		plan[0].CwdRel = cwdRel
	}

	rawPlan, err := json.Marshal(plan)
	if err != nil {
		return nil, fmt.Errorf("encode guest seed plan: %w", err)
	}
	if err := dstRoot.WriteFile("plan.json", rawPlan, 0o600); err != nil {
		return nil, fmt.Errorf("write guest seed plan: %w", err)
	}
	handedOff = true
	return rollback, nil
}

func hostToGuestPath(m *Manifest, hostDir string) string {
	if !isWalled(m) {
		return hostDir
	}
	if m.Wall.WorkspaceHost == hostDir && m.Wall.WorkspaceGuest != "" {
		return m.Wall.WorkspaceGuest
	}
	for _, wm := range m.Wall.ExtraRW {
		if wm.Source == hostDir && wm.Dest != "" {
			return wm.Dest
		}
	}
	for _, wm := range m.Wall.ExtraRO {
		if wm.Source == hostDir && wm.Dest != "" {
			return wm.Dest
		}
	}
	return hostDir
}

// ResolvePullGuestRepo resolves the guest workspace path and trusted seed head
// OID for walled bundle pulls, honouring --repo on multi-repo sessions
// (isolation spec 6.10, 17.4).
func ResolvePullGuestRepo(m *Manifest, wantRepo string) (guestDir, seedHead string, err error) {
	hostDir, err := resolvePullRepoDir(m, wantRepo)
	if err != nil {
		return "", "", err
	}
	guestDir = hostToGuestPath(m, hostDir)
	for _, r := range m.SeedRepos {
		if r.Dir == hostDir && r.SeedHead != "" {
			return guestDir, r.SeedHead, nil
		}
	}
	if m != nil && len(m.SeedHeads) > 0 {
		if sha := m.SeedHeads[guestDir]; sha != "" {
			return guestDir, sha, nil
		}
		if sha := m.SeedHeads[m.Cwd]; sha != "" {
			return guestDir, sha, nil
		}
	}
	return guestDir, "", nil
}
