package host

import (
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
)

func resolveNewCwd(id string, a NewArgs) (cwd string, missing []string, err error) {
	if a.SeedWorkspace && a.Cwd == "" {
		return paths.WorkDir(id), nil, nil
	}
	cwd = expandHome(a.Cwd)
	missing, err = checkFolder(cwd, a.Worktree)
	return cwd, missing, err
}

func ensureNewCwd(cwd string, missing []string, a NewArgs) (cleanup func(), err error) {
	if a.SeedWorkspace && a.Cwd == "" {
		return nil, paths.EnsurePrivateDir(cwd)
	}
	if len(missing) == 0 {
		return nil, nil
	}
	if !a.MakeFolder {
		return nil, folderQuestion(cwd)
	}
	if err := makeFolders(cwd); err != nil {
		return nil, err
	}
	return func() { removeFolders(missing) }, nil
}

func saveDeferredSession(m *Manifest) (*SessionInfo, error) {
	return saveDeferredSessionWithNeed(m, nil)
}

func saveDeferredSessionWithNeed(m *Manifest, need *api.Need) (*SessionInfo, error) {
	if isWalled(m) && m.SandboxOf == "" {
		if err := admitSandboxWith(m, admitOptions{Verb: "new", Count: 1, Need: need, DryRun: true}); err != nil {
			return nil, err
		}
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(m.ID)); err != nil {
		return nil, err
	}
	if err := paths.EnsurePrivateDir(paths.StageDir(m.ID)); err != nil {
		return nil, err
	}
	m.Status = Status{State: StateStopped, Since: m.CreatedAt, Reason: "waiting for laptop files"}
	if err := m.Save(); err != nil {
		return nil, err
	}
	info := infoFrom(m, false)
	return &info, nil
}
