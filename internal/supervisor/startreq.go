package supervisor

import (
	"fmt"
	"slices"
	"sort"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/wall/process"
)

func (s *Supervisor) buildStartReq(secretEnv, notes []string) (guest.StartReq, error) {
	var pkgLevel, minAge, proxyURL, caCertPEM, boundSecretEnv, subscriptionRoute string
	var gitUserName, gitUserEmail, workspaceGuest string
	var runHookKind, runHookRoot, runHookSHA string
	var userEnv, boundPlaceholders, cacheDirs, keep, homeCleanDirs []string
	var homeFiles []api.HomeFile
	resuming := host.WasResuming(s.m)
	if s.m.RunHook != "" {
		runHookKind = "setup"
		if resuming {
			runHookKind = "resume"
		}
	}
	if s.egress != nil {
		caCertPEM = s.egress.CACertPEM()
	}
	loaded, err := host.LoadMirrorHomeFiles(s.id)
	if err != nil {
		return guest.StartReq{}, fmt.Errorf("load mirrored home settings: %w. Try: check session mirror permissions or refresh mirrored settings", err)
	}
	if len(loaded) > 0 {
		homeFiles = loaded
	}
	if s.m.Wall != nil {
		pkgLevel = s.m.Wall.PackageManagers
		minAge = s.m.Wall.MinReleaseAge
		cacheDirs = slices.Clone(s.m.Wall.CacheDirs)
		keep = slices.Clone(s.m.Wall.Keep)
		homeCleanDirs = slices.Clone(s.m.Wall.MirrorCleanDirs)
		gitUserName = s.m.Wall.GitUserName
		gitUserEmail = s.m.Wall.GitUserEmail
		workspaceGuest = s.m.Wall.WorkspaceGuest
		runHookRoot = s.m.Wall.SetupRootGuest
		if resuming {
			runHookSHA = s.m.Wall.ResumeScriptSHA256
		} else {
			runHookSHA = s.m.Wall.SetupScriptSHA256
		}
		if len(s.m.Wall.SandboxEnv) > 0 {
			keys := make([]string, 0, len(s.m.Wall.SandboxEnv))
			for k := range s.m.Wall.SandboxEnv {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			userEnv = make([]string, 0, len(keys))
			for _, k := range keys {
				userEnv = append(userEnv, k+"="+s.m.Wall.SandboxEnv[k])
			}
		}
		if (s.m.Wall.Driver == process.DriverName || s.m.Wall.Driver == "gvisor" || isMicroVMDriver(s.m.Wall.Driver)) && !s.m.Wall.ShareNet {
			proxyURL = process.GuestProxyURL
			boundSecretEnv = s.agentBoundSecretEnv()
			subscriptionRoute = s.subscriptionRoute()
			boundPlaceholders = s.boundPlaceholders(boundSecretEnv)
		}
	}
	var forkFromID, repoRoot string
	if s.m.ForkPending && s.m.ForkOf != "" {
		forkFromID = s.m.ForkOf
	}
	if s.isWallNone() && s.m.Git != nil {
		repoRoot = s.m.Git.RepoRoot
	}
	var wallLevel string
	if s.m.Wall != nil {
		wallLevel = s.m.Wall.Level
	}
	return guest.StartReq{
		Session:           s.id,
		Name:              s.m.Name,
		Agent:             s.m.Agent.Kind,
		Argv:              s.m.Agent.Argv,
		Env:               s.m.Env,
		Secrets:           secretEnv,
		Cwd:               s.m.Cwd,
		Term:              s.m.Term.Term,
		Cols:              s.m.Term.Cols,
		Rows:              s.m.Term.Rows,
		RunHook:           s.m.RunHook,
		RunHookKind:       runHookKind,
		RunHookRoot:       runHookRoot,
		RunHookSHA256:     runHookSHA,
		WorktreeNew:       s.m.Git != nil && s.m.Git.CreatedBy && !resuming,
		RepoRoot:          repoRoot,
		Notes:             notes,
		AgentID:           s.m.Agent.AgentSessionID,
		IDSource:          s.m.Agent.IDSource,
		PackageManagers:   pkgLevel,
		MinReleaseAge:     minAge,
		UserEnv:           userEnv,
		CacheDirs:         cacheDirs,
		ProxyURL:          proxyURL,
		CACertPEM:         caCertPEM,
		BoundSecretEnv:    boundSecretEnv,
		SubscriptionRoute: subscriptionRoute,
		BoundPlaceholders: boundPlaceholders,
		Keep:              keep,
		SSHAgent:          s.hasSSHKeys(),
		HomeFiles:         homeFiles,
		HomeCleanDirs:     homeCleanDirs,
		DecoyFiles:        slices.Clone(s.decoyFiles),
		GitUserName:       gitUserName,
		GitUserEmail:      gitUserEmail,
		WorkspaceGuest:    workspaceGuest,
		ForkFromID:        forkFromID,
		WallLevel:         wallLevel,
		ImageRef:          host.SessionImageLabel(s.m),
	}, nil
}
