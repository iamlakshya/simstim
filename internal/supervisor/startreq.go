package supervisor

import (
	"fmt"
	"slices"
	"sort"

	"github.com/iamlakshya/simstim/internal/agents"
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
		const hint = "Check session mirror permissions or refresh mirrored settings."
		return guest.StartReq{}, fmt.Errorf("load mirrored home settings: %w. Try: %s", err, hint)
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
		proxyURL, boundSecretEnv, subscriptionRoute, boundPlaceholders = s.gatewayStartSettingsFor(s.m.Agent.Kind)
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
		Argv:              s.m.Agent.EffectiveLaunchArgv(),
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
		RequireUnit:       s.peerCheck,
	}, nil
}

func (s *Supervisor) gatewayStartSettingsFor(agentKind string) (proxyURL, boundSecretEnv, subscriptionRoute string, boundPlaceholders []string) {
	_, wall := s.manifestWall()
	if wall == nil || wall.ShareNet {
		return "", "", "", nil
	}
	if wall.Driver != process.DriverName && wall.Driver != "gvisor" && !isMicroVMDriver(wall.Driver) {
		return "", "", "", nil
	}
	proxyURL = process.GuestProxyURL
	boundSecretEnv = s.agentBoundSecretEnvFor(agentKind)
	subscriptionRoute = s.subscriptionRouteFor(agentKind)
	boundPlaceholders = s.boundPlaceholdersFor(agentKind, boundSecretEnv)
	return proxyURL, boundSecretEnv, subscriptionRoute, boundPlaceholders
}

// agentBoundSecretEnvFor returns the bound secret name that supplies
// credentials for agentKind's ModelGateway, or "" to use DummyEnv.
func (s *Supervisor) agentBoundSecretEnvFor(agentKind string) string {
	_, wall := s.manifestWall()
	if wall == nil || len(wall.BoundSecrets) == 0 {
		return ""
	}
	agent, ok := agents.Find(agentKind)
	if !ok || agent.ModelGateway == nil {
		return ""
	}
	gwHost := agent.ModelGateway.UpstreamHost()
	for _, b := range wall.BoundSecrets {
		if binding, matched := agents.FindSecretBinding(agent, b.Name); matched && slices.Contains(binding.Hosts, gwHost) {
			return b.Name
		}
	}
	for _, b := range wall.BoundSecrets {
		if slices.Contains(b.Hosts, gwHost) {
			return b.Name
		}
	}
	return ""
}

// subscriptionRouteFor returns agentKind's SubscriptionGateway route slug when
// subscription login is configured for that agent on this sandbox.
func (s *Supervisor) subscriptionRouteFor(agentKind string) string {
	primaryKind, wall := s.manifestWall()
	if wall == nil {
		return ""
	}
	agent, ok := agents.Find(agentKind)
	if !ok || agent.SubscriptionGateway == nil {
		return ""
	}
	if wall.SubscriptionAuth != "" && agentKind == primaryKind {
		return agent.SubscriptionGateway.Route
	}
	if subSecret := agent.SubscriptionGateway.SecretEnv; subSecret != "" {
		for _, b := range wall.BoundSecrets {
			if b.Name == subSecret {
				return agent.SubscriptionGateway.Route
			}
		}
	}
	return ""
}

// boundPlaceholdersFor returns non-secret NAME=placeholder pairs for bound
// secrets not already covered by agentKind's own ModelGateway env or
// SubscriptionGateway auth file.
func (s *Supervisor) boundPlaceholdersFor(agentKind, agentEnv string) []string {
	_, wall := s.manifestWall()
	if wall == nil || len(wall.BoundSecrets) == 0 {
		return nil
	}
	subSecret := ""
	if s.subscriptionRouteFor(agentKind) != "" {
		if agent, ok := agents.Find(agentKind); ok && agent.SubscriptionGateway != nil {
			subSecret = agent.SubscriptionGateway.SecretEnv
		}
	}
	var out []string
	for _, b := range wall.BoundSecrets {
		if b.Name == "" || b.Name == agentEnv || b.Name == subSecret {
			continue
		}
		out = append(out, b.Name+"="+guest.GatewayPlaceholder(b.Name))
	}
	sort.Strings(out)
	return out
}
