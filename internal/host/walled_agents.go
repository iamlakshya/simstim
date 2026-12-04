package host

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

// allAgentStateDirs returns the deduplicated union of StateDirs across every
// agent in the agent table so any agent can join a running sandbox without a
// restart (isolation spec 6.11).
func allAgentStateDirs() []string {
	var out []string
	for _, a := range agents.All() {
		for _, rel := range a.StateDirs {
			if rel == "" || slices.Contains(out, rel) {
				continue
			}
			out = append(out, rel)
		}
	}
	return out
}

// validateKeepFiles validates and deduplicates [sandbox] keep paths, returning
// a keep_refused UserError if any entry is disallowed (spec 6.11).
func validateKeepFiles(keep []string) ([]string, error) {
	if len(keep) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(keep))
	for _, raw := range keep {
		clean, err := sandbox.CheckKeepPath(raw)
		if err != nil {
			return nil, UserError(api.KeepRefusedCode, err.Error(), "Remove shell startup and hook files (such as .bashrc or .profile) from [sandbox] keep.")
		}
		if !slices.Contains(out, clean) {
			out = append(out, clean)
		}
	}
	return out, nil
}

// mapPinnedAgentMounts builds read-only mounts under /opt/agents/ strictly from
// verified pinned agent releases in the host's content-addressed artefact store
// (decision 0061). Nothing comes from ~/.local or host PATH.
func mapPinnedAgentMounts(primary PinnedAgent, cached []PinnedAgent) (guestArg0 string, mounts []WallMount, pathDirs []string) {
	seen := map[string]bool{}
	add := func(pa PinnedAgent) string {
		if pa.BinaryPath == "" || pa.BinaryName == "" || seen[pa.Kind] {
			return ""
		}
		seen[pa.Kind] = true
		if pa.PackageDir != "" {
			mounts = append(mounts, WallMount{
				Source:   filepath.Clean(pa.PackageDir),
				Dest:     "/opt/agents/pkg/" + pa.Kind,
				ReadOnly: true,
			})
		}
		dest := "/opt/agents/bin/" + pa.BinaryName
		mounts = append(mounts, WallMount{
			Source:   filepath.Clean(pa.BinaryPath),
			Dest:     dest,
			ReadOnly: true,
		})
		return dest
	}
	guestArg0 = add(primary)
	for _, other := range cached {
		add(other)
	}
	if len(mounts) > 0 {
		pathDirs = []string{"/opt/agents/bin"}
	}
	return guestArg0, mounts, pathDirs
}

// mapCachedAgentMounts mounts every already-cached verified pinned agent
// read-only under /opt/agents/ for shell and custom-command walled sessions.
func mapCachedAgentMounts(cached []PinnedAgent) (mounts []WallMount, pathDirs []string) {
	_, mounts, pathDirs = mapPinnedAgentMounts(PinnedAgent{}, cached)
	return mounts, pathDirs
}

// resolveSandboxShell chooses the shell executable inside a sandbox:
// preferred (from [sandbox] shell), else /bin/bash if present in the session
// image rootfs, else /bin/sh. Never inspects the host's login shell so the
// sandbox does not depend on host-installed shells (decision 0061).
func resolveSandboxShell(preferred, rootfs string) string {
	if s := strings.TrimSpace(preferred); s != "" {
		return s
	}
	if rootfs != "" {
		if sh, ok := resolveInRootfs(rootfs, "/bin/bash"); ok {
			return sh
		}
		return "/bin/sh"
	}
	if fi, err := os.Stat("/bin/bash"); err == nil && !fi.IsDir() {
		return "/bin/bash"
	}
	return "/bin/sh"
}

func mapJoinedNoneArgv(primary *Manifest, a NewArgs, argv []string, agent agents.Agent, known, inline bool) ([]string, []string, string, error) {
	if len(a.Argv) == 0 && known && agent.IsShell {
		sh := strings.TrimSpace(a.Shell)
		if sh == "" {
			sh = LoginShell()
		}
		return []string{sh}, nil, "", nil
	}
	argv, hooks, sessionUUID := agentArgv(argv, a, agent, known, inline)
	searchPath := envValue(primary.Env, "PATH")
	if searchPath == "" {
		searchPath = os.Getenv("PATH")
	}
	launchBin := launchProgram(argv, a.InitialArgv)
	if _, lerr := lookPath(launchBin, searchPath); lerr != nil {
		return nil, nil, "", UserError("agent_missing", launchBin+" is not installed on this host", "Install it on the host, then try again.")
	}
	return argv, hooks, sessionUUID, nil
}

// mapJoinedAgentArgv resolves the command for a new session joining an
// existing walled sandbox (primary manifest m), using only verified pinned
// releases mounted under /opt/agents/ or system paths — never host ~/.local or
// host PATH.
func mapJoinedAgentArgv(primary *Manifest, a NewArgs) (argv []string, kind string, agent agents.Agent, known bool, hooks []string, sessionUUID string, inline bool, err error) {
	argv, kind, agent, known, err = pickAgent(a)
	if err != nil {
		return nil, "", agents.Agent{}, false, nil, "", false, err
	}
	inline = a.Inline && known && len(a.Argv) == 0 && agent.Inline.Has()
	if isWallNone(primary) {
		argv, hooks, sessionUUID, err = mapJoinedNoneArgv(primary, a, argv, agent, known, inline)
		if err != nil {
			return nil, "", agents.Agent{}, false, nil, "", false, err
		}
		if len(a.Argv) == 0 && known && agent.IsShell {
			inline = false
		}
		return argv, kind, agent, known, hooks, sessionUUID, inline, nil
	}
	hookBin := guestHookHelperPath()
	if isMicroVM(primary) {
		hookBin = filepath.Join("/run", brand.Name, "tools", "init")
	}

	if len(a.Argv) == 0 && known && agent.IsShell {
		argv, err = resolveJoinedShellArgv(primary, a)
		if err != nil {
			return nil, "", agents.Agent{}, false, nil, "", false, err
		}
		return argv, kind, agent, known, nil, "", false, nil
	}

	argv, hooks, sessionUUID = processAgentArgv(argv, a, agent, known, inline, hookBin)

	// Custom commands (-- <cmd>) run inside the guest using the guest's PATH.
	if len(a.Argv) > 0 {
		return argv, kind, agent, known, hooks, sessionUUID, inline, nil
	}

	if agent.Release == nil {
		return nil, "", agents.Agent{}, false, nil, "", false, UserError(
			"agent_unpinned",
			agent.Title+" has no pinned release for walled sessions",
			pinnedAgentHint(),
		)
	}
	guestBin, err := resolveJoinedPinnedBinary(primary, agent, argv[0])
	if err != nil {
		return nil, "", agents.Agent{}, false, nil, "", false, err
	}
	argv[0] = guestBin
	return argv, kind, agent, known, hooks, sessionUUID, inline, nil
}

func resolveJoinedShellArgv(primary *Manifest, a NewArgs) ([]string, error) {
	pref := strings.TrimSpace(a.Shell)
	if pref == "" && primary.Wall != nil {
		pref = primary.Wall.Shell
	}
	if isMicroVM(primary) {
		if pref == "" {
			pref = "/bin/sh"
		}
		return []string{pref}, nil
	}
	if primary != nil && primary.Wall != nil && primary.Wall.Driver == "plain" {
		return []string{resolveSandboxShell(pref, "")}, nil
	}
	rootfs, err := ResolveWallRootfs(primary)
	if err != nil {
		return nil, err
	}
	return []string{resolveSandboxShell(pref, rootfs)}, nil
}

func resolveJoinedPinnedBinary(primary *Manifest, agent agents.Agent, arg0 string) (string, error) {
	guestBin := "/opt/agents/bin/" + agent.Release.BinaryName(arg0)
	if isMicroVM(primary) {
		if err := checkMicroVMJoinedAgent(primary, agent); err != nil {
			return "", err
		}
		return guestBin, nil
	}
	if primary.Wall != nil {
		for _, wm := range primary.Wall.ExtraRO {
			if wm.Dest == guestBin {
				return wm.Dest, nil
			}
		}
	}
	return "", agentNotInSandboxError(primary, agent)
}

func checkMicroVMJoinedAgent(primary *Manifest, agent agents.Agent) error {
	if strings.TrimSpace(primary.Agents) == "" {
		return agentNotInSandboxError(primary, agent)
	}
	if _, err := AgentsDiskPath(primary.Agents); err != nil {
		return agentNotInSandboxError(primary, agent)
	}
	rec, err := ImageStore().AgentsDiskRecord(primary.Agents)
	if err != nil || len(rec.Agents) == 0 || !slices.Contains(rec.Agents, agent.Kind) {
		return agentNotInSandboxError(primary, agent)
	}
	return nil
}

func agentNotInSandboxError(primary *Manifest, agent agents.Agent) error {
	return UserError(
		"agent_not_in_sandbox",
		agent.Title+" is not mounted in running sandbox "+primary.Name,
		"Start a new session with --agent "+agent.Kind+" so its pinned release is cached, then start a fresh sandbox.",
	)
}
