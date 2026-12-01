package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	maxForkCount    = 64
	forkCopyTimeout = 10 * time.Minute
)

// ForkCopyRequest is sent by host.Fork to a running parent's supervisor over
// its session Unix socket to freeze the parent, copy session files for each
// child ID, snapshot live policy grants, and thaw the parent.
type ForkCopyRequest struct {
	Children []string `json:"children"`
}

// ForkCopyResponse is the supervisor's reply to a "fork.copy" socket request.
type ForkCopyResponse struct {
	Copied     bool        `json:"copied"`
	PolicyTOML string      `json:"policy_toml,omitempty"`
	Layers     []api.Layer `json:"layers,omitempty"`
}

// stopForkHolder tears down a failed child's systemd unit or supervisor. Tests replace it.
var stopForkHolder = stopHolder

// Fork copies a walled session (running or stopped) into one or more new
// independent sessions (isolation spec 6.5). Running sandboxes are frozen
// during the copy (cgroup.freeze on process/gvisor walls, FIFREEZE/FITHAW on
// microvms), each child passes host admission under place.lock, and each child
// cold-starts with its own CA, sentinels, output ring, renamed branch prefix
// and the agent's Fork command.
func Fork(a api.ForkArgs) (*api.ForkResult, error) {
	if err := CheckCaller(); err != nil {
		return nil, err
	}
	if !validID(a.ID) {
		return nil, UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	count := a.Count
	if count == 0 {
		count = 1
	}
	if count < 1 || count > maxForkCount {
		return nil, UserError("bad_value", fmt.Sprintf("fork count %d must be between 1 and %d", count, maxForkCount),
			"Pass --count with a positive number of copies, such as --count 3.")
	}
	if name := strings.TrimSpace(a.Name); name != "" {
		if err := checkName(name); err != nil {
			return nil, err
		}
	}
	if err := checkMemoryMax(a.MemoryMax); err != nil {
		return nil, err
	}
	if err := checkCPUs(a.CPUs); err != nil {
		return nil, err
	}

	unlock, err := lockSession(a.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	parent, err := LoadManifest(a.ID)
	if err != nil {
		return nil, UserError("not_found", "no session "+a.ID, "List sessions to find its ID.")
	}
	if parent.SandboxOf != "" {
		return nil, UserError("fork_failed",
			parent.Name+" is a secondary session inside another sandbox and cannot be forked directly",
			fmt.Sprintf("Fork its primary sandbox session %s instead.", parent.SandboxOf))
	}
	if !isWalled(parent) {
		return nil, UserError("fork_unwalled",
			parent.Name+" runs with no sandbox wall, so it cannot be forked",
			"Start a walled session (process, gvisor or microvm) to use fork.")
	}

	secrets, err := resumeSecrets(parent.Secrets, a.Secrets)
	if err != nil {
		return nil, err
	}
	defer clear(secrets)

	childArgv, why, err := forkArgv(parent)
	if err != nil {
		return nil, err
	}

	names := forkChildNames(parent.Name, strings.TrimSpace(a.Name), count)
	items, admitted, firstAdmitErr := admitForkChildren(parent, names, childArgv, why, a.MemoryMax, a.CPUs)
	if len(admitted) == 0 {
		return nil, firstAdmitErr
	}

	childIDs := make([]string, len(admitted))
	for i, p := range admitted {
		childIDs[i] = p.manifest.ID
	}
	livePolicy, err := copyForkChildrenData(parent, childIDs)
	if err != nil {
		cleanupForkChildren(childIDs)
		return nil, err
	}

	if err := startAdmittedForkChildren(items, admitted, livePolicy, secrets); err != nil {
		return nil, err
	}
	return &api.ForkResult{
		Source:     parent.ID,
		SourceName: parent.Name,
		Children:   items,
	}, nil
}

type plannedForkChild struct {
	idx      int
	manifest *Manifest
}

func admitForkChildren(parent *Manifest, names, childArgv []string, why string, memMax int64, cpus int) ([]api.ForkItem, []plannedForkChild, error) {
	items := make([]api.ForkItem, len(names))
	var admitted []plannedForkChild
	var firstErr error
	now := time.Now().UTC()
	var sourceReclaimable int64
	if countsTowardAdmission(parent, BootID(), now) {
		sourceReclaimable = sandboxDeclaredMemory(parent)
	}
	for i, name := range names {
		items[i] = api.ForkItem{Name: name}
		child := cloneManifestForFork(parent, unusedID(), name, childArgv, why, now)
		applyForkLimits(child, parent, memMax, cpus)
		opts := admitOptions{
			Verb:              "fork",
			Count:             len(names),
			Admitted:          len(admitted),
			SourceReclaimable: sourceReclaimable,
		}
		if aerr := admitSandboxWith(child, opts); aerr != nil {
			if firstErr == nil {
				firstErr = aerr
			}
			items[i].Error = forkErrorFrom(aerr)
			var pe *proto.Error
			if errors.As(aerr, &pe) && (pe.Code == "draining" || (pe.Code == api.CodeNoRoom && len(admitted) == 0)) {
				for j := i + 1; j < len(names); j++ {
					items[j] = api.ForkItem{Name: names[j], Error: forkErrorFrom(aerr)}
				}
				break
			}
			continue
		}
		admitted = append(admitted, plannedForkChild{idx: i, manifest: child})
	}
	return items, admitted, firstErr
}

func cleanupForkChildren(childIDs []string) {
	for _, cid := range childIDs {
		_ = removeSessionDir(paths.SessionDir(cid))
		cleanWalledRuntimeFiles(cid)
	}
}

func copyForkChildrenData(parent *Manifest, childIDs []string) (ForkCopyResponse, error) {
	if alive(parent.ID) {
		raw, cerr := HolderRequest(parent.ID, "fork.copy", ForkCopyRequest{Children: childIDs}, forkCopyTimeout)
		if cerr != nil {
			var pe *proto.Error
			if errors.As(cerr, &pe) {
				return ForkCopyResponse{}, pe
			}
			return ForkCopyResponse{}, UserError("fork_failed", "copying the running sandbox failed: "+cerr.Error(),
				"Check the session logs and try again.")
		}
		var resp ForkCopyResponse
		if json.Unmarshal(raw, &resp) == nil {
			return resp, nil
		}
		return ForkCopyResponse{}, nil
	}
	for _, cid := range childIDs {
		if cerr := CopyForkSessionData(parent, cid, nil); cerr != nil {
			return ForkCopyResponse{}, UserError("fork_failed", "copying the session failed: "+cerr.Error(),
				"Check free disk space on the host and try again.")
		}
	}
	return ForkCopyResponse{}, nil
}

func startAdmittedForkChildren(items []api.ForkItem, admitted []plannedForkChild, livePolicy ForkCopyResponse, secrets map[string]api.Secret) error {
	started := 0
	var firstStartErr error
	for _, p := range admitted {
		child := p.manifest
		if len(livePolicy.Layers) > 0 {
			ApplyForkPolicyLayers(child, livePolicy.Layers)
		} else if livePolicy.PolicyTOML != "" && child.Wall != nil {
			child.Wall.PolicyTOML = livePolicy.PolicyTOML
		}
		info, serr := startForkChild(child, secrets)
		if serr != nil {
			rmErr := removeSessionDir(paths.SessionDir(child.ID))
			cleanWalledRuntimeFiles(child.ID)
			if rmErr != nil {
				serr = attachStartSessionData(startFailedError(serr), child)
			}
			if firstStartErr == nil {
				firstStartErr = serr
			}
			items[p.idx].Error = forkErrorFrom(serr)
			continue
		}
		started++
		items[p.idx].Session = info
	}
	if started == 0 && firstStartErr != nil {
		return firstStartErr
	}
	return nil
}

func startForkChild(child *Manifest, secrets map[string]api.Secret) (*SessionInfo, error) {
	if err := child.Save(); err != nil {
		return nil, err
	}
	if err := startSessionProc(child); err != nil {
		stopForkHolder(child.ID, child)
		return nil, startFailedError(err)
	}
	if err := deliverSecrets(child.ID, secrets); err != nil {
		_ = deleteSession(child.ID, nil, &DeleteResult{})
		return nil, secretsFailed(err)
	}
	if mm := waitStarted(child.ID, waitStartTimeout(child)); mm != nil {
		if mm.Status.State == StateErrored && mm.Run.AgentPID == 0 {
			if mm.Run.Unit == "" && child.Run.Unit != "" {
				mm.Run.Unit = child.Run.Unit
			}
			stopForkHolder(child.ID, mm)
			return nil, erroredStartError(mm, sessionLogPath(mm), 0)
		}
		if mm.Run.Unit == "" && child.Run.Unit != "" {
			mm.Run.Unit = child.Run.Unit
			_ = mm.Save()
		}
		child = mm
	}
	info := infoFrom(child, true)
	return &info, nil
}

// forkArgv picks the command for a forked child session (isolation spec 6.5):
//
//  1. the agent's Fork command with the parent's agent session ID, when one is
//     defined (in m.Agent.ForkArgv or the agent table (agents.All)) and the ID is usable;
//  2. the agent's Continue command;
//  3. the user's own Command, if any;
//  4. the parent's latest Argv.
//
// Hooks, inline options and DangerFlags safety checks match resumeArgv.
func forkArgv(m *Manifest) ([]string, string, error) {
	agent, known := agents.Find(m.Agent.Kind)
	forkTmpl := m.Agent.ForkArgv
	if len(forkTmpl) == 0 && known {
		forkTmpl = agent.Fork
	}
	var argv []string
	why := "started fresh"
	switch {
	case len(forkTmpl) > 0 && idUnusable(agent, m.Agent) == nil:
		vars := map[string]string{"agent_session_id": m.Agent.AgentSessionID}
		argv = agents.Expand(agent.ForkTemplate(forkTmpl), vars)
		why = "forked conversation " + m.Agent.AgentSessionID
	case len(m.Agent.ContinueArgv) > 0:
		argv = slices.Clone(m.Agent.ContinueArgv)
		why = "continued the latest conversation in its folder"
	case known && len(agent.Continue) > 0:
		argv = slices.Clone(agent.Continue)
		why = "continued the latest conversation in its folder"
	case len(m.Agent.Command) > 0:
		argv = slices.Clone(m.Agent.Command)
		why = "started its own command"
	default:
		argv = slices.Clone(m.Agent.Argv)
	}
	if len(argv) > 0 && len(m.Agent.Argv) > 0 && !filepath.IsAbs(argv[0]) && filepath.IsAbs(m.Agent.Argv[0]) && filepath.Base(m.Agent.Argv[0]) == argv[0] {
		argv[0] = m.Agent.Argv[0]
	}
	for i, s := range argv {
		if s == "$SHELL" {
			pref := ""
			if m.Wall != nil {
				pref = m.Wall.Shell
			}
			rootfs, _ := ResolveWallRootfs(m)
			argv[i] = resolveSandboxShell(pref, rootfs)
		}
	}
	argv = withOptions(argv, m.Agent.Hooks, m.Agent.Inline)
	for _, sp := range agent.Dangers(argv) {
		run := argv[sp.I : sp.I+sp.N]
		if !holdsRun(m.Agent.Command, run) {
			return nil, why, UserError(dangerRefused,
				fmt.Sprintf("%s did not fork: you did not type %q, which turns the agent's own approvals off", m.Name, clip(strings.Join(run, " "), 60)),
				"Start a new session, and put that argument in its command if you want it.")
		}
	}
	return argv, why, nil
}

func forkChildNames(parentName, customName string, count int) []string {
	base := customName
	if base == "" {
		base = strings.TrimSpace(parentName)
	}
	if base == "" {
		base = "session"
	}
	if count == 1 {
		if customName != "" {
			return []string{customName}
		}
		return []string{fitSessionName(base, "-fork")}
	}
	out := make([]string, count)
	for i := range count {
		out[i] = fitSessionName(base, fmt.Sprintf("-%d", i+1))
	}
	return out
}

func fitSessionName(base, suffix string) string {
	maxBase := api.SessionNameMax - len([]rune(suffix))
	if maxBase < 1 {
		return suffix
	}
	r := []rune(base)
	if len(r) > maxBase {
		r = r[:maxBase]
	}
	cand := string(r) + suffix
	if _, _, ok := api.CheckName(cand); !ok {
		return "fork" + suffix
	}
	return cand
}

func forkErrorFrom(err error) *api.ForkError {
	var pe *proto.Error
	if errors.As(err, &pe) && pe != nil {
		return &api.ForkError{Code: pe.Code, Message: pe.Message, Hint: pe.Hint, Data: pe.Data}
	}
	return &api.ForkError{Code: "fork_failed", Message: err.Error(), Hint: "Check the session logs and try again."}
}
