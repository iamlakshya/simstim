package host

import (
	"context"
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
	maxForkCount = 64
)

// forkCopyTimeout bounds both running-parent and stopped-parent fork copies.
// Tests may shorten it.
var forkCopyTimeout = 10 * time.Minute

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

// Test seams for fork lifecycle.
var (
	stopForkHolder                 = stopHolderChecked
	forkCopyRequestFunc            = HolderRequest
	forkParentAliveFunc            = alive
	forkReservationRefreshInterval = startingReservationWindow / 3
	forkWaitStartTimeoutFunc       = waitStartTimeout
)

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
	if parent.ForkCopyPending {
		return nil, forkCopyIncompleteError(parent)
	}
	if parent.HasUnconfirmedStop() {
		return nil, UnconfirmedStopError(parent, "fork it")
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
	items, admitted, sourceReclaimable, firstAdmitErr := admitForkChildren(parent, names, childArgv, why, a.MemoryMax, a.CPUs)
	if len(admitted) == 0 {
		return nil, firstAdmitErr
	}
	defer releasePlannedForkChildren(admitted)

	childIDs := make([]string, len(admitted))
	for i, p := range admitted {
		childIDs[i] = p.manifest.ID
	}
	refresher := startForkReservationRefresher(admitted)
	defer refresher.stop()
	livePolicy, copied, cleanupLocally, err := copyForkChildrenData(parent, childIDs)
	if err != nil {
		refresher.stop()
		if cleanupLocally {
			if cleanErr := cleanupForkChildren(admitted, copied); cleanErr != nil {
				err = appendForkCleanupError(err, cleanErr)
			}
		}
		return nil, err
	}

	if err := startAdmittedForkChildren(items, admitted, livePolicy, secrets, sourceReclaimable, refresher); err != nil {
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
	unlock   func()
}

func (p *plannedForkChild) release() {
	if p != nil && p.unlock != nil {
		u := p.unlock
		p.unlock = nil
		u()
	}
}

func releasePlannedForkChildren(admitted []plannedForkChild) {
	for i := range admitted {
		admitted[i].release()
	}
}

func admitOneForkChild(parent *Manifest, name string, childArgv []string, why string, memMax int64, cpus int, now time.Time, opts admitOptions) (*Manifest, func(), error) {
	child, cerr := cloneManifestForFork(parent, unusedID(), name, childArgv, why, now)
	if cerr != nil {
		return nil, nil, UserError("fork_failed", "preparing the forked session policy failed: "+cerr.Error(),
			"Check the source session's policy and try again.")
	}
	applyForkLimits(child, parent, memMax, cpus)
	if derr := paths.EnsurePrivateDir(paths.SessionDir(child.ID)); derr != nil {
		return nil, nil, UserError("fork_failed", "creating the forked session folder failed: "+derr.Error(),
			"Check permissions on the host state folder and try again.")
	}
	unlockChild, lerr := lockSession(child.ID)
	if lerr != nil {
		_ = removeSessionDir(paths.SessionDir(child.ID))
		return nil, nil, lerr
	}
	if aerr := admitSandboxWith(child, opts); aerr != nil {
		_ = removeSessionDir(paths.SessionDir(child.ID))
		unlockChild()
		return nil, nil, aerr
	}
	return child, unlockChild, nil
}

func admitForkChildren(parent *Manifest, names, childArgv []string, why string, memMax int64, cpus int) ([]api.ForkItem, []plannedForkChild, int64, error) {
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
		opts := admitOptions{
			Verb:              "fork",
			Count:             len(names),
			Admitted:          len(admitted),
			SourceReclaimable: sourceReclaimable,
		}
		child, unlockChild, aerr := admitOneForkChild(parent, name, childArgv, why, memMax, cpus, now, opts)
		if aerr != nil {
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
		admitted = append(admitted, plannedForkChild{idx: i, manifest: child, unlock: unlockChild})
	}
	return items, admitted, sourceReclaimable, firstErr
}

func cleanupForkChild(child *Manifest, hasSlotCopy, confirmedCopied bool) error {
	if child == nil {
		return nil
	}
	if hasSlotCopy && child.Wall != nil && child.Wall.OwnAccount {
		dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := LauncherDestroy(dctx, child.ID)
		dcancel()
		if err != nil && (confirmedCopied || !isLauncherSessionNotFound(err)) {
			// Keep SessionDir(child.ID) so the manifest still tracks the
			// root-owned slot disk until cleanup succeeds.
			return fmt.Errorf("destroy slot disk for %s: %w", child.ID, err)
		}
	}
	rmErr := removeSessionDir(paths.SessionDir(child.ID))
	cleanWalledRuntimeFiles(child.ID)
	return rmErr
}

func isLauncherSessionNotFound(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "not found")
}

func cleanupForkChildren(admitted []plannedForkChild, copied map[string]bool) error {
	var errs []error
	for _, p := range admitted {
		hasCopy := copied == nil || copied[p.manifest.ID]
		if err := cleanupForkChild(p.manifest, hasCopy, false); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func appendForkCleanupError(err, cleanErr error) error {
	if cleanErr == nil {
		return err
	}
	var pe *proto.Error
	if errors.As(err, &pe) && pe != nil {
		cp := *pe
		cp.Message = cp.Message + " (cleanup failed: " + cleanErr.Error() + ")"
		return &cp
	}
	return fmt.Errorf("%w (cleanup failed: %w)", err, cleanErr)
}

// copyForkChildrenData copies parent's workspace/disk and state for childIDs.
// It returns cleanupLocally=true only when the caller owns rollback (stopped
// parent copy, or the running supervisor returned a terminal protocol reply).
// On transport errors, timeouts, or unreadable replies from a running
// supervisor, cleanupLocally is false so Fork retains child manifests and
// leaves rollback to the supervisor rather than deleting directories while the
// supervisor may still be copying.
func copyForkChildrenData(parent *Manifest, childIDs []string) (ForkCopyResponse, map[string]bool, bool, error) {
	if forkParentAliveFunc(parent.ID) {
		raw, cerr := forkCopyRequestFunc(parent.ID, "fork.copy", ForkCopyRequest{Children: childIDs}, forkCopyTimeout)
		if cerr != nil {
			var pe *proto.Error
			if errors.As(cerr, &pe) {
				var copied map[string]bool
				if pe.Code == "bad_request" || pe.Code == "sandbox_stopped" || pe.Code == "bad_policy" || pe.Code == "unknown_op" {
					copied = map[string]bool{}
				}
				return ForkCopyResponse{}, copied, true, pe
			}
			return ForkCopyResponse{}, nil, false, UserError("fork_failed", "copying the running sandbox failed: "+cerr.Error(),
				"Check the session logs and try again.")
		}
		var resp ForkCopyResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			return ForkCopyResponse{}, nil, false, UserError("fork_failed",
				"copying the running sandbox returned an unreadable reply: "+err.Error(),
				"Check the session logs and try again.")
		}
		if !resp.Copied {
			return ForkCopyResponse{}, map[string]bool{}, true, UserError("fork_failed",
				"the running sandbox did not confirm that its files were copied",
				"Check the session logs and try again.")
		}
		return resp, nil, true, nil
	}
	copyCtx, cancelCopy := context.WithTimeout(context.Background(), forkCopyTimeout)
	defer cancelCopy()
	copied := make(map[string]bool, len(childIDs))
	for _, cid := range childIDs {
		copied[cid] = true
		if cerr := CopyForkSessionDataContext(copyCtx, parent, cid, nil); cerr != nil {
			if errors.Is(cerr, context.DeadlineExceeded) {
				return ForkCopyResponse{}, copied, true, UserError("fork_failed",
					fmt.Sprintf("copying the session timed out after %s", forkCopyTimeout),
					"Check free disk space and host load, then try again.")
			}
			return ForkCopyResponse{}, copied, true, UserError("fork_failed", "copying the session failed: "+cerr.Error(),
				"Check free disk space on the host and try again.")
		}
	}
	return ForkCopyResponse{}, copied, true, nil
}

func startAdmittedForkChildren(items []api.ForkItem, admitted []plannedForkChild, livePolicy ForkCopyResponse, secrets map[string]api.Secret, sourceReclaimable int64, refresher *forkReservationRefresher) error {
	started := 0
	var firstStartErr error
	for i := range admitted {
		p := &admitted[i]
		child := p.manifest
		child.ForkCopyPending = false
		var serr error
		if len(livePolicy.Layers) > 0 {
			if perr := ApplyForkPolicyLayers(child, livePolicy.Layers); perr != nil {
				serr = UserError("fork_failed", "applying the live sandbox policy failed: "+perr.Error(),
					"Check the source session's policy and try again.")
			}
		} else if livePolicy.PolicyTOML != "" && child.Wall != nil {
			child.Wall.PolicyTOML = livePolicy.PolicyTOML
		}
		if serr == nil {
			// Revalidate admission and refresh the reservation under place.lock
			// immediately before starting each child (after a potentially long copy).
			serr = admitSandboxWith(child, admitOptions{
				Verb:              "fork",
				Count:             len(items),
				Admitted:          started,
				SourceReclaimable: sourceReclaimable,
				StatusReason:      child.Status.Reason,
			})
		}
		// Retire child from background reservation refreshes before either
		// booting it or cleaning it up, while keeping remaining children active.
		refresher.retire(child.ID)
		var (
			info    *SessionInfo
			stopped = true
		)
		if serr == nil {
			info, stopped, serr = startForkChild(child, secrets)
		}
		if serr != nil {
			if stopped {
				if cleanErr := cleanupForkChild(child, true, true); cleanErr != nil {
					serr = appendForkCleanupError(attachStartSessionData(startFailedError(serr), child), cleanErr)
				}
			}
			p.release()
			if firstStartErr == nil {
				firstStartErr = serr
			}
			items[p.idx].Error = forkErrorFrom(serr)
			continue
		}
		p.release()
		started++
		items[p.idx].Session = info
	}
	if started == 0 && firstStartErr != nil {
		return firstStartErr
	}
	return nil
}

func stopFailedForkChild(child *Manifest, cause error) (*SessionInfo, bool, error) {
	if stopErr := stopForkHolder(child.ID, child); stopErr != nil {
		return nil, false, appendForkCleanupError(attachStartSessionData(startFailedError(cause), child), fmt.Errorf("stop failed child %s: %w", child.ID, stopErr))
	}
	return nil, true, cause
}

func startForkChild(child *Manifest, secrets map[string]api.Secret) (*SessionInfo, bool, error) {
	if err := child.Save(); err != nil {
		return nil, true, err
	}
	if err := startSessionProc(child); err != nil {
		return stopFailedForkChild(child, startFailedError(err))
	}
	if err := deliverSecrets(child.ID, secrets); err != nil {
		return stopFailedForkChild(child, secretsFailed(err))
	}
	timeout := forkWaitStartTimeoutFunc(child)
	mm := waitStarted(child.ID, timeout)
	if mm == nil {
		return stopFailedForkChild(child, startFailedError(fmt.Errorf("%s did not report startup within %s", child.Name, timeout)))
	}
	if mm.Run.Unit == "" && child.Run.Unit != "" && !api.StatusEnded(mm.Status.State, mm.Status.Source) {
		mm.Run.Unit = child.Run.Unit
	}
	if mm.Status.State == StateErrored && mm.Run.AgentPID == 0 {
		return stopFailedForkChild(mm, erroredStartError(mm, sessionLogPath(mm), 0))
	}
	if mm.Status.State == StateStarting && mm.Run.AgentPID == 0 {
		return stopFailedForkChild(mm, startFailedError(fmt.Errorf("%s did not finish starting within %s", child.Name, timeout)))
	}
	info := infoFrom(mm, true)
	return &info, true, nil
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
	return finalizeSessionArgv(m, agent, argv, why, "fork")
}
