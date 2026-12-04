package host

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
	"github.com/iamlakshya/simstim/internal/wall/none"
)

// RestoreResult is one session that restore looked at.
type RestoreResult = api.RestoreResult

// Restore starts again each session that a host restart (or, with all, any
// crash) left without a holder. Each agent resumes its own conversation with
// its resume command, and a session's own command runs again (resumeArgv).
// A turn that was running is not resumed.
func Restore(all bool) []RestoreResult {
	boot := BootID()
	ids, err := listSessionIDs()
	if err != nil {
		return []RestoreResult{{
			Action: "failed",
			Why:    "cannot list sessions: " + err.Error(),
			Hint:   "Check permissions on the host state folder.",
		}}
	}
	var out []RestoreResult
	for _, id := range ids {
		if r, ok := restoreOne(id, boot, all); ok {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// restoreOne looks at one session for Restore, under the session's lock.
// It reports false for a session to leave out of the results: one whose
// holder runs, or one without a manifest.
func restoreOne(id, boot string, all bool) (RestoreResult, bool) {
	m, err := LoadManifest(id)
	if err != nil {
		return RestoreResult{}, false
	}
	if m.SandboxOf != "" {
		// Child sessions wake together with their primary sandbox session.
		return RestoreResult{}, false
	}
	r := RestoreResult{ID: id, Name: m.Name}
	unlock, err := lockSession(id)
	if err != nil {
		r.Action, r.Why = "skipped", "a resume, a restore or a delete of it runs"
		return r, true
	}
	defer unlock()
	// Read it again under the lock: a resume may have changed it.
	if m, err = LoadManifest(id); err != nil {
		return RestoreResult{}, false
	}
	switch {
	case alive(id):
		return r, false
	case m.Status.State == StateExited || (m.Status.State == StateErrored && !api.IsStatusSequenceSource(m.Status.Source)):
		r.Action, r.Why = "skipped", "the agent had ended"
	case m.Status.State == StateStopped && !all:
		r.Action, r.Why = "skipped", "the session was stopped (use --all or resume)"
	case m.Restart.Policy != "resume":
		r.Action, r.Why = "skipped", "restart policy is "+m.Restart.Policy
	case !all && m.Run.BootID == boot:
		r.Action, r.Why = "skipped", "no restart since it stopped (use --all)"
	case m.Restart.MaxAttempts > 0 && m.Run.RespawnCount >= m.Restart.MaxAttempts:
		r.Action, r.Why = "skipped", fmt.Sprintf("already restored %d times", m.Run.RespawnCount)
	case !all && isMicroVM(m) && m.Status.State != StateWorking && m.Status.State != StateStarting:
		// Lazy restore (spec 6.8, P3.6): a microvm that was not actively working
		// before the host reboot stays stopped until attach or resume wakes it,
		// so idle microvms use no RAM after a reboot.
		m.Run.HolderPID, m.Run.AgentPID, m.Run.Unit = 0, 0, ""
		m.Guest = nil
		m.Status = Status{
			State:  StateStopped,
			Since:  time.Now().UTC(),
			Source: "system",
			Reason: "stopped after host restart (attach to wake)",
		}
		if err := m.Save(); err != nil {
			r.Action, r.Why = "failed", "cannot save stopped session: "+err.Error()
			r.Hint = "Check disk space and permissions on the host state folder."
		} else {
			r.Action, r.Why = "stopped", "lazy restore: wakes on attach"
		}
	default:
		runRestoreStart(m, boot, &r)
	}
	return r, true
}

func runRestoreStart(m *Manifest, boot string, r *RestoreResult) {
	reason := "restored after a host restart"
	if m.Status.State == StateStopped {
		reason = "restored from stopped state"
	}
	m.Run.RespawnCount++
	if len(m.CopyIn) > 0 {
		m.CopiesPending = true
	}
	argv, why, err := startAgain(m, again{label: restoredLabel, reason: reason, skipDrain: true})
	r.Argv = argv
	if err != nil {
		var pe *proto.Error
		if errors.As(err, &pe) && pe.Code == api.CodeNoRoom {
			// Admission refused the session at boot: leave it stopped rather
			// than lost so it uses no room and can wake once room frees up
			// (isolation spec 14.10.3).
			if m.Run.RespawnCount > 0 {
				m.Run.RespawnCount--
			}
			m.Run.HolderPID, m.Run.AgentPID, m.Run.Unit = 0, 0, ""
			m.Run.BootID = boot
			m.Guest = nil
			m.Status = Status{
				State:  StateStopped,
				Since:  time.Now().UTC(),
				Source: "system",
				Reason: "stopped after host restart: " + pe.Message,
			}
			if serr := m.Save(); serr != nil {
				r.Action, r.Why = "failed", fmt.Sprintf("admission refused (%s) and could not save stopped session: %v", pe.Message, serr)
				r.Hint = "Check disk space and permissions on the host state folder."
				return
			}
			r.Action, r.Why, r.Hint = "stopped", pe.Message, pe.Hint
			return
		}
		r.Action, r.Why = "failed", err.Error()
		if errors.As(err, &pe) {
			r.Hint = pe.Hint
		}
		return
	}
	r.Action, r.Why = "restored", why
	if mm, merr := LoadManifest(m.ID); merr == nil {
		if fb := MemoryFallbackReason(mm); fb != "" {
			r.Why = why + " (memory could not be restored: " + fb + ")"
		}
	}
}

// again says why a session's agent starts again: restore after a host
// restart, or the user's resume (resume.go).
type again struct {
	// label records when, so that the new holder can tell which:
	// restoredLabel or resumedLabel.
	label string
	// reason starts the reason of the session's state until the agent runs.
	reason string
	// secrets go to the new holder before it starts the agent.
	secrets map[string]api.Secret
	// skipDrain skips the draining check during boot restore (spec 14.10.3).
	skipDrain bool
	// skipWakeChild, when set, names a child session being resumed directly
	// under primary-then-child locks so wakeSandboxChildren skips automatically
	// waking it a second time.
	skipWakeChild string
	// afterAdmit runs after admission and manifest save succeed and before
	// launching the holder or supervisor (for committing staged mirror-home).
	afterAdmit func() error
}

func (a again) admitVerb() string {
	if a.label == resumedLabel {
		return "resume"
	}
	return "restore"
}

// startAgain starts the agent of session m again, in a new holder. It runs
// the command from resumeArgv and the session's resume hook, under the cap
// that m asks for. The old holder must be gone. It keeps the session's ID,
// name, folder and worktree. It waits for the start, as New does. It
// returns the command and what it does, such as "continued the latest
// conversation in its folder".
func startAgain(m *Manifest, a again) (argv []string, why string, err error) {
	argv, why, err = resumeArgv(m)
	if err != nil {
		return nil, why, err
	}
	dropUnusableID(m)
	m.Agent.Argv = argv
	m.Agent.LaunchArgv = nil
	now := time.Now().UTC()
	if !isWalled(m) {
		ensureUnwalledWallRecord(m, now)
	}
	m.RunHook = resumeHook(m)
	m.Run.BootID = BootID()
	// The old processes are gone. The new holder or supervisor records its own.
	m.Run.HolderPID, m.Run.AgentPID, m.Run.Unit = 0, 0, ""
	m.Guest = nil
	m.DebugUntil = nil
	m.Limits = resolveStartAgainLimits(m)
	// To the nanosecond: the holder compares it with the last start, which
	// can be in the same second. The other label goes: after a restore
	// that failed to start the agent, a resume must not look like one.
	delete(m.Labels, restoredLabel)
	delete(m.Labels, resumedLabel)
	delete(m.Labels, MemoryRestoredLabel)
	delete(m.Labels, MemoryFallbackLabel)
	m.Labels = withLabel(m.Labels, a.label, now.Format(time.RFC3339Nano))
	m.Status = Status{State: StateStarting, Since: now, Reason: a.reason + ": " + why}
	var prevManifest *Manifest
	if a.afterAdmit != nil {
		prevManifest, _ = LoadManifest(m.ID)
	}
	admitted, err := admitOrSaveStartAgain(m, a)
	if err != nil {
		return argv, why, err
	}
	if a.afterAdmit != nil {
		if err := a.afterAdmit(); err != nil {
			if prevManifest != nil {
				_ = prevManifest.Save()
			} else if admitted {
				releaseAdmittedReservation(m, err)
			}
			return argv, why, err
		}
	}
	if err := startSessionProc(m); err != nil {
		if admitted {
			releaseAdmittedReservation(m, err)
		}
		return argv, why, err
	}
	if err := deliverSecrets(m.ID, a.secrets); err != nil {
		cleanupFailedRestart(m, admitted, err)
		return argv, why, err
	}
	// The holder answers on its socket before it starts the agent, as New
	// knows too: wait for the start before saying it worked.
	if mm := waitStarted(m.ID, waitStartTimeout(m)); mm != nil {
		if mm.Status.State == StateErrored && mm.Run.AgentPID == 0 {
			return argv, why, erroredStartError(mm, sessionLogPath(mm), 0)
		}
		if WasMemoryRestored(mm) {
			why = "restored from memory snapshot"
		}
	}
	if m.SandboxOf == "" && usesSupervisor(m) {
		wakeSandboxChildren(m.ID, a.skipWakeChild)
	}
	return argv, why, nil
}

func ensureUnwalledWallRecord(m *Manifest, now time.Time) {
	// Sessions started before P6.3 had no Wall record; restoring or
	// resuming them moves them onto the supervisor path via the none driver
	// (isolation spec 21.6).
	if m.Wall == nil {
		m.Wall = &WallRecord{
			Level:   api.LevelNone,
			Driver:  none.DriverName,
			Version: version.Version,
			At:      now,
		}
	} else {
		wCopy := *m.Wall
		wCopy.Level = api.LevelNone
		wCopy.Driver = none.DriverName
		if wCopy.Version == "" {
			wCopy.Version = version.Version
		}
		m.Wall = &wCopy
	}
	m.Env = withHookSocketPath(m.Env, paths.GuestHookSocket(m.ID))
}

func admitOrSaveStartAgain(m *Manifest, a again) (bool, error) {
	if isWalled(m) && m.SandboxOf == "" {
		if err := admitSandboxWith(m, admitOptions{
			Verb:         a.admitVerb(),
			Count:        1,
			SkipDrain:    a.skipDrain,
			StatusReason: m.Status.Reason,
		}); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, publishUnwalledManifest(m, a.skipDrain, nil)
}

func cleanupFailedRestart(m *Manifest, admitted bool, cause error) {
	stopHolder(m.ID, m)
	if admitted {
		releaseAdmittedReservation(m, cause)
		return
	}
	m.Run.HolderPID, m.Run.AgentPID, m.Run.Unit = 0, 0, ""
	m.Status = Status{State: StateErrored, Since: time.Now().UTC(), Source: "host", Reason: cause.Error()}
	_ = m.Save()
}

// resumeHook is the hook that runs before the agent of m starts again: the
// session's resume hook. When that is the repository's own script, the host
// reads the scripts again first, at the top level of the session's folder
// (spec 19.2). If their setup hash differs from the one that the session
// started with, or the session kept none, the script is skipped, and the
// host's own hook runs, as for a repository that is not trusted. A line in
// the session's log says so.
func resumeHook(m *Manifest) string {
	if isSandboxedWall(m) || isMicroVM(m) {
		return walledResumeHook(m)
	}
	hook := m.ResumeHook
	// The repository's script is <top>/.<name>/resume. Any other hook is
	// the host's own, which is the user's: it is never checked. The path of
	// the host's hooks depends on the environment of the moment, so it is
	// not the test.
	if hook == "" || filepath.Base(filepath.Dir(hook)) != "."+brand.Name {
		return hook
	}
	// git answers in a git operation's child. When it cannot, as for
	// git_scope, the script is not checked, so it does not run.
	hostDir := m.HostDir()
	repo, top, err := repoOf(hostDir)
	var why string
	switch {
	case err != nil:
		repo, why = hostDir, "could not find its repository: "+err.Error()
	case m.SetupHash == "":
		why = "the session kept no setup hash to check it against"
	default:
		switch s, err := readScripts(top); {
		case err != nil:
			why = "could not check it: " + err.Error()
		case s.hash != m.SetupHash || s.resume != hook:
			why = "it changed after the start"
		default:
			return hook
		}
	}
	warnSession(m.ID, "skipped the resume script of "+repo+": "+why)
	return hostHook("resume")
}

// resumeArgv picks how to bring an agent back, in this order:
//
//  1. the agent's resume command with its own session ID, when the table
//     gives a resume command and the session recorded an ID that may enter
//     it (idUnusable);
//  2. the command that the user gave the session, if any;
//  3. the agent's continue command: "continue the latest in this folder";
//  4. a fresh start with the command of the last start.
//
// A resume by ID keeps the conversation, but drops the extra arguments of
// the user's own command, as before Command. The user's command comes from
// Command, which no start changes. An older manifest has no Command: a
// command without an agent then starts fresh from Argv, which still holds it.
//
// A resume command that an older helper saved without its "--" gets the
// agent's current one (agents.Agent.ResumeTemplate). The hooks' and the
// inline mode's arguments go before a "--" in the command, so that the ID
// after it stays a positional argument. The command is refused when it
// holds a run of arguments that turns the agent's own approvals off
// (agents.Agent.Dangers), unless the user's own command holds the same run.
func resumeArgv(m *Manifest) ([]string, string, error) {
	agent, _ := agents.Find(m.Agent.Kind)
	vars := map[string]string{"agent_session_id": m.Agent.AgentSessionID}
	var argv []string
	why := "started fresh"
	switch {
	case len(m.Agent.ResumeArgv) > 0 && idUnusable(agent, m.Agent) == nil:
		argv = agents.Expand(agent.ResumeTemplate(m.Agent.ResumeArgv), vars)
		why = "resumed its own session " + m.Agent.AgentSessionID
	case len(m.Agent.Command) > 0:
		argv, why = slices.Clone(m.Agent.Command), "started its own command again"
	case len(m.Agent.ContinueArgv) > 0:
		argv, why = append([]string(nil), m.Agent.ContinueArgv...), "continued the latest conversation in its folder"
	default:
		argv = append([]string(nil), m.Agent.Argv...)
	}
	return finalizeSessionArgv(m, agent, argv, why, "start again")
}

// finalizeSessionArgv resolves $SHELL, appends hook and inline options, and
// refuses any argument run in agent.Dangers unless the user's original Command
// explicitly contained it. Shared by resumeArgv and forkArgv.
func finalizeSessionArgv(m *Manifest, agent agents.Agent, argv []string, why, failVerb string) ([]string, string, error) {
	for i, s := range argv {
		if s == "$SHELL" {
			if isWalled(m) {
				pref := ""
				if m.Wall != nil {
					pref = m.Wall.Shell
				}
				rootfs, _ := ResolveWallRootfs(m)
				argv[i] = resolveSandboxShell(pref, rootfs)
			} else {
				argv[i] = LoginShell()
			}
		}
	}
	argv = withOptions(argv, m.Agent.Hooks, m.Agent.Inline)
	for _, sp := range agent.Dangers(argv) {
		run := argv[sp.I : sp.I+sp.N]
		if !holdsRun(m.Agent.Command, run) {
			return nil, why, UserError(dangerRefused,
				fmt.Sprintf("%s did not %s: you did not type %q, which turns the agent's own approvals off", m.Name, failVerb, clip(strings.Join(run, " "), 60)),
				"Start a new session, and put that argument in its command if you want it.")
		}
	}
	return argv, why, nil
}

// dangerRefused is the code of the error of resumeArgv.
const dangerRefused = "danger_refused"

// holdsRun reports whether cmd holds run, as consecutive arguments.
func holdsRun(cmd, run []string) bool {
	for i := 0; i+len(run) <= len(cmd); i++ {
		if slices.Equal(cmd[i:i+len(run)], run) {
			return true
		}
	}
	return false
}

// errNoID is idUnusable's reason when the session recorded no ID.
var errNoID = errors.New("the session recorded no agent session ID")

// idUnusable says why a.AgentSessionID, the ID that the session recorded,
// may not enter the resume command of agent, or returns nil when it may. A
// hook can report any text as the ID, such as a flag, and an older helper
// kept it. So the ID must match the agent's IDPattern, wherever it came
// from. An ID that the host chose itself needs no match (spec 8.6).
func idUnusable(agent agents.Agent, a AgentInfo) error {
	switch {
	case a.AgentSessionID == "":
		return errNoID
	case a.IDSource == "chosen":
		return nil
	}
	return agent.CheckID(a.AgentSessionID)
}

// dropUnusableID drops the agent session ID that session m recorded when
// it may not enter a resume command (idUnusable). The session then comes
// back without it, and the session's holder log says why.
func dropUnusableID(m *Manifest) {
	agent, _ := agents.Find(m.Agent.Kind)
	why := idUnusable(agent, m.Agent)
	if why == nil || errors.Is(why, errNoID) {
		return
	}
	if l, err := openHolderLog(paths.HolderLog(m.ID), holderLogMax); err == nil {
		newHolderLog(l, nil).Warn("saved session ID not used", "reason", why.Error(), "kind", m.Agent.Kind, "id", clip(m.Agent.AgentSessionID, 80))
		_ = l.Close()
	}
	m.Agent.AgentSessionID, m.Agent.IDSource = "", ""
}

// withOptions returns argv with the arguments of opts added: before the
// first "--", which ends the agent's options, or else at the end.
func withOptions(argv []string, opts ...[]string) []string {
	extra := slices.Concat(opts...)
	if i := slices.Index(argv, "--"); i >= 0 {
		return slices.Concat(argv[:i], extra, argv[i:])
	}
	return slices.Concat(argv, extra)
}

func withLabel(l map[string]string, k, v string) map[string]string {
	if l == nil {
		l = map[string]string{}
	}
	l[k] = v
	return l
}
