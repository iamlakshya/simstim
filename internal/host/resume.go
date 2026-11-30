package host

import (
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// The user's resume: the agent of a session starts again in the same
// session, after it ended. It takes the path of restore for one session
// (startAgain), with these differences:
//
//   - It takes any session whose agent is not running. That is one that
//     exited, even with code 0, one that failed or that the memory cap
//     stopped, and one whose holder was lost. The user asks for this
//     session, so nothing about why it ended needs to hold it back.
//   - It is not one of restore's tries after a host restart. It starts the
//     count of those again, so restore brings the session back after the
//     next restart.
//   - It labels the session resumed_at, not restored_at. The session then
//     sends a started alert, not a restored one. It gets its secrets from
//     the client, as at a new start.
//   - It holds the session's lock, as restore and delete do, so that only
//     one of them stops or starts the session's holder at a time.
//   - It stops the old holder and its unit first, and with the unit every
//     process that the agent left there, with the memory they hold.

// ResumeResult is what a resume did.
type ResumeResult = api.ResumeResult

// Resume starts the agent of session a.ID again, after it ended, with the
// agent's own resume command, or the session's own command (resumeArgv).
// It keeps the session's ID, name, folder, worktree and manifest. The cap
// is the size asked for now, else the size the session asked for before,
// else the host's default.
func Resume(a api.ResumeArgs) (*ResumeResult, error) {
	id := a.ID
	if !validID(id) {
		return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if err := checkMemoryMax(a.MemoryMax); err != nil {
		return nil, err
	}
	if err := checkCPUs(a.CPUs); err != nil {
		return nil, err
	}
	if err := checkDiskMax(a.DiskMax); err != nil {
		return nil, err
	}
	if _, err := ParseIdleStop(a.IdleStop); err != nil {
		return nil, UserError("bad_idle_stop", err.Error(), "Set idle_stop to a duration of 1m or more (such as 30m or 2h), or never.")
	}
	if err := CheckCaller(); err != nil {
		return nil, err
	}
	if err := checkDrain(false); err != nil {
		return nil, err
	}
	// A second resume of the session, such as a key pressed twice, would
	// stop the first's new holder, or save over its manifest.
	unlock, err := lockSession(id)
	if err != nil {
		return nil, err
	}
	defer unlock()
	m, err := LoadManifest(id)
	if err != nil {
		return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if m.SandboxOf != "" {
		return resumeChildInSandbox(id, m, a)
	}
	if alive(id) && !api.StatusEnded(m.Status.State, m.Status.Source) {
		return nil, UserError("agent_running", "the agent of "+m.Name+" still runs",
			"Attach to it. To start it again, quit the agent first, then resume the session.")
	}
	if err := checkResumeMemorySnapshotSize(m, a); err != nil {
		return nil, err
	}
	secrets, err := resumeSecrets(m.Secrets, a.Secrets)
	if err != nil {
		return nil, err
	}
	// A command that resumeArgv refuses stops nothing. startAgain checks
	// it again, after the old holder's last save.
	if _, _, err := resumeArgv(m); err != nil {
		return nil, err
	}
	// The session's debug stops with its old holder (holder_debug.go).
	debugOn := debugUntil(m, alive(id)) != nil
	stopHolder(id, m)
	// The old holder saves the manifest a last time as it stops.
	if m, err = LoadManifest(id); err != nil {
		return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	applyResumeSettings(m, a)
	if err := applyMirrorSettingsUpdate(m, a.HomeFiles, a.HomeCleanDirs, a.GitUserName, a.GitUserEmail, a.RefreshMirror); err != nil {
		return nil, err
	}
	m.Run.RespawnCount = 0
	_, why, err := startAgain(m, again{label: resumedLabel, reason: "started again by a resume", secrets: secrets})
	var refused *proto.Error
	switch {
	case errors.As(err, &refused) && (refused.Code == dangerRefused || refused.Code == "digest_mismatch" || isAdmissionRefusal(refused.Code)):
		return nil, refused // resumeArgv, runtime verifier or admission refused with its own hint and data
	case err != nil:
		return nil, startFailedError(err)
	}
	if mm := waitStarted(id, time.Second); mm != nil {
		m = mm
	} else if reloaded, rerr := LoadManifest(id); rerr == nil {
		m = reloaded
	}
	return &ResumeResult{
		Session:        infoFrom(m, alive(id)),
		Why:            why,
		DebugStopped:   debugOn,
		MemoryFallback: MemoryFallbackReason(m),
	}, nil
}

func applyResumeSettings(m *Manifest, a api.ResumeArgs) {
	switch {
	case a.MemoryMax > 0:
		m.Limits.MemoryAsked = a.MemoryMax
	case a.MemoryMax < 0:
		m.Limits.MemoryAsked = 0
	}
	switch {
	case a.CPUs > 0:
		m.Limits.CPUsAsked = a.CPUs
	case a.CPUs < 0:
		m.Limits.CPUsAsked = 0
	}
	if a.DiskMax > 0 {
		m.Limits.DiskMax = a.DiskMax
	}
	if a.IdleStop != "" && m.Wall != nil {
		if d, _ := ParseIdleStop(a.IdleStop); d > 0 {
			m.Wall.IdleStop = strings.TrimSpace(a.IdleStop)
		} else {
			m.Wall.IdleStop = ""
		}
	}
	if a.IdleKeepMemory != nil && m.Wall != nil {
		m.Wall.IdleKeepMemory = cloneBoolPtrHost(a.IdleKeepMemory)
	}
}

// resumeSecrets checks the secrets that a resume brings, and returns those
// the session asked for at its start, want. A missing one would leave the
// new holder waiting for it, so the resume stops first.
func resumeSecrets(want []string, got map[string]api.Secret) (map[string]api.Secret, error) {
	if _, err := checkSecrets(got); err != nil {
		return nil, err
	}
	out := make(map[string]api.Secret, len(want))
	var missing []string
	for _, k := range want {
		v, ok := got[k]
		if !ok {
			missing = append(missing, k)
			continue
		}
		out[k] = v
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, UserError("secrets_missing", "the session needs its secrets again: "+strings.Join(missing, ", "),
			"Resume it from the client, which fetches them from config.toml.")
	}
	return out, nil
}

// stopWait is how long stopHolder waits for a holder to go, at each step.
// Tests shorten it.
var stopWait = 5 * time.Second

// stopHolder stops the holder of session id, then its unit, and with the
// unit every process that the agent left there. m is the session's
// manifest, or nil when it cannot be read.
func stopHolder(id string, m *Manifest) {
	stopHolderOp(id, m, "kill")
}

// stopWalledHolder asks a walled session's supervisor for a clean stop (ACPI
// power-button on microvm, graceful shutdown on process/gvisor, emitting
// sandbox_stopped) before tearing down its systemd unit so no VMM, supervisor
// or egress process remains. It reports whether the supervisor accepted "stop".
func stopWalledHolder(id string, m *Manifest) bool {
	return stopHolderOp(id, m, "stop")
}

func stopHolderOp(id string, m *Manifest, op string) bool {
	wasAlive := alive(id)
	opAcked := false
	if wasAlive {
		if _, err := HolderRequest(id, op, nil, 2*time.Second); err == nil {
			opAcked = true
		} else if op != "kill" {
			_, _ = HolderRequest(id, "kill", nil, 2*time.Second)
		}
		deadline := time.Now().Add(stopWait)
		wait := 10 * time.Millisecond
		for alive(id) && time.Now().Before(deadline) {
			time.Sleep(wait)
			if wait < 50*time.Millisecond {
				wait *= 2
			}
		}
	}
	if m != nil && m.SandboxOf != "" {
		// Child sessions share the primary sandbox's unit and supervisor PID;
		// never stop the shared unit or kill the supervisor when removing a child.
		os.Remove(paths.Socket(id))
		return opAcked
	}
	switch {
	case m != nil && m.Run.Unit != "":
		stopUnit(m.Run.Unit)
	case m != nil && m.Run.HolderPID > 0 && m.Run.HolderPID != os.Getpid():
		if alive(id) {
			killHolder(m.Run.HolderPID)
		} else if wasAlive || sameHelperExecutable(m.Run.HolderPID) {
			waitGone(m.Run.HolderPID, stopWait)
		}
	}
	os.Remove(paths.Socket(id))
	os.Remove(paths.HookSocket(id))
	os.Remove(paths.VMMSocket(id))
	os.Remove(paths.VsockSocket(id))
	RemoveResourceStats(id)
	return opAcked
}

func sameHelperExecutable(pid int) bool {
	if pid <= 1 {
		return false
	}
	self, err := os.Executable()
	if err != nil || self == "" {
		return false
	}
	target, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return false
	}
	return target == self
}

// killHolder stops a holder that did not stop when asked: SIGTERM first,
// then SIGKILL when it is still there after stopWait. It returns only once
// the holder is gone, or after stopWait more. The holder saves the manifest
// and removes its socket as it stops. Both must come before a new holder
// starts.
func killHolder(pid int) {
	_ = syscall.Kill(pid, syscall.SIGTERM)
	if waitGone(pid, stopWait) {
		return
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	waitGone(pid, stopWait)
}

// waitGone waits until the process pid has exited, for timeout at most. It
// reaps the process when it is a child of this one, since a child that is
// not reaped still answers kill(pid, 0). It reports whether it is gone.
func waitGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	wait := 10 * time.Millisecond
	for {
		var ws syscall.WaitStatus
		if p, _ := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); p == pid {
			return true
		}
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(wait)
		if wait < 50*time.Millisecond {
			wait *= 2
		}
	}
}

// stopUnit stops a session's unit, with every process in it. On Linux it uses
// the systemd user D-Bus manager to wait for the stop job's result and clear a
// failed state if needed; otherwise it falls back to systemctl --user. It waits
// a moment until systemd has unloaded the unit, which --collect asks for, so
// that a new holder can take its name and nothing is left behind.
func stopUnit(unit string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if !systemctlReplaced() && stopUnitViaDBus(ctx, unit) {
		return
	}
	stopUnitCLI(ctx, unit)
}

func stopUnitCLI(ctx context.Context, unit string) {
	_, _ = systemctl(ctx, "stop", unit)
	deadline := time.Now().Add(3 * time.Second)
	resetTried := false
	for time.Now().Before(deadline) {
		out, err := systemctl(ctx, "show", unit, "-p", "LoadState", "--value")
		if err != nil || strings.TrimSpace(string(out)) != "loaded" {
			return
		}
		if !resetTried {
			resetTried = true
			_, _ = systemctl(ctx, "reset-failed", unit)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
