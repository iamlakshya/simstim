package host

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()
	m, err := LoadManifest(id)
	if err != nil {
		return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	if m.SandboxOf != "" {
		primaryID := m.SandboxOf
		// Release the child lock and reacquire locks in primary-then-child
		// order so child resume serialises with Stop, Delete, Rename and
		// sibling resumes without AB-BA deadlocks.
		unlock()
		locked = false
		unlockPrimary, lerr := lockSession(primaryID)
		if lerr != nil {
			return nil, lerr
		}
		defer unlockPrimary()
		unlockChild, cerr := lockSessionWait(id, childLockWait)
		if cerr != nil {
			return nil, cerr
		}
		defer unlockChild()
		m, err = LoadManifest(id)
		if err != nil || m.SandboxOf != primaryID {
			return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
		}
		return resumeChildInSandboxLocked(id, primaryID, m, a)
	}
	return resumePrimaryLocked(id, m, a, "")
}

// resumePrimaryLocked resumes a primary (or standalone) session while its
// session lock is already held by the caller.
func resumePrimaryLocked(id string, m *Manifest, a api.ResumeArgs, skipWakeChildID string) (*ResumeResult, error) {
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
	// Check host drain for walled sessions before stopping the old holder or
	// rewriting mirror settings (Agy #4).
	if isWalled(m) {
		if err := checkDrain(true); err != nil {
			return nil, err
		}
	}
	// The session's debug stops with its old holder (holder_debug.go).
	debugOn := debugUntil(m, alive(id)) != nil
	if err := stopHolderChecked(id, m); err != nil {
		return nil, err
	}
	// The old holder saves the manifest a last time as it stops.
	if m, err = LoadManifest(id); err != nil {
		return nil, UserError("not_found", "no session "+id, "List sessions to find its ID.")
	}
	applyResumeSettings(m, a)
	stagedMirror, err := stageMirrorSettingsUpdate(m, a.HomeFiles, a.HomeCleanDirs, a.GitUserName, a.GitUserEmail, a.RefreshMirror)
	if err != nil {
		return nil, err
	}
	defer stagedMirror.cleanup()
	m.Run.RespawnCount = 0
	_, why, err := startAgain(m, again{
		label:         resumedLabel,
		reason:        "started again by a resume",
		secrets:       secrets,
		skipWakeChild: skipWakeChildID,
		afterAdmit:    stagedMirror.commit,
	})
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
var (
	stopWait            = 5 * time.Second
	stopUnitPollTimeout = 3 * time.Second
)

// stopHolder stops the holder of session id, then its unit, and with the
// unit every process that the agent left there. m is the session's
// manifest, or nil when it cannot be read.
func stopHolder(id string, m *Manifest) {
	_, _ = stopHolderOp(id, m, "kill")
}

// stopHolderChecked is like stopHolder, returning an error if the session's
// unit or process could not be confirmed stopped.
func stopHolderChecked(id string, m *Manifest) error {
	_, err := stopHolderOp(id, m, "kill")
	return err
}

// stopWalledHolderChecked asks a walled session's supervisor for a clean stop
// (ACPI power-button on microvm, graceful shutdown on process/gvisor, emitting
// sandbox_stopped) before tearing down its systemd unit so no VMM, supervisor
// or egress process remains. It reports whether the supervisor accepted "stop",
// and returns an error if the unit or process could not be confirmed stopped.
func stopWalledHolderChecked(id string, m *Manifest) (bool, error) {
	return stopHolderOp(id, m, "stop")
}

func stopHolderOp(id string, m *Manifest, op string) (bool, error) {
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
		if alive(id) {
			return opAcked, UserError("stop_failed", fmt.Sprintf("child session %s is still running after stop", id), "Check the primary sandbox and try again.")
		}
		os.Remove(paths.Socket(id))
		return opAcked, nil
	}
	if stopErr := stopHolderUnitOrPID(id, m, wasAlive); stopErr != nil {
		return opAcked, stopErr
	}
	cleanStoppedHolderRuntime(id)
	return opAcked, nil
}

func cleanStoppedHolderRuntime(id string) {
	_ = os.Remove(paths.Socket(id))
	_ = os.Remove(paths.HookSocket(id))
	_ = os.Remove(paths.VMMSocket(id))
	_ = os.Remove(paths.VsockSocket(id))
	_ = os.Remove(paths.VMMSocketDir(id))
	RemoveResourceStats(id)
}

func stopHolderUnitOrPID(id string, m *Manifest, _ bool) error {
	switch {
	case m != nil && m.Run.Unit != "":
		return stopUnitChecked(m.Run.Unit)
	case m != nil && m.Run.HolderPID > 0 && m.Run.HolderPID != os.Getpid():
		if curBoot := BootID(); curBoot != "" && m.Run.BootID != "" && m.Run.BootID != curBoot {
			if alive(id) {
				return UserError("stop_failed", fmt.Sprintf("session %s is still running with a stale holder PID from a previous boot", id), "Check host processes and try again.")
			}
			return nil
		}
		if alive(id) {
			checkIdentity := m.HolderBinary != "" || m.Run.BootID != ""
			killed, mismatched := killHolderSafe(m.Run.HolderPID, id, m.HolderBinary, checkIdentity)
			if mismatched || !killed {
				return UserError("stop_failed", fmt.Sprintf("session %s holder (pid %d) did not exit", id, m.Run.HolderPID), "Check host processes and try again.")
			}
			return nil
		}
		if !matchesHolderProc(m.Run.HolderPID, id, m.HolderBinary) {
			return nil
		}
		if !waitGoneHolder(m.Run.HolderPID, id, m.HolderBinary, stopWait) {
			killed, mismatched := killHolderSafe(m.Run.HolderPID, id, m.HolderBinary, true)
			if !mismatched && !killed {
				return UserError("stop_failed", fmt.Sprintf("session %s holder (pid %d) did not exit", id, m.Run.HolderPID), "Check host processes and try again.")
			}
		}
		return nil
	default:
		if alive(id) {
			return UserError("stop_failed", fmt.Sprintf("session %s is still running with no unit or holder PID to stop", id), "Check host processes and try again.")
		}
		return nil
	}
}

func sameHelperExecutable(pid int) bool {
	if pid <= 1 {
		return false
	}
	target, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "exe"))
	if err != nil {
		return false
	}
	cleanTarget := strings.TrimSuffix(target, " (deleted)")
	if versionOf(paths.BinDir(), cleanTarget) != "" {
		return true
	}
	self, err := os.Executable()
	if err != nil || self == "" {
		return false
	}
	return target == self || cleanTarget == self
}

// killHolder stops a holder that did not stop when asked: SIGTERM first,
// then SIGKILL when it is still there after stopWait. It returns only once
// the holder is gone, or after stopWait more. The holder saves the manifest
// and removes its socket as it stops. Both must come before a new holder
// starts.
func killHolder(pid int) bool {
	_ = syscall.Kill(pid, syscall.SIGTERM)
	if waitGone(pid, stopWait) {
		return true
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	return waitGone(pid, stopWait)
}

// waitGone waits until the process pid has exited, for timeout at most. It
// reaps the process when it is a child of this one, since a child that is
// not reaped still answers kill(pid, 0). When pid is a zombie owned by another
// parent, it also counts as exited because the process has already terminated.
func waitGone(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	wait := 10 * time.Millisecond
	for {
		var ws syscall.WaitStatus
		if p, _ := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); p == pid {
			return true
		}
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) || processIsZombie(pid) {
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

// processIsZombie reports whether pid is in Linux zombie or dead state in
// /proc/<pid>/stat, meaning it has already exited and is only awaiting waitpid
// from its parent.
func processIsZombie(pid int) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	s := string(b)
	rparen := strings.LastIndexByte(s, ')')
	if rparen < 0 || rparen+2 >= len(s) {
		return false
	}
	state := s[rparen+2]
	return state == 'Z' || state == 'X' || state == 'x'
}

// stopUnit stops a session's unit, with every process in it. On Linux it uses
// the systemd user D-Bus manager to wait for the stop job's result and clear a
// failed state if needed; otherwise it falls back to systemctl --user. It waits
// a moment until systemd has unloaded the unit, which --collect asks for, so
// that a new holder can take its name and nothing is left behind.
func stopUnit(unit string) {
	_ = stopUnitChecked(unit)
}

func stopUnitChecked(unit string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return stopUnitCheckedContext(ctx, unit)
}

func stopUnitCheckedContext(ctx context.Context, unit string) error {
	if !systemctlReplaced() && stopUnitViaDBus(ctx, unit) {
		return nil
	}
	return stopUnitCLI(ctx, unit)
}

func stopUnitCLI(ctx context.Context, unit string) error {
	_, stopErr := systemctl(ctx, "stop", unit)
	deadline := time.Now().Add(stopUnitPollTimeout)
	resetTried := false
	var lastShowErr error
	for time.Now().Before(deadline) {
		out, err := systemctl(ctx, "show", unit, "-p", "LoadState", "--value")
		if err == nil {
			if strings.TrimSpace(string(out)) != "loaded" {
				return nil
			}
			lastShowErr = nil
			if !resetTried {
				resetTried = true
				_, _ = systemctl(ctx, "reset-failed", unit)
			}
		} else {
			lastShowErr = err
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cause := lastShowErr
	if cause == nil {
		cause = stopErr
	}
	if cause != nil {
		return UserError("stop_failed",
			fmt.Sprintf("could not confirm systemd unit %s stopped: %v", unit, cause),
			"Check `systemctl --user status "+unit+"` and try again.")
	}
	return UserError("stop_failed",
		fmt.Sprintf("systemd unit %s is still loaded after stop", unit),
		"Check `systemctl --user status "+unit+"` and try again.")
}
