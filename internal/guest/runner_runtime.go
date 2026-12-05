package guest

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

var errUnknownSession = errors.New("unknown session")

// resolveHolderLocked returns the holder for sessionID when non-empty (or
// errUnknownSession if no live holder matches), or the primary session when
// sessionID is empty (falling back deterministically to the lexicographically
// smallest live holder ID if the primary has exited). Caller holds r.mu.
func (r *runner) resolveHolderLocked(sessionID string) (*managedHolder, error) {
	if sessionID != "" {
		if mh, ok := r.holders[sessionID]; ok {
			return mh, nil
		}
		return nil, fmt.Errorf("%w %q", errUnknownSession, sessionID)
	}
	if r.primarySession != "" {
		if mh, ok := r.holders[r.primarySession]; ok {
			return mh, nil
		}
	}
	if len(r.holders) == 0 {
		return nil, nil
	}
	bestID := ""
	for id := range r.holders {
		if bestID == "" || id < bestID {
			bestID = id
		}
	}
	return r.holders[bestID], nil
}

// sessionContext returns the workspace directory and sanitized guest
// environment for sessionID, falling back deterministically to the primary
// session when sessionID is empty and failing if an explicit sessionID is not
// found among live holders.
func (r *runner) sessionContext(sessionID string) (cwd string, env []string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	mh, err := r.resolveHolderLocked(sessionID)
	if err != nil {
		return "", nil, err
	}
	if mh != nil {
		return mh.cwd, append([]string(nil), mh.env...), nil
	}
	return "", nil, nil
}

// trackManagedPIDLocked registers pid in r.managed (initialising a nil map so
// zero-value runners in tests never panic) and optionally records its exec
// PGID. Caller holds r.mu.
func (r *runner) trackManagedPIDLocked(pid int, recordPGID bool) {
	if pid <= 0 {
		return
	}
	if r.managed == nil {
		r.managed = map[int]struct{}{}
	}
	r.managed[pid] = struct{}{}
	if recordPGID {
		r.recordExecPGIDLocked(pid)
	}
}

func (r *runner) untrackManagedPID(pid int, releasePGID bool) {
	if pid <= 0 {
		return
	}
	r.mu.Lock()
	delete(r.managed, pid)
	if releasePGID {
		r.releaseExecPGIDLocked(pid)
	}
	r.mu.Unlock()
}

// startAgentManagedCmd starts a child process under r.mu with MicroVM agent
// cgroup-FD placement, automatic fallback when CLONE_INTO_CGROUP is
// unsupported, optional shutdown refusal, and nil-safe r.managed tracking.
func (r *runner) startAgentManagedCmd(
	build func(cgFD int) (*exec.Cmd, func(), error),
	recordPGID bool,
	refuseStopping bool,
) (*exec.Cmd, func(), error) {
	cgFD := -1
	closeCG := func() {}
	if r.opts.MicroVM {
		cgFD, closeCG = openAgentCgroupFD(r.agentCgroupDir())
	}
	defer closeCG()

	cmd, cleanup, err := build(cgFD)
	if err != nil {
		return nil, nil, err
	}

	r.mu.Lock()
	if refuseStopping && r.stopping {
		r.mu.Unlock()
		if cleanup != nil {
			cleanup()
		}
		return nil, nil, errors.New("the sandbox is shutting down")
	}
	usedCgroupFD := false
	err = cmd.Start()
	if err == nil {
		usedCgroupFD = hasCmdCgroupFD(cmd)
	} else if hasCmdCgroupFD(cmd) && host.IsCgroupFDUnsupported(err) {
		if cleanup != nil {
			cleanup()
		}
		closeCG()
		var berr error
		cmd, cleanup, berr = build(-1)
		if berr != nil {
			err = berr
		} else {
			err = cmd.Start()
		}
	}
	var pid int
	var placeErr error
	if err == nil && cmd.Process != nil {
		pid = cmd.Process.Pid
		placeErr = r.finishStartedAgentPIDLocked(cmd, pid, usedCgroupFD, recordPGID)
	}
	r.mu.Unlock()

	if placeErr != nil {
		_ = cmd.Wait()
		r.untrackManagedPID(pid, false)
		if cleanup != nil {
			cleanup()
		}
		return nil, nil, placeErr
	}
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, nil, fmt.Errorf("start command: %w", err)
	}
	return cmd, func() { r.untrackManagedPID(pid, recordPGID) }, nil
}

// finishStartedAgentPIDLocked applies MicroVM agent cgroup fallback placement
// (or oom_score_adj when CLONE_INTO_CGROUP succeeded), registers pid in
// r.managed, and kills the child on fallback placement failure so the caller
// can reap and untrack it outside r.mu. Caller holds r.mu.
func (r *runner) finishStartedAgentPIDLocked(cmd *exec.Cmd, pid int, usedCgroupFD, recordPGID bool) error {
	var placeErr error
	if r.opts.MicroVM {
		if usedCgroupFD {
			setAgentOOMScoreAdj(pid)
		} else {
			placeErr = placePIDInAgentCgroup(r.agentCgroupDir(), pid)
		}
	}
	r.trackManagedPIDLocked(pid, recordPGID && placeErr == nil)
	if placeErr != nil && cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		if recordPGID {
			killAgentGroup(pid)
		}
	}
	return placeErr
}

func (r *runner) agentGroups() []uint32 {
	groups := []uint32{GuestAgentGID}
	if r.opts.Docker && r.opts.DockerGID > 0 && r.opts.DockerGID != GuestAgentGID {
		//nolint:gosec // G115: validated positive Linux GID
		groups = append(groups, uint32(r.opts.DockerGID))
	}
	return groups
}

func (r *runner) holderPaths(sessionID string, first bool) (sockPath, hookPath, manifestPath, logPath string, err error) {
	sockName, hookName := "holder-"+sessionID+".sock", "hook-"+sessionID+".sock"
	if first {
		sockName, hookName = "holder.sock", "hook.sock"
	}
	if r.opts.WallNone {
		if err := paths.EnsurePrivateDir(paths.SessionDir(sessionID)); err != nil {
			return "", "", "", "", err
		}
		return filepath.Join(r.runDir, sockName),
			filepath.Join(r.runDir, hookName),
			filepath.Join(r.runDir, "manifest-"+sessionID+".json"),
			paths.HolderLog(sessionID),
			nil
	}
	if !r.opts.MicroVM {
		return filepath.Join(r.runDir, sockName),
			filepath.Join(r.runDir, hookName),
			filepath.Join(r.runDir, "manifest-"+sessionID+".json"),
			filepath.Join(r.runDir, "holder-"+sessionID+".log"),
			nil
	}
	holderDir := filepath.Join(r.runDir, "h-"+sessionID)
	if err := chownMicroVMDir(holderDir, GuestHolderUID, GuestHolderGID, 0o700); err != nil {
		return "", "", "", "", err
	}
	hookDir := filepath.Join(r.runDir, "hooks")
	if err := chownMicroVMDir(hookDir, GuestHolderUID, GuestAgentGID, 0o750); err != nil {
		return "", "", "", "", err
	}
	return filepath.Join(holderDir, sockName),
		filepath.Join(hookDir, hookName),
		filepath.Join(holderDir, "manifest-"+sessionID+".json"),
		filepath.Join(holderDir, "holder-"+sessionID+".log"),
		nil
}

func (r *runner) agentCgroupDir() string {
	if r.opts.AgentCgroupDir != "" {
		return r.opts.AgentCgroupDir
	}
	if r.opts.MicroVM {
		return defaultAgentCgroupDir
	}
	return ""
}

func (r *runner) agentsBinDir() string {
	if r.opts.AgentsBinDir != "" {
		return r.opts.AgentsBinDir
	}
	return defaultAgentsBinDir
}

func (r *runner) emitMemClaim() {
	sample, ok := readGuestMem("", r.agentCgroupDir())
	if !ok {
		return
	}
	r.sendEvent(Event{
		Type:         "mem",
		MemUsed:      sample.Used,
		MemTotal:     sample.Total,
		MemAvailable: sample.Available,
		MemAgentRSS:  sample.AgentRSS,
		MemOverhead:  sample.Overhead,
		OOMKills:     sample.OOMKills,
	})
}
