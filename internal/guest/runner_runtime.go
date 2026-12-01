package guest

import (
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/paths"
)

// sessionContext returns the workspace directory and sanitized guest
// environment for sessionID, falling back to the primary session when
// sessionID is empty.
func (r *runner) sessionContext(sessionID string) (cwd string, env []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sessionID != "" {
		if mh, ok := r.holders[sessionID]; ok {
			return mh.cwd, append([]string(nil), mh.env...)
		}
	}
	for _, mh := range r.holders {
		return mh.cwd, append([]string(nil), mh.env...)
	}
	return "", nil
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
