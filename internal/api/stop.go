package api

// ResumeArgs asks a host to start the agent of a session again, in the same
// session, after the agent ended: the "resume" request. A helper that can
// do it offers the feature "resume".
type ResumeArgs struct {
	ID string `json:"id"`
	// MemoryMax is the session's memory cap from now on, in bytes. 0 keeps
	// the size that the session asked for before, and MemoryAuto asks for
	// the host's default.
	MemoryMax int64 `json:"memory_max,omitempty"`
	// CPUs is the session's CPU cap from now on. 0 keeps the existing CPU cap,
	// and CPUsAuto asks for the default (spec 17.1).
	CPUs int `json:"cpus,omitempty"`
	// DiskMax updates the disk cap in bytes when > 0.
	DiskMax int64 `json:"disk_max,omitempty"`
	// IdleStop updates the sandbox idle-stop duration when non-empty ("never"
	// turns it off).
	IdleStop string `json:"idle_stop,omitempty"`
	// IdleKeepMemory updates whether idle_stop saves microvm memory when non-nil.
	IdleKeepMemory *bool `json:"idle_keep_memory,omitempty"`
	// Secrets are the values of the session's secrets, which the client
	// fetches again. The host writes none of them down (host/secrets.go).
	Secrets map[string]Secret `json:"secrets,omitempty"`
	// HomeFiles, HomeCleanDirs, GitUserName and GitUserEmail refresh mirrored
	// non-secret laptop agent settings and git identity on resume (decision 0061).
	RefreshMirror bool       `json:"refresh_mirror,omitempty"`
	HomeFiles     []HomeFile `json:"home_files,omitempty"`
	HomeCleanDirs []string   `json:"home_clean_dirs,omitempty"`
	GitUserName   string     `json:"git_user_name,omitempty"`
	GitUserEmail  string     `json:"git_user_email,omitempty"`
}

// ResumeResult is what a resume did: the session's new row, and how its
// agent came back, such as "resumed its own session …".
type ResumeResult struct {
	Session SessionInfo `json:"session"`
	Why     string      `json:"why"`
	// DebugStopped is true when `debug start` had the session's debug on.
	// It stopped with the old holder: a new holder starts with debug off.
	DebugStopped bool `json:"debug_stopped,omitempty"`
	// MemoryFallback explains why a saved microvm memory snapshot could not be
	// restored and the session fell back to a fresh cold boot (DX 17).
	MemoryFallback string `json:"memory_fallback,omitempty"`
}

// StopArgs asks a host to stop a session and keep its state on disk for a
// later resume or restore: the "stop" request. A helper that can do it
// offers the feature "stop".
type StopArgs struct {
	ID string `json:"id"`
	// KeepMemory saves a microvm's memory and device state to disk so the next
	// attach or resume picks up running processes without cold-booting
	// (decision 0067, DX 17). Refused on non-microvm walls with keep_memory_wall.
	KeepMemory bool `json:"keep_memory,omitempty"`
}

// StopResult is what a stop did: the session's updated row, whether the
// session was already stopped, and every session stopped when stopping a
// multi-session sandbox (spec 6.11).
type StopResult struct {
	Session         SessionInfo   `json:"session"`
	AlreadyStopped  bool          `json:"already_stopped,omitempty"`
	MemoryKept      bool          `json:"memory_kept,omitempty"`
	MemoryDiscarded bool          `json:"memory_discarded,omitempty"`
	Sessions        []SessionInfo `json:"sessions,omitempty"`
}
