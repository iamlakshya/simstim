package api

// FeaturePurge advertises the host.purge bridge request (isolation spec 14.12).
const FeaturePurge = "purge"

// PurgeArgs are the arguments to the host.purge bridge request.
type PurgeArgs struct {
	// Force stops and removes everything even when a worktree has unsaved work
	// or a sandbox has commits that have not been pulled.
	Force bool `json:"force,omitempty"`
}

// PurgeUnsaved describes one worktree or sandbox with unsaved or unpulled work
// that stopped a non-forced purge (isolation spec 14.12, 14.14).
type PurgeUnsaved struct {
	SessionID   string `json:"session_id,omitempty"`
	SessionName string `json:"session_name,omitempty"`
	Kind        string `json:"kind"`
	Path        string `json:"path,omitempty"`
	Detail      string `json:"detail"`
}

// PurgeResult reports what host.purge removed, what it could not remove, and
// which agent login files remain on the host for the client to ask about.
type PurgeResult struct {
	RemovedSessions []string `json:"removed_sessions,omitempty"`
	Removed         []string `json:"removed,omitempty"`
	Kept            []string `json:"kept,omitempty"`
	LoginFiles      []string `json:"login_files,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}
