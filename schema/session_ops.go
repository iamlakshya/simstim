package schema

// RemovedSession identifies one session removed as part of deleting a sandbox.
type RemovedSession struct {
	ID      string `json:"id" jsonschema:"Immutable session identifier."`
	Name    string `json:"name,omitempty" jsonschema:"Human-readable session name."`
	Address string `json:"address" jsonschema:"Stable session address in host/id form."`
}

// RemoveResult is the output of `rm -y --json`.
type RemoveResult struct {
	V            int              `json:"v" jsonschema:"Schema version number (1)."`
	Host         string           `json:"host" jsonschema:"Saved host name."`
	ID           string           `json:"id" jsonschema:"Immutable session identifier."`
	Address      string           `json:"address" jsonschema:"Stable session address in host/id form."`
	Name         string           `json:"name,omitempty" jsonschema:"Deleted session name."`
	Deleted      bool             `json:"deleted" jsonschema:"Whether the session was deleted."`
	Sessions     []RemovedSession `json:"sessions,omitempty" jsonschema:"All sessions removed when deleting a multi-session sandbox."`
	Worktree     string           `json:"worktree,omitempty" jsonschema:"Worktree note when the session's worktree was kept."`
	WorktreeCode string           `json:"worktree_code,omitempty" jsonschema:"Error code explaining why the worktree was kept."`
	WorktreeHint string           `json:"worktree_hint,omitempty" jsonschema:"Suggested next step when the worktree was kept."`
}

// RenameResult is the output of `rename --json`.
type RenameResult struct {
	V       int    `json:"v" jsonschema:"Schema version number (1)."`
	Host    string `json:"host" jsonschema:"Saved host name."`
	ID      string `json:"id" jsonschema:"Immutable session identifier."`
	Address string `json:"address" jsonschema:"Stable session address in host/id form."`
	OldName string `json:"old_name,omitempty" jsonschema:"Previous session name."`
	Name    string `json:"name" jsonschema:"New session name."`
}
