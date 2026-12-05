package schema

// PullDiffStat holds the diffstat of a pulled git bundle relative to local HEAD.
type PullDiffStat struct {
	Files      int `json:"files" jsonschema:"Number of files changed."`
	Insertions int `json:"insertions" jsonschema:"Number of inserted lines."`
	Deletions  int `json:"deletions" jsonschema:"Number of deleted lines."`
}

// PullConversationResult reports agent conversation files brought back by
// `pull --conversation`.
type PullConversationResult struct {
	Agent     string   `json:"agent" jsonschema:"Agent kind whose conversation was pulled."`
	Target    string   `json:"target,omitempty" jsonschema:"Local destination folder for the conversation."`
	Files     int      `json:"files" jsonschema:"Number of conversation files written."`
	SizeBytes int64    `json:"size_bytes" jsonschema:"Total bytes written."`
	Unchanged int      `json:"unchanged,omitempty" jsonschema:"Number of conversation files already up to date."`
	UpToDate  bool     `json:"up_to_date,omitempty" jsonschema:"Whether the local conversation was already up to date."`
	Found     bool     `json:"found" jsonschema:"Whether any matching conversation files existed in the session."`
	Skipped   []string `json:"skipped,omitempty" jsonschema:"Conversation files skipped during copy."`
	Diverged  []string `json:"diverged,omitempty" jsonschema:"Local conversation files skipped because they diverged."`
}

// PullResult is the output of `pull --json`.
type PullResult struct {
	V             int                     `json:"v" jsonschema:"Schema version number (1)."`
	Host          string                  `json:"host" jsonschema:"Saved host name."`
	ID            string                  `json:"id" jsonschema:"Immutable session identifier."`
	Address       string                  `json:"address" jsonschema:"Stable session address in host/id form."`
	Session       string                  `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Mode          string                  `json:"mode" jsonschema:"Pull mode: branch, apply or conversation."`
	Branch        string                  `json:"branch,omitempty" jsonschema:"Checked-out branch name in the session."`
	Into          string                  `json:"into,omitempty" jsonschema:"Local branch updated when mode is branch."`
	Head          string                  `json:"head,omitempty" jsonschema:"Fetched commit or snapshot SHA."`
	CommitHead    string                  `json:"commit_head,omitempty" jsonschema:"Session git HEAD commit SHA."`
	QuarantineRef string                  `json:"quarantine_ref,omitempty" jsonschema:"Local quarantine ref updated during verification."`
	Commits       int                     `json:"commits,omitempty" jsonschema:"Number of new commits fetched."`
	Ahead         int                     `json:"ahead,omitempty" jsonschema:"Commits ahead of local HEAD."`
	Dirty         int                     `json:"dirty,omitempty" jsonschema:"Number of files with uncommitted changes in the session."`
	HasDirty      bool                    `json:"has_dirty,omitempty" jsonschema:"Whether uncommitted changes were included as a snapshot."`
	NothingNew    bool                    `json:"nothing_new,omitempty" jsonschema:"Whether the session had no new changes to pull."`
	Applied       bool                    `json:"applied,omitempty" jsonschema:"Whether changes were applied to the local working tree."`
	Stat          *PullDiffStat           `json:"stat,omitempty" jsonschema:"Diffstat of the pulled changes against local HEAD."`
	Conversation  *PullConversationResult `json:"conversation,omitempty" jsonschema:"Conversation pull result when --conversation was passed."`
}

// CopyResult is the output of `cp --json`.
type CopyResult struct {
	V           int      `json:"v" jsonschema:"Schema version number (1)."`
	Direction   string   `json:"direction" jsonschema:"Copy direction: from_session or to_session."`
	Host        string   `json:"host" jsonschema:"Saved host name."`
	ID          string   `json:"id" jsonschema:"Immutable session identifier."`
	Address     string   `json:"address" jsonschema:"Stable session address in host/id form."`
	Session     string   `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Source      string   `json:"source" jsonschema:"Source argument passed to cp."`
	Destination string   `json:"destination" jsonschema:"Destination argument passed to cp."`
	Files       int      `json:"files" jsonschema:"Number of files copied."`
	SizeBytes   int64    `json:"size_bytes" jsonschema:"Total bytes copied."`
	Skipped     []string `json:"skipped,omitempty" jsonschema:"Entries skipped during the copy."`
}
