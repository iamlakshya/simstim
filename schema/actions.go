package schema

import "time"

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

// SSHConfigResult is the output of `ssh-config --json`.
type SSHConfigResult struct {
	V              int    `json:"v" jsonschema:"Schema version number (1)."`
	Action         string `json:"action" jsonschema:"Operation performed: written or removed."`
	ConfigPath     string `json:"config_path,omitempty" jsonschema:"Path to the generated SSH config file."`
	KnownHostsPath string `json:"known_hosts_path,omitempty" jsonschema:"Path to the generated SSH known_hosts file."`
	UserConfigPath string `json:"user_config_path,omitempty" jsonschema:"Path to the user's ~/.ssh/config file."`
	IncludeLine    string `json:"include_line,omitempty" jsonschema:"Include directive for ~/.ssh/config."`
	IncludeAdded   bool   `json:"include_added,omitempty" jsonschema:"Whether the Include line was newly added to ~/.ssh/config."`
	IncludePresent bool   `json:"include_present,omitempty" jsonschema:"Whether ~/.ssh/config includes the generated SSH config."`
	RemovedInclude bool   `json:"removed_include,omitempty" jsonschema:"Whether the Include line was removed from ~/.ssh/config."`
	RemovedDir     bool   `json:"removed_dir,omitempty" jsonschema:"Whether the generated SSH config folder was removed."`
}

// AgentInstallResult is the output of `agents install --json`.
type AgentInstallResult struct {
	V         int          `json:"v" jsonschema:"Schema version number (1)."`
	Host      string       `json:"host" jsonschema:"Saved host name."`
	Agent     string       `json:"agent" jsonschema:"Agent kind."`
	Title     string       `json:"title" jsonschema:"Agent display title."`
	Installed bool         `json:"installed" jsonschema:"Whether the agent was already installed without running the installer."`
	Started   bool         `json:"started" jsonschema:"Whether an installer session was started."`
	Reinstall bool         `json:"reinstall,omitempty" jsonschema:"Whether --reinstall was requested."`
	Check     *AgentCheck  `json:"check,omitempty" jsonschema:"Existing agent check details when already installed."`
	Session   *SessionItem `json:"session,omitempty" jsonschema:"Started installer session when started is true."`
}

// DebugStartResult is the output of `debug start --json`.
type DebugStartResult struct {
	V          int        `json:"v" jsonschema:"Schema version number (1)."`
	Host       string     `json:"host" jsonschema:"Saved host name."`
	ID         string     `json:"id" jsonschema:"Immutable session identifier."`
	Address    string     `json:"address" jsonschema:"Stable session address in host/id form."`
	Session    string     `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Categories []string   `json:"categories" jsonschema:"Host debug categories enabled."`
	UntilAt    *time.Time `json:"until_at,omitempty" jsonschema:"UTC timestamp when session debugging turns off automatically."`
	File       string     `json:"file,omitempty" jsonschema:"Path to the debug record file on the host."`
}

// DebugStopResult is the output of `debug stop --json`.
type DebugStopResult struct {
	V       int    `json:"v" jsonschema:"Schema version number (1)."`
	Host    string `json:"host" jsonschema:"Saved host name."`
	ID      string `json:"id" jsonschema:"Immutable session identifier."`
	Address string `json:"address" jsonschema:"Stable session address in host/id form."`
	Session string `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Stopped bool   `json:"stopped" jsonschema:"Whether debugging was active and has now been stopped."`
	File    string `json:"file,omitempty" jsonschema:"Path to the debug record file on the host."`
}

// DebugSaveResult is the output of `debug save --json`.
type DebugSaveResult struct {
	V         int    `json:"v" jsonschema:"Schema version number (1)."`
	Host      string `json:"host" jsonschema:"Saved host name."`
	ID        string `json:"id" jsonschema:"Immutable session identifier."`
	Address   string `json:"address" jsonschema:"Stable session address in host/id form."`
	Session   string `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Path      string `json:"path" jsonschema:"Path to the saved execution trace file on the host."`
	SizeBytes int64  `json:"size_bytes" jsonschema:"Size of the saved file in bytes."`
}

// DebugProfileResult is the output of `debug profile --json`.
type DebugProfileResult struct {
	V         int    `json:"v" jsonschema:"Schema version number (1)."`
	Host      string `json:"host" jsonschema:"Saved host name."`
	ID        string `json:"id" jsonschema:"Immutable session identifier."`
	Address   string `json:"address" jsonschema:"Stable session address in host/id form."`
	Session   string `json:"session,omitempty" jsonschema:"Human-readable session name."`
	Kind      string `json:"kind" jsonschema:"Profile kind: cpu, heap or goroutine."`
	DurationS int    `json:"duration_s,omitempty" jsonschema:"CPU profile duration in seconds."`
	Path      string `json:"path" jsonschema:"Path to the profile file on the host."`
	SizeBytes int64  `json:"size_bytes" jsonschema:"Size of the profile file in bytes."`
}

// DebugBundleFile describes one file inside a debug bundle archive.
type DebugBundleFile struct {
	Name      string `json:"name" jsonschema:"Path of the file inside the archive."`
	SizeBytes int64  `json:"size_bytes" jsonschema:"Uncompressed file size in bytes."`
}

// DebugBundleCount reports how many private values of one kind were replaced.
type DebugBundleCount struct {
	Kind  string `json:"kind" jsonschema:"Category of private value replaced."`
	Count int    `json:"count" jsonschema:"Number of replaced values of this kind."`
}

// DebugBundleLeft describes a file excluded from a debug bundle archive.
type DebugBundleLeft struct {
	Name string `json:"name" jsonschema:"Archive path of the omitted file."`
	From string `json:"from,omitempty" jsonschema:"Local source path when distinct from name."`
	Why  string `json:"why" jsonschema:"Reason the file was left out."`
}

// DebugBundleResult is the output of `debug bundle --json`.
type DebugBundleResult struct {
	V               int                `json:"v" jsonschema:"Schema version number (1)."`
	Path            string             `json:"path" jsonschema:"Path to the written .tar.gz debug bundle."`
	SizeBytes       int64              `json:"size_bytes" jsonschema:"Archive size in bytes."`
	OverGitHubLimit bool               `json:"over_github_limit,omitempty" jsonschema:"Whether the archive exceeds GitHub's 25 MB attachment limit."`
	Files           []DebugBundleFile  `json:"files" jsonschema:"Files included in the archive."`
	Replaced        []DebugBundleCount `json:"replaced" jsonschema:"Counts of private values replaced inside the archive."`
	LeftOut         []DebugBundleLeft  `json:"left_out,omitempty" jsonschema:"Files excluded from the archive."`
	Notes           []string           `json:"notes,omitempty" jsonschema:"Host notes on items that could not be gathered."`
}

// TerminalCapability describes one probed terminal capability from
// `doctor terminal`.
type TerminalCapability struct {
	ID     string `json:"id" jsonschema:"Stable capability identifier."`
	Name   string `json:"name" jsonschema:"Human-readable capability name."`
	OK     bool   `json:"ok" jsonschema:"Whether the capability is supported."`
	Detail string `json:"detail,omitempty" jsonschema:"Capability detail or detected value."`
}

// DoctorTerminalResult is the output of `doctor terminal --json`.
type DoctorTerminalResult struct {
	V            int                  `json:"v" jsonschema:"Schema version number (1)."`
	Terminal     string               `json:"terminal,omitempty" jsonschema:"Detected terminal name and version from XTVERSION or TERM_PROGRAM."`
	XTVersion    bool                 `json:"xtversion" jsonschema:"Whether the terminal answered XTVERSION."`
	Advisories   []string             `json:"advisories,omitempty" jsonschema:"Known terminal security advisory IDs matching XTVERSION."`
	Term         string               `json:"term,omitempty" jsonschema:"Value of the TERM environment variable."`
	Colorterm    string               `json:"colorterm,omitempty" jsonschema:"Value of the COLORTERM environment variable."`
	Background   string               `json:"background,omitempty" jsonschema:"Detected terminal background colour in rgb:... form."`
	Capabilities []TerminalCapability `json:"capabilities" jsonschema:"Individual terminal capability probe results."`
}

// DoctorKeyEvent is one compact JSON object line streamed by `doctor keys --json`.
type DoctorKeyEvent struct {
	V       int    `json:"v" jsonschema:"Schema version number (1)."`
	Kind    string `json:"kind" jsonschema:"Input event kind: key, detach, image_paste or paste."`
	Quoted  string `json:"quoted" jsonschema:"Go-quoted representation of the raw bytes received."`
	Hex     string `json:"hex" jsonschema:"Lower-case hexadecimal encoding of the raw bytes received."`
	Text    string `json:"text,omitempty" jsonschema:"UTF-8 text of the raw bytes when valid UTF-8."`
	Release bool   `json:"release,omitempty" jsonschema:"Whether the event is a key-release event for a matched shortcut."`
}

// ConfigPathResult is the output of `config path --json`.
type ConfigPathResult struct {
	V      int    `json:"v" jsonschema:"Schema version number (1)."`
	Dir    string `json:"dir" jsonschema:"Configuration directory path."`
	Config string `json:"config" jsonschema:"Path to config.toml."`
	Hosts  string `json:"hosts" jsonschema:"Path to hosts.toml."`
}
