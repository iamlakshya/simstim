package schema

import "time"

// Wall describes a session's sandbox wall.
type Wall struct {
	Level             string `json:"level" jsonschema:"Sandbox wall level: none, process, gvisor or microvm."`
	NextLevel         string `json:"next_level,omitempty" jsonschema:"Wall level that takes effect at the next start when changed live."`
	Driver            string `json:"driver" jsonschema:"Wall driver name such as bwrap, runsc, chv, firecracker or none."`
	Version           string `json:"version,omitempty" jsonschema:"Driver version string when known."`
	Floor             string `json:"floor,omitempty" jsonschema:"Host wall floor in effect."`
	DowngradedFrom    string `json:"downgraded_from,omitempty" jsonschema:"Original level or floor when started with --downgrade."`
	Preset            string `json:"preset,omitempty" jsonschema:"Network preset: locked, balanced or open."`
	PackageManagers   string `json:"package_managers,omitempty" jsonschema:"Package manager guard mode: guarded, strict or off."`
	MinReleaseAge     string `json:"min_release_age,omitempty" jsonschema:"Minimum package release age gate such as 7d."`
	Image             string `json:"image,omitempty" jsonschema:"Session OCI image reference."`
	ImageDigest       string `json:"image_digest,omitempty" jsonschema:"Pinned session image digest."`
	System            string `json:"system,omitempty" jsonschema:"MicroVM root filesystem mode: reset or keep."`
	Docker            bool   `json:"docker,omitempty" jsonschema:"Whether dockerd is enabled inside the microvm."`
	Sudo              bool   `json:"sudo,omitempty" jsonschema:"Whether passwordless sudo is enabled inside the microvm."`
	GuestHome         string `json:"guest_home,omitempty" jsonschema:"Home directory path inside the sandbox."`
	WorkspaceGuest    string `json:"workspace_guest,omitempty" jsonschema:"Workspace mount path inside the sandbox."`
	Checkpoints       int    `json:"checkpoints,omitempty" jsonschema:"Maximum microvm disk checkpoints kept."`
	CheckpointsPaused string `json:"checkpoints_paused,omitempty" jsonschema:"Reason checkpoints are paused, such as low disk."`
	CheckpointsOff    string `json:"checkpoints_off,omitempty" jsonschema:"Reason checkpoints are off on this sandbox."`
	MemoryKept        bool   `json:"memory_kept,omitempty" jsonschema:"Whether a stopped microvm has a saved memory snapshot on disk."`
	OwnAccount        bool   `json:"own_account,omitempty" jsonschema:"Whether the sandbox VMM runs under a dedicated slot account."`
	Slot              string `json:"slot,omitempty" jsonschema:"Dedicated slot account name when separate accounts are active."`
}

// TokenUsage holds model token counts for one model or across a session.
type TokenUsage struct {
	Model               string `json:"model,omitempty" jsonschema:"Model identifier."`
	InputTokens         int64  `json:"input_tokens,omitempty" jsonschema:"Prompt input tokens."`
	CacheCreationTokens int64  `json:"cache_creation_input_tokens,omitempty" jsonschema:"Cache creation input tokens."`
	CacheReadTokens     int64  `json:"cache_read_input_tokens,omitempty" jsonschema:"Cache read input tokens."`
	OutputTokens        int64  `json:"output_tokens,omitempty" jsonschema:"Generated output tokens."`
	ReasoningTokens     int64  `json:"reasoning_tokens,omitempty" jsonschema:"Reasoning tokens."`
	TotalTokens         int64  `json:"total_tokens,omitempty" jsonschema:"Total tokens counted."`
	WebSearchRequests   int64  `json:"web_search_requests,omitempty" jsonschema:"Model web search requests."`
	Estimated           bool   `json:"estimated,omitempty" jsonschema:"Whether token counts were estimated."`
	Requests            int64  `json:"requests,omitempty" jsonschema:"Number of model API requests."`
	EstimatedRequests   int64  `json:"estimated_requests,omitempty" jsonschema:"Number of requests with estimated counts."`
}

// SessionUsage holds cumulative model token counts and any configured budget.
type SessionUsage struct {
	Total   TokenUsage            `json:"total" jsonschema:"Cumulative token usage across all models."`
	ByModel map[string]TokenUsage `json:"by_model,omitempty" jsonschema:"Token usage keyed by model identifier."`
	Budget  int64                 `json:"budget,omitempty" jsonschema:"Configured token budget for the session."`
}

// Session is the canonical top-level session object emitted by show,
// new --detach, resume --detach, stop, shell --detach and agents login.
// Fields after V stay in alphabetical JSON key order so golden output stays
// byte-for-byte stable.
type Session struct {
	V              int             `json:"v" jsonschema:"Schema version number (1)."`
	Address        string          `json:"address" jsonschema:"Stable session address in host/id form."`
	Agent          string          `json:"agent,omitempty" jsonschema:"Agent kind such as claude, codex or shell."`
	Alive          bool            `json:"alive" jsonschema:"Whether the session process is currently alive."`
	BoundSecrets   []string        `json:"bound_secrets,omitempty" jsonschema:"Secret names held only on the trusted egress gateway."`
	Claimed        bool            `json:"claimed,omitempty" jsonschema:"Whether state, source and reason were reported from inside the wall."`
	Cols           int             `json:"cols" jsonschema:"Terminal width in columns."`
	CopiesPending  bool            `json:"copies_pending,omitempty" jsonschema:"Whether initial laptop copies have not been sent yet."`
	CPUPercent     *float64        `json:"cpu_percent,omitempty" jsonschema:"Live CPU usage percentage from the session's cgroup."`
	CPUs           int             `json:"cpus,omitempty" jsonschema:"Configured CPU quota cap."`
	CreatedAt      *time.Time      `json:"created_at,omitempty" jsonschema:"UTC timestamp when the session was created."`
	Cwd            string          `json:"cwd,omitempty" jsonschema:"Working folder path."`
	DebugUntil     *time.Time      `json:"debug_until,omitempty" jsonschema:"UTC timestamp when session debugging turns off automatically."`
	DecoyDetail    string          `json:"decoy_detail,omitempty" jsonschema:"Detail of the triggered decoy credential tripwire."`
	DecoyUsed      bool            `json:"decoy_used,omitempty" jsonschema:"Whether a decoy credential tripwire was triggered in this session."`
	DiskMax        int64           `json:"disk_max,omitempty" jsonschema:"Session disk cap in bytes."`
	ExitCode       *int            `json:"exit_code,omitempty" jsonschema:"Exit code when the session program ended."`
	ExposedSecrets []string        `json:"exposed_secrets,omitempty" jsonschema:"Secret names exposed directly in the sandbox environment."`
	ForkOf         string          `json:"fork_of,omitempty" jsonschema:"Source session ID when this session was created by fork."`
	ForkOfName     string          `json:"fork_of_name,omitempty" jsonschema:"Source session display name at fork time."`
	FullScreen     bool            `json:"full_screen,omitempty" jsonschema:"Whether the program is using the alternate screen."`
	Held           []string        `json:"held,omitempty" jsonschema:"Destinations currently waiting for network approval."`
	Host           string          `json:"host" jsonschema:"Saved host name."`
	HostVersion    string          `json:"host_version,omitempty" jsonschema:"Host helper version running this session."`
	ID             string          `json:"id" jsonschema:"Immutable session identifier."`
	LastActivityAt *time.Time      `json:"last_activity_at,omitempty" jsonschema:"UTC timestamp of last terminal activity."`
	LastAttachedAt *time.Time      `json:"last_attached_at,omitempty" jsonschema:"UTC timestamp of last client attach."`
	LayersHash     string          `json:"layers_hash,omitempty" jsonschema:"SHA-256 hash of merged policy layers."`
	LeftOnLaptop   []string        `json:"left_on_laptop,omitempty" jsonschema:"Private laptop files skipped when mirroring the workspace."`
	Lockdown       bool            `json:"lockdown,omitempty" jsonschema:"Whether host-wide lockdown is active on this session."`
	MaxRunSeconds  int64           `json:"max_run_seconds,omitempty" jsonschema:"Maximum unattended run duration in seconds."`
	MemoryCurrent  int64           `json:"memory_current,omitempty" jsonschema:"Current memory usage in bytes."`
	MemoryFallback string          `json:"memory_fallback,omitempty" jsonschema:"Reason a saved microvm memory snapshot fell back to a cold start."`
	MemoryMax      int64           `json:"memory_max,omitempty" jsonschema:"Configured memory cap in bytes."`
	MissingSecrets []string        `json:"missing_secrets,omitempty" jsonschema:"Requested secrets unavailable when the session started."`
	Name           string          `json:"name,omitempty" jsonschema:"Human-readable session name."`
	Notes          []string        `json:"notes,omitempty" jsonschema:"Informational notes recorded at session start."`
	OOM            bool            `json:"oom_killed,omitempty" jsonschema:"Whether the session was terminated by the memory cap."`
	PlaceReason    string          `json:"place_reason,omitempty" jsonschema:"Why automatic placement chose this host."`
	PlacedBy       string          `json:"placed_by,omitempty" jsonschema:"How the host was chosen, such as auto."`
	Policy         *PolicySnapshot `json:"policy,omitempty" jsonschema:"Live network policy snapshot (included by show on running walled sessions)."`
	Ports          []int           `json:"ports,omitempty" jsonschema:"Guest ports granted for forwarding."`
	Profile        string          `json:"profile,omitempty" jsonschema:"Active policy profile name."`
	Reason         string          `json:"reason,omitempty" jsonschema:"Reason for the current state."`
	RemoveOnExit   bool            `json:"remove_on_exit,omitempty" jsonschema:"Whether the session was started with --rm."`
	Repo           string          `json:"repo,omitempty" jsonschema:"Associated repository origin."`
	RepoSections   []string        `json:"repo_sections,omitempty" jsonschema:"Matched repository policy section names."`
	Rows           int             `json:"rows" jsonschema:"Terminal height in rows."`
	SandboxOf      string          `json:"sandbox_of,omitempty" jsonschema:"Primary session ID when sharing another session's sandbox."`
	Screen         []string        `json:"screen,omitempty" jsonschema:"Rendered plain-text screen lines (included by show --screen)."`
	Secrets        []string        `json:"secrets,omitempty" jsonschema:"Secret names requested by this session."`
	SeedRepos      []string        `json:"seed_repos,omitempty" jsonschema:"Seeded repository names."`
	Sessions       []SessionItem   `json:"sessions,omitempty" jsonschema:"All stopped sessions when stopping a multi-session sandbox."`
	Signal         string          `json:"signal,omitempty" jsonschema:"Signal name that ended the program."`
	Since          *time.Time      `json:"since,omitempty" jsonschema:"UTC timestamp when the current state began."`
	Source         string          `json:"source,omitempty" jsonschema:"How the session state was learned (hooks, process or screen)."`
	SSHConnections int             `json:"ssh_connections,omitempty" jsonschema:"Number of open ssh-proxy editor connections."`
	SSHKeys        []string        `json:"ssh_keys,omitempty" jsonschema:"SSH key names served by the sandbox SSH agent."`
	Started        *bool           `json:"started,omitempty" jsonschema:"Whether the command started a new session rather than reusing one."`
	State          string          `json:"state,omitempty" jsonschema:"Current session state such as working, needs_input, stopped or errored."`
	Task           string          `json:"task,omitempty" jsonschema:"Short task note recorded at start."`
	Unit           string          `json:"unit,omitempty" jsonschema:"Systemd user unit name on the host."`
	Unknown        string          `json:"unknown,omitempty" jsonschema:"Network unknown-destination action (ask, deny or allow)."`
	Usage          *SessionUsage   `json:"usage,omitempty" jsonschema:"Model token usage and budget."`
	Wall           *Wall           `json:"wall,omitempty" jsonschema:"Sandbox wall metadata."`
}

// SessionItem is a nested session object embedded inside Session.Sessions when
// stopping a multi-session sandbox. Unlike top-level Session, nested objects do
// not carry "v" (cli-spec 7.2 rule 2).
type SessionItem struct {
	Address        string        `json:"address" jsonschema:"Stable session address in host/id form."`
	Agent          string        `json:"agent,omitempty" jsonschema:"Agent kind such as claude, codex or shell."`
	Alive          bool          `json:"alive" jsonschema:"Whether the session process is currently alive."`
	BoundSecrets   []string      `json:"bound_secrets,omitempty" jsonschema:"Secret names held only on the trusted egress gateway."`
	Claimed        bool          `json:"claimed,omitempty" jsonschema:"Whether state, source and reason were reported from inside the wall."`
	Cols           int           `json:"cols" jsonschema:"Terminal width in columns."`
	CopiesPending  bool          `json:"copies_pending,omitempty" jsonschema:"Whether initial laptop copies have not been sent yet."`
	CPUPercent     *float64      `json:"cpu_percent,omitempty" jsonschema:"Live CPU usage percentage from the session's cgroup."`
	CPUs           int           `json:"cpus,omitempty" jsonschema:"Configured CPU quota cap."`
	CreatedAt      *time.Time    `json:"created_at,omitempty" jsonschema:"UTC timestamp when the session was created."`
	Cwd            string        `json:"cwd,omitempty" jsonschema:"Working folder path."`
	DebugUntil     *time.Time    `json:"debug_until,omitempty" jsonschema:"UTC timestamp when session debugging turns off automatically."`
	DecoyDetail    string        `json:"decoy_detail,omitempty" jsonschema:"Detail of the triggered decoy credential tripwire."`
	DecoyUsed      bool          `json:"decoy_used,omitempty" jsonschema:"Whether a decoy credential tripwire was triggered in this session."`
	DiskMax        int64         `json:"disk_max,omitempty" jsonschema:"Session disk cap in bytes."`
	ExitCode       *int          `json:"exit_code,omitempty" jsonschema:"Exit code when the session program ended."`
	ExposedSecrets []string      `json:"exposed_secrets,omitempty" jsonschema:"Secret names exposed directly in the sandbox environment."`
	ForkOf         string        `json:"fork_of,omitempty" jsonschema:"Source session ID when this session was created by fork."`
	ForkOfName     string        `json:"fork_of_name,omitempty" jsonschema:"Source session display name at fork time."`
	FullScreen     bool          `json:"full_screen,omitempty" jsonschema:"Whether the program is using the alternate screen."`
	Held           []string      `json:"held,omitempty" jsonschema:"Destinations currently waiting for network approval."`
	Host           string        `json:"host" jsonschema:"Saved host name."`
	HostVersion    string        `json:"host_version,omitempty" jsonschema:"Host helper version running this session."`
	ID             string        `json:"id" jsonschema:"Immutable session identifier."`
	LastActivityAt *time.Time    `json:"last_activity_at,omitempty" jsonschema:"UTC timestamp of last terminal activity."`
	LastAttachedAt *time.Time    `json:"last_attached_at,omitempty" jsonschema:"UTC timestamp of last client attach."`
	LayersHash     string        `json:"layers_hash,omitempty" jsonschema:"SHA-256 hash of merged policy layers."`
	LeftOnLaptop   []string      `json:"left_on_laptop,omitempty" jsonschema:"Private laptop files skipped when mirroring the workspace."`
	Lockdown       bool          `json:"lockdown,omitempty" jsonschema:"Whether host-wide lockdown is active on this session."`
	MaxRunSeconds  int64         `json:"max_run_seconds,omitempty" jsonschema:"Maximum unattended run duration in seconds."`
	MemoryCurrent  int64         `json:"memory_current,omitempty" jsonschema:"Current memory usage in bytes."`
	MemoryMax      int64         `json:"memory_max,omitempty" jsonschema:"Configured memory cap in bytes."`
	MissingSecrets []string      `json:"missing_secrets,omitempty" jsonschema:"Requested secrets unavailable when the session started."`
	Name           string        `json:"name,omitempty" jsonschema:"Human-readable session name."`
	Notes          []string      `json:"notes,omitempty" jsonschema:"Informational notes recorded at session start."`
	OOM            bool          `json:"oom_killed,omitempty" jsonschema:"Whether the session was terminated by the memory cap."`
	PlaceReason    string        `json:"place_reason,omitempty" jsonschema:"Why automatic placement chose this host."`
	PlacedBy       string        `json:"placed_by,omitempty" jsonschema:"How the host was chosen, such as auto."`
	Ports          []int         `json:"ports,omitempty" jsonschema:"Guest ports granted for forwarding."`
	Profile        string        `json:"profile,omitempty" jsonschema:"Active policy profile name."`
	Reason         string        `json:"reason,omitempty" jsonschema:"Reason for the current state."`
	RemoveOnExit   bool          `json:"remove_on_exit,omitempty" jsonschema:"Whether the session was started with --rm."`
	Repo           string        `json:"repo,omitempty" jsonschema:"Associated repository origin."`
	RepoSections   []string      `json:"repo_sections,omitempty" jsonschema:"Matched repository policy section names."`
	Rows           int           `json:"rows" jsonschema:"Terminal height in rows."`
	SandboxOf      string        `json:"sandbox_of,omitempty" jsonschema:"Primary session ID when sharing another session's sandbox."`
	Secrets        []string      `json:"secrets,omitempty" jsonschema:"Secret names requested by this session."`
	SeedRepos      []string      `json:"seed_repos,omitempty" jsonschema:"Seeded repository names."`
	Signal         string        `json:"signal,omitempty" jsonschema:"Signal name that ended the program."`
	Since          *time.Time    `json:"since,omitempty" jsonschema:"UTC timestamp when the current state began."`
	Source         string        `json:"source,omitempty" jsonschema:"How the session state was learned (hooks, process or screen)."`
	SSHConnections int           `json:"ssh_connections,omitempty" jsonschema:"Number of open ssh-proxy editor connections."`
	SSHKeys        []string      `json:"ssh_keys,omitempty" jsonschema:"SSH key names served by the sandbox SSH agent."`
	State          string        `json:"state,omitempty" jsonschema:"Current session state such as working, needs_input, stopped or errored."`
	Task           string        `json:"task,omitempty" jsonschema:"Short task note recorded at start."`
	Unit           string        `json:"unit,omitempty" jsonschema:"Systemd user unit name on the host."`
	Unknown        string        `json:"unknown,omitempty" jsonschema:"Network unknown-destination action (ask, deny or allow)."`
	Usage          *SessionUsage `json:"usage,omitempty" jsonschema:"Model token usage and budget."`
	Wall           *Wall         `json:"wall,omitempty" jsonschema:"Sandbox wall metadata."`
}

// SessionEntry is one session row inside `ls --json`. It keeps the existing
// wire field order and timestamp encoding until the legacy form is retired.
type SessionEntry struct {
	ID             string        `json:"id" jsonschema:"Immutable session identifier."`
	Name           string        `json:"name" jsonschema:"Human-readable session name."`
	Agent          string        `json:"agent" jsonschema:"Agent kind."`
	Cwd            string        `json:"cwd" jsonschema:"Working folder path."`
	State          string        `json:"state" jsonschema:"Current session state."`
	Source         string        `json:"source,omitempty" jsonschema:"How the session state was learned."`
	Since          time.Time     `json:"since" jsonschema:"UTC timestamp when the current state began."`
	Reason         string        `json:"reason,omitempty" jsonschema:"Reason for the current state."`
	ExitCode       *int          `json:"exit_code,omitempty" jsonschema:"Exit code when the session program ended."`
	Signal         string        `json:"signal,omitempty" jsonschema:"Signal name that ended the program."`
	OOM            bool          `json:"oom_killed,omitempty" jsonschema:"Whether the session hit its memory cap."`
	CreatedAt      time.Time     `json:"created_at" jsonschema:"UTC timestamp when the session was created."`
	LastActivityAt time.Time     `json:"last_activity_at,omitempty" jsonschema:"UTC timestamp of last activity."`
	LastAttachedAt time.Time     `json:"last_attached_at,omitempty" jsonschema:"UTC timestamp of last attach."`
	Alive          bool          `json:"alive" jsonschema:"Whether the session process is alive."`
	Unit           string        `json:"unit,omitempty" jsonschema:"Systemd user unit name."`
	MemoryMax      int64         `json:"memory_max,omitempty" jsonschema:"Configured memory cap in bytes."`
	MemoryCurrent  int64         `json:"memory_current,omitempty" jsonschema:"Current memory usage in bytes."`
	CPUPercent     *float64      `json:"cpu_percent,omitempty" jsonschema:"Live CPU usage percentage from the session's cgroup."`
	CPUs           int           `json:"cpus,omitempty" jsonschema:"Configured CPU quota cap."`
	DiskMax        int64         `json:"disk_max,omitempty" jsonschema:"Configured disk cap in bytes."`
	SeedRepos      []string      `json:"seed_repos,omitempty" jsonschema:"Seeded repository names."`
	CopiesPending  bool          `json:"copies_pending,omitempty" jsonschema:"Whether copies are pending."`
	HostVersion    string        `json:"host_version" jsonschema:"Host helper version."`
	Cols           int           `json:"cols" jsonschema:"Terminal columns."`
	Rows           int           `json:"rows" jsonschema:"Terminal rows."`
	FullScreen     bool          `json:"full_screen,omitempty" jsonschema:"Whether using the alternate screen."`
	MissingSecrets []string      `json:"missing_secrets,omitempty" jsonschema:"Missing secrets at start."`
	Secrets        []string      `json:"secrets,omitempty" jsonschema:"Requested secret names."`
	BoundSecrets   []string      `json:"bound_secrets,omitempty" jsonschema:"Gateway-bound secret names."`
	ExposedSecrets []string      `json:"exposed_secrets,omitempty" jsonschema:"Exposed secret names."`
	SSHKeys        []string      `json:"ssh_keys,omitempty" jsonschema:"Served SSH key names."`
	SSHConnections int           `json:"ssh_connections,omitempty" jsonschema:"Number of open ssh-proxy editor connections."`
	DebugUntil     *time.Time    `json:"debug_until,omitempty" jsonschema:"UTC timestamp when debug ends."`
	Wall           *Wall         `json:"wall,omitempty" jsonschema:"Sandbox wall metadata."`
	LayersHash     string        `json:"layers_hash,omitempty" jsonschema:"Policy layers SHA-256."`
	Lockdown       bool          `json:"lockdown,omitempty" jsonschema:"Whether host-wide lockdown is active on this session."`
	Claimed        bool          `json:"claimed,omitempty" jsonschema:"Whether state came from inside the wall."`
	Ports          []int         `json:"ports,omitempty" jsonschema:"Granted forwarding ports."`
	Usage          *SessionUsage `json:"usage,omitempty" jsonschema:"Model token usage and budget."`
	SandboxOf      string        `json:"sandbox_of,omitempty" jsonschema:"Primary session ID when sharing a sandbox."`
	ForkOf         string        `json:"fork_of,omitempty" jsonschema:"Source session ID when created by fork."`
	ForkOfName     string        `json:"fork_of_name,omitempty" jsonschema:"Source session display name at fork time."`
	Task           string        `json:"task,omitempty" jsonschema:"Task note."`
	MaxRunSeconds  int64         `json:"max_run_seconds,omitempty" jsonschema:"Maximum unattended run duration in seconds."`
	RemoveOnExit   bool          `json:"remove_on_exit,omitempty" jsonschema:"Whether started with --rm."`
	Held           []string      `json:"held,omitempty" jsonschema:"Held network destinations."`
	Unknown        string        `json:"unknown,omitempty" jsonschema:"Network unknown-destination action."`
	Profile        string        `json:"profile,omitempty" jsonschema:"Active policy profile."`
	Repo           string        `json:"repo,omitempty" jsonschema:"Associated repository origin."`
	RepoSections   []string      `json:"repo_sections,omitempty" jsonschema:"Matched repository policy section names."`
	Notes          []string      `json:"notes,omitempty" jsonschema:"Start-time informational notes."`
	LeftOnLaptop   []string      `json:"left_on_laptop,omitempty" jsonschema:"Private laptop files skipped when mirroring the workspace."`
	PlacedBy       string        `json:"placed_by,omitempty" jsonschema:"How the host was chosen, such as auto."`
	PlaceReason    string        `json:"place_reason,omitempty" jsonschema:"Why automatic placement chose this host."`
	DecoyUsed      bool          `json:"decoy_used,omitempty" jsonschema:"Whether a decoy credential tripwire was triggered in this session."`
	DecoyDetail    string        `json:"decoy_detail,omitempty" jsonschema:"Detail of the triggered decoy credential tripwire."`
}

// HostSessions is one host's entry in the array returned by `ls --json`.
type HostSessions struct {
	V        int            `json:"v" jsonschema:"Schema version number (1)."`
	Host     string         `json:"host" jsonschema:"Saved host name."`
	Sessions []SessionEntry `json:"sessions" jsonschema:"Sessions reported by this host."`
	Error    string         `json:"error,omitempty" jsonschema:"Error message when this host did not answer."`
}

// Port is one listening TCP port reported for a session.
type Port struct {
	Port    int    `json:"port" jsonschema:"TCP port number."`
	Address string `json:"address" jsonschema:"Bound IP address."`
	PID     int    `json:"pid" jsonschema:"Listening process ID."`
	Process string `json:"process,omitempty" jsonschema:"Listening process name."`
	Claimed bool   `json:"claimed,omitempty" jsonschema:"Whether reported from inside a sandbox wall."`
	Granted bool   `json:"granted,omitempty" jsonschema:"Whether currently granted for forwarding."`
	Socket  string `json:"socket,omitempty" jsonschema:"Private host Unix socket path while granted."`
}

// PortsResult is the output of `ports --json`.
type PortsResult struct {
	V       int    `json:"v" jsonschema:"Schema version number (1)."`
	Host    string `json:"host" jsonschema:"Saved host name."`
	ID      string `json:"id" jsonschema:"Session identifier."`
	Ports   []Port `json:"ports" jsonschema:"Listening TCP ports."`
	Session string `json:"session" jsonschema:"Session name."`
}

// Event is one session or sandbox event returned by `events --json` and
// `events --follow --json`.
type Event struct {
	V        int       `json:"v" jsonschema:"Schema version number (1)."`
	Event    string    `json:"event" jsonschema:"Event kind such as state_changed, needs_input, turn_done or ended."`
	Host     string    `json:"host,omitempty" jsonschema:"Saved host name."`
	Session  string    `json:"session,omitempty" jsonschema:"Session identifier."`
	Name     string    `json:"name,omitempty" jsonschema:"Session name."`
	Agent    string    `json:"agent,omitempty" jsonschema:"Agent kind."`
	Time     time.Time `json:"time" jsonschema:"UTC timestamp of the event."`
	State    string    `json:"state,omitempty" jsonschema:"New session state."`
	Prev     string    `json:"prev,omitempty" jsonschema:"Previous session state."`
	Reason   string    `json:"reason,omitempty" jsonschema:"Reason code or summary."`
	Detail   string    `json:"detail,omitempty" jsonschema:"Extra event detail."`
	ExitCode *int      `json:"exit_code,omitempty" jsonschema:"Program exit code."`
	Signal   string    `json:"signal,omitempty" jsonschema:"Terminating signal name."`
	OOM      bool      `json:"oom,omitempty" jsonschema:"True when the memory cap stopped the process."`
	TurnMS   int64     `json:"turn_ms,omitempty" jsonschema:"Completed agent turn duration in milliseconds."`
	Target   string    `json:"target,omitempty" jsonschema:"Network or door target."`
}

// PruneSession describes one stopped session evaluated by `prune`.
type PruneSession struct {
	ID              string     `json:"id" jsonschema:"Session identifier."`
	Name            string     `json:"name" jsonschema:"Session name."`
	Agent           string     `json:"agent,omitempty" jsonschema:"Agent kind."`
	State           string     `json:"state" jsonschema:"Session state."`
	StoppedAt       *time.Time `json:"stopped_at,omitempty" jsonschema:"UTC timestamp when the session stopped."`
	UnpulledCommits int        `json:"unpulled_commits,omitempty" jsonschema:"Number of commits not yet pulled."`
	Action          string     `json:"action" jsonschema:"Prune outcome: removed, would_remove, kept or error."`
	Reason          string     `json:"reason,omitempty" jsonschema:"Reason a session was kept."`
	Error           string     `json:"error,omitempty" jsonschema:"Error removing the session."`
}

// PruneHostResult is one host's entry in the array returned by `prune --json`.
type PruneHostResult struct {
	V             int            `json:"v" jsonschema:"Schema version number (1)."`
	Host          string         `json:"host" jsonschema:"Saved host name."`
	DryRun        bool           `json:"dry_run,omitempty" jsonschema:"Whether prune ran in preview mode."`
	Sessions      []PruneSession `json:"sessions" jsonschema:"Evaluated stopped sessions."`
	RemovedImages []string       `json:"removed_images,omitempty" jsonschema:"Digests of unused images removed."`
	Error         string         `json:"error,omitempty" jsonschema:"Error reaching or pruning this host."`
}

// ForkFailure describes one child that failed to start during `fork --count`.
type ForkFailure struct {
	Index int    `json:"index" jsonschema:"One-based child index that failed."`
	Name  string `json:"name,omitempty" jsonschema:"Child session name."`
	Error Error  `json:"error" jsonschema:"Structured error explaining why this child failed."`
}

// ForkResult is the output of `fork --detach --json` and `fork --count --json`.
type ForkResult struct {
	V        int           `json:"v" jsonschema:"Schema version number (1)."`
	Host     string        `json:"host" jsonschema:"Saved host name."`
	Parent   string        `json:"parent" jsonschema:"Source session identifier."`
	Children []SessionItem `json:"children" jsonschema:"Started child sessions."`
	Failures []ForkFailure `json:"failures" jsonschema:"Per-child start failures."`
}

// Checkpoint describes one stored microvm disk checkpoint returned by `rewind --list --json`.
type Checkpoint struct {
	Index     int               `json:"index" jsonschema:"One-based checkpoint index, newest first."`
	Name      string            `json:"name" jsonschema:"Immutable UTC checkpoint stamp."`
	CreatedAt time.Time         `json:"created_at" jsonschema:"UTC timestamp when the checkpoint was taken."`
	TurnNS    int64             `json:"turn_ns,omitempty" jsonschema:"Claimed turn duration in nanoseconds."`
	Refs      map[string]string `json:"refs,omitempty" jsonschema:"Claimed git branch heads at checkpoint time."`
}

// RewindList is the output of `rewind --list --json` (cli-spec 7.2).
type RewindList struct {
	V           int               `json:"v" jsonschema:"Schema version number (1)."`
	Host        string            `json:"host" jsonschema:"Saved host name."`
	ID          string            `json:"id" jsonschema:"Session identifier."`
	Checkpoints []Checkpoint      `json:"checkpoints" jsonschema:"Stored disk checkpoints ordered newest first."`
	CurrentRefs map[string]string `json:"current_refs,omitempty" jsonschema:"Latest claimed git branch heads."`
}

// RewindResult is the output of `rewind <host>/<session> <n> -y --json` (cli-spec 7.2).
type RewindResult struct {
	V          int         `json:"v" jsonschema:"Schema version number (1)."`
	Host       string      `json:"host" jsonschema:"Saved host name."`
	ID         string      `json:"id" jsonschema:"Session identifier."`
	Checkpoint string      `json:"checkpoint" jsonschema:"Immutable checkpoint name selected before confirmation."`
	Session    SessionItem `json:"session" jsonschema:"Restarted session state after rewind."`
}
