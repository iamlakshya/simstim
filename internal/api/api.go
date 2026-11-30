// Package api holds the types the client and the host helper exchange.
// It has no dependencies, so the client stays small and portable.
package api

import "time"

// Session states.
const (
	StateStarting   = "starting"
	StateWorking    = "working"
	StateIdle       = "idle"
	StateNeedsInput = "needs_input"
	StateExited     = "exited"
	StateErrored    = "errored"
	StateLost       = "lost"    // the holder is gone, for example after a reboot
	StateStopped    = "stopped" // stopped by request; kept state stays for resume or restore
)

// IsEndedState reports whether state is a terminal session state where the
// agent is no longer running (even when its holder or supervisor stays open
// for screen inspection or resume). Callers that also have the status source
// should use StatusEnded so live OSC 7501 and OSC 133 errors stay running.
func IsEndedState(state string) bool {
	switch state {
	case StateExited, StateErrored, StateLost, StateStopped:
		return true
	default:
		return false
	}
}

// ReasonChildOOM is a session's reason after the memory cap stopped a
// process that the agent started, not the agent itself. The client reads
// it to tell that kill from how the agent ended.
const ReasonChildOOM = "a process in this session ran out of memory and was stopped"

// NewArgs describes a session to start.
type NewArgs struct {
	Name  string   `json:"name,omitempty"`
	Agent string   `json:"agent,omitempty"`
	Argv  []string `json:"argv,omitempty"`
	// AgentArgs holds extra arguments appended to the chosen agent's launch
	// command while keeping its hooks and inline settings (decision 0061).
	AgentArgs []string `json:"agent_args,omitempty"`
	// Continue starts the chosen agent with its table Continue command instead
	// of Launch so it resumes a carried local conversation (decision 0067).
	Continue bool   `json:"continue,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
	// MakeFolder makes Cwd, and any missing folders above it, when Cwd does
	// not exist and is a full path. Without it, a missing Cwd is a
	// CodeNoFolder error. A helper that can do it offers the feature "mkdir".
	MakeFolder         bool   `json:"make_folder,omitempty"`
	Cols               int    `json:"cols,omitempty"`
	Rows               int    `json:"rows,omitempty"`
	Term               string `json:"term,omitempty"`
	ColorTerm          string `json:"colorterm,omitempty"`
	TermProgram        string `json:"term_program,omitempty"`
	TermProgramVersion string `json:"term_program_version,omitempty"`
	// MemoryMax caps the session's memory, in bytes. 0 asks for the host's
	// default. A helper refuses less than MinMemoryMax, and lowers more than
	// its limit for all sessions together to that limit (decision 0024).
	MemoryMax int64 `json:"memory_max,omitempty"`
	// CPUs caps the session's CPU quota through systemd (100% per CPU).
	// 0 asks for the default (unbounded on unwalled sessions; agent table or
	// 2 CPUs on walled sessions, spec 17.1).
	CPUs int `json:"cpus,omitempty"`
	// DiskMax is the session disk cap in bytes: a hard sparse ext4 cap on
	// microvm sandboxes, and a soft directory cap on process walls (spec 17.1).
	// 0 uses the host default (10 GiB on walled sessions).
	DiskMax int64 `json:"disk_max,omitempty"`
	// Checkpoints sets how many reflinked disk checkpoints a microvm sandbox
	// keeps (0 turns checkpoints off; nil uses DefaultCheckpoints = 10, spec 21.2).
	Checkpoints *int `json:"checkpoints,omitempty"`
	// IdleStop sets how long a walled session may stay idle (no client attached
	// and no agent work) before its supervisor stops it. Empty or "never"
	// leaves idle stop off (spec 6.6, question 9).
	IdleStop string `json:"idle_stop,omitempty"`
	// Env holds non-secret environment variables from config layers, --env-file
	// and --env (spec 17.2). Identity variables always win over Env.
	Env map[string]string `json:"env,omitempty"`
	// HostName is the client's saved name for this host, used for the host
	// identity environment variable (spec 17.2).
	HostName string `json:"host_name,omitempty"`
	// CopyIn records the laptop-to-session copy specs so a boot-time restore
	// marks the session as needing copies on the next attach (spec 17.3).
	CopyIn []CopyInSpec `json:"copy_in,omitempty"`
	// DeferStart creates the session folder, manifest and staging directory
	// without launching the holder or supervisor yet, so the client can upload
	// copy-in files and seed bundles over SFTP before calling session.start.
	DeferStart bool `json:"defer_start,omitempty"`
	// SeedWorkspace tells the host to place seeded repositories under the
	// session's own work directory instead of requiring a pre-existing host Cwd.
	SeedWorkspace bool `json:"seed_workspace,omitempty"`
	// Worktree gives the session its own git worktree and branch, from Base (default HEAD).
	Worktree bool   `json:"worktree,omitempty"`
	Base     string `json:"base,omitempty"`
	// Inline starts the agent in its inline mode, when it has one.
	Inline bool `json:"inline,omitempty"`
	// Secrets carry secret values for this start; the host never writes them
	// down (host/secrets.go). In a walled session, bound secrets stay in the
	// egress process's memory and only explicitly exposed secrets enter the
	// sandbox environment.
	Secrets map[string]Secret `json:"secrets,omitempty"`
	// SecretBinds carries destination-binding metadata (hosts, header, format)
	// from [secrets.NAME] tables in config.toml. It never holds secret values.
	SecretBinds map[string]SecretBind `json:"secret_binds,omitempty"`
	// ExposedSecrets names secrets explicitly allowed into a walled session's
	// environment (--expose NAME).
	ExposedSecrets []string `json:"exposed_secrets,omitempty"`
	// SSHKeys names secrets in Secrets with kind = "ssh-key" that the
	// supervisor serves through the sandbox's own SSH agent (spec 7.9).
	// Key values never enter the sandbox or manifest.
	SSHKeys []string `json:"ssh_keys,omitempty"`
	// Setup says whether the repository's setup script runs: SetupRun,
	// SetupSkip, or "" to follow the user's answers for this host by
	// repository (host/setup.go).
	Setup string `json:"setup,omitempty"`
	// SetupTrust holds the user's refusals, as false: those repositories'
	// scripts do not run. An older client also sends true for a yes, which
	// a helper now ignores.
	SetupTrust map[string]bool `json:"setup_trust,omitempty"`
	// SetupHashes holds, by repository, the setup hash that the user
	// trusted. The scripts run only while their content has that hash.
	SetupHashes map[string]string `json:"setup_hashes,omitempty"`
	// Wall names the isolation wall for this session: "", "none", or a driver
	// such as "process", "gvisor", or "plain" (the test-only supervisor driver).
	Wall string `json:"wall,omitempty"`
	// Downgrade records that the user confirmed starting below the host's
	// wall floor (or at level "none").
	Downgrade bool `json:"downgrade,omitempty"`
	// WallFloor is the host's wall floor when the session started, carried from
	// the client so the manifest and alerts can record it.
	WallFloor string `json:"wall_floor,omitempty"`
	// DowngradedFrom is the floor level this session was downgraded from
	// (such as "process" or "gvisor"), empty when not downgraded.
	DowngradedFrom string `json:"downgraded_from,omitempty"`
	// PackageManagers picks the guest package manager guard level ("guarded",
	// "strict", or "off") for walled sessions (isolation spec 7.10).
	PackageManagers string `json:"package_managers,omitempty"`
	// MinReleaseAge sets the minimum package release age ("0d" to "365d") for
	// walled sessions (isolation spec 7.10).
	MinReleaseAge string `json:"min_release_age,omitempty"`
	// ModelBudget caps total model tokens for a walled session (0 = no limit,
	// isolation spec 17.8).
	ModelBudget int64 `json:"model_budget,omitempty"`
	// UploadBudget caps bytes uploaded per host per hour from a walled session
	// (empty = 16M, "0" = no limit, isolation spec 7.2).
	UploadBudget string `json:"upload_budget,omitempty"`
	// SandboxEnv sets extra environment variables for walled sessions; any
	// name here overrides values written by guest init.
	SandboxEnv map[string]string `json:"sandbox_env,omitempty"`
	// KeepCaches controls whether package-manager and build caches stay across
	// restarts of this walled session, inside this sandbox only (spec 17.5).
	// Nil uses the default (true).
	KeepCaches *bool `json:"keep_caches,omitempty"`
	// Decoys controls whether decoy credential files and egress tripwires are
	// armed for this walled session (nil defaults to true, spec 21.7).
	Decoys *bool `json:"decoys,omitempty"`
	// Caches adds relative cache paths under /home/agent, or drops one from
	// the built-in list with a leading "!" (spec 17.5).
	Caches []string `json:"caches,omitempty"`
	// Image, ImageDigest and ImageRootHash pin the session's OCI or saved
	// image from images.lock (decision 0061, isolation spec 21.3).
	Image         string `json:"image,omitempty"`
	ImageDigest   string `json:"image_digest,omitempty"`
	ImageRootHash string `json:"image_root_hash,omitempty"`
	// KeepSystem keeps microvm root filesystem changes on the session disk
	// across stop and start (--keep-system / sandbox.system = "keep").
	KeepSystem bool `json:"keep_system,omitempty"`
	// Docker enables Docker inside a microvm sandbox (--docker /
	// sandbox.docker, isolation spec 7.5). Refused on other walls with
	// docker_wall.
	Docker bool `json:"docker,omitempty"`
	// Sudo enables passwordless sudo for user agent inside a microvm sandbox
	// (sandbox.sudo, isolation spec 17.10). Refused on other walls with
	// sudo_wall.
	Sudo bool `json:"sudo,omitempty"`
	// In names an existing session whose sandbox this session joins (spec 6.11).
	In string `json:"in,omitempty"`
	// Task is a short one-line description of the work for the session row.
	Task string `json:"task,omitempty"`
	// Keep lists relative files under /home/agent to keep across sandbox
	// restarts, such as ".bash_history" (spec 6.11). Shell startup and hook
	// files are refused with keep_refused.
	Keep []string `json:"keep,omitempty"`
	// Shell overrides the login shell started by `shell` inside a sandbox.
	Shell string `json:"shell,omitempty"`
	// MaxRunSeconds stops a walled session this many seconds after its start,
	// keeping its work and raising sandbox_stopped with reason "max_run"
	// (0 = no limit, spec 17.6).
	MaxRunSeconds int64 `json:"max_run_seconds,omitempty"`
	// RemoveOnExit marks a throwaway session created with `new --rm` so it is
	// removed when its program exits unless it has unpulled commits (spec 17.6).
	RemoveOnExit bool `json:"remove_on_exit,omitempty"`
	// RemoveWaitAttach defers host-side auto-removal on exit until at least one
	// client has attached and detached, preventing a fast-exiting command from
	// racing interactive `new --rm` before its initial attach connects.
	RemoveWaitAttach bool `json:"remove_wait_attach,omitempty"`
	// Preset overrides the session's built-in network preset ("locked",
	// "balanced" or "open") for walled sessions.
	Preset string `json:"preset,omitempty"`
	// NetworkLAN controls whether the open preset allows private LAN ranges
	// (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7). Nil defaults to true.
	NetworkLAN *bool `json:"network_lan,omitempty"`
	// Profile records the config profile name active for this session.
	Profile string `json:"profile,omitempty"`
	// Repo records the repository key associated with this session.
	Repo string `json:"repo,omitempty"`
	// NetworkUnknown sets the unknown-host action ("ask", "deny" or "allow").
	NetworkUnknown string `json:"network_unknown,omitempty"`
	// NetworkHold sets how long explicit flows wait under unknown="ask".
	NetworkHold string `json:"network_hold,omitempty"`
	// NetworkAskOpen sets how long a held request stays open for retry.
	NetworkAskOpen string `json:"network_ask_open,omitempty"`
	// NetworkAllow adds initial allow rules for this session (such as
	// "github.com:22" for SSH over the egress proxy).
	NetworkAllow []string `json:"network_allow,omitempty"`
	// NetworkDeny adds initial deny rules for this session.
	NetworkDeny []string `json:"network_deny,omitempty"`
	// NetworkPush adds initial git push door grants ("host/owner/repo") for
	// this session (isolation spec 7.2).
	NetworkPush []string `json:"network_push,omitempty"`
	// NetworkModelTools enables named model API server tools per host or
	// provider for this session (isolation spec 7.2).
	NetworkModelTools map[string][]string `json:"network_model_tools,omitempty"`
	// RuntimeAssets carries the client's expected runtime digests (SHA-256,
	// fs-verity digest and byte size) so the microvm supervisor checks the VMM
	// and guest kernel against the client's release manifest (spec 20.5).
	RuntimeAssets []RuntimeAsset `json:"runtime_assets,omitempty"`
	// GuestHome, WorkspaceGuest and GuestCwd mirror laptop paths into a walled
	// session (decision 0061). Empty GuestHome defaults to /home/agent.
	GuestHome      string `json:"guest_home,omitempty"`
	WorkspaceGuest string `json:"workspace_guest,omitempty"`
	GuestCwd       string `json:"guest_cwd,omitempty"`
	// GitUserName and GitUserEmail mirror laptop git identity into ~/.gitconfig.
	GitUserName  string `json:"git_user_name,omitempty"`
	GitUserEmail string `json:"git_user_email,omitempty"`
	// GrantAnswers holds yes/no answers to proposed grants in a repository's
	// .<name>/sandbox.toml, bound to GrantHash (spec 8.5, 10.6).
	GrantAnswers map[string]bool `json:"grant_answers,omitempty"`
	// GrantHash is the hex SHA-256 of the repository file that GrantAnswers
	// answer; the host applies them only on an exact hash match (spec 8.5).
	GrantHash string `json:"grant_hash,omitempty"`
	// GrantTrust holds remembered per-repository grant answers for this host
	// keyed by host repository path, consulted when GrantHash is empty.
	GrantTrust map[string]GrantRecord `json:"grant_trust,omitempty"`
	// Layers carries the ordered policy layer stack for walled sessions
	// (isolation spec 8.2, 10.7).
	Layers []Layer `json:"layers,omitempty"`
	// RepoSections names the [repos."<origin>"] sections matched at session start.
	RepoSections []string `json:"repo_sections,omitempty"`
	// RepoSandboxFile carries .<name>/sandbox.toml read from the seeded or
	// mirrored folder root on the laptop (spec 8.5, decision 0061).
	RepoSandboxFile *RepoSandboxFile `json:"repo_sandbox_file,omitempty"`
	// Classifier holds the [classifier] configuration used when
	// NetworkUnknown is "classify" (isolation spec 7.8 and 8.3).
	Classifier *ClassifierConfig `json:"classifier,omitempty"`
	// RepoSetup carries the SHA-256 metadata of .<name>/setup, resume and stop
	// read from a seeded or mirrored folder root on the laptop (decision 0067).
	RepoSetup *RepoSetupScripts `json:"repo_setup,omitempty"`
	// Need, PlacedBy and PlaceReason record placement inputs and provenance (spec 14.10.5).
	Need        *Need  `json:"need,omitempty"`
	PlacedBy    string `json:"placed_by,omitempty"`
	PlaceReason string `json:"place_reason,omitempty"`
}

// SessionInfo is one row of the session list.
type SessionInfo struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Agent          string    `json:"agent"`
	Cwd            string    `json:"cwd"`
	State          string    `json:"state"`
	Source         string    `json:"source,omitempty"` // what the state was learnt from
	Since          time.Time `json:"since"`
	Reason         string    `json:"reason,omitempty"`
	ExitCode       *int      `json:"exit_code,omitempty"`
	Signal         string    `json:"signal,omitempty"`
	OOM            bool      `json:"oom_killed,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	LastActivityAt time.Time `json:"last_activity_at,omitempty"`
	LastAttachedAt time.Time `json:"last_attached_at,omitempty"`
	Alive          bool      `json:"alive"`
	Unit           string    `json:"unit,omitempty"`
	MemoryMax      int64     `json:"memory_max,omitempty"`
	MemoryCurrent  int64     `json:"memory_current,omitempty"`
	CPUPercent     *float64  `json:"cpu_percent,omitempty"`
	CPUs           int       `json:"cpus,omitempty"`
	DiskMax        int64     `json:"disk_max,omitempty"`
	SeedRepos      []string  `json:"seed_repos,omitempty"`
	CopiesPending  bool      `json:"copies_pending,omitempty"`
	HostVersion    string    `json:"host_version"`
	Cols           int       `json:"cols"`
	Rows           int       `json:"rows"`
	// FullScreen is true while the program draws on the alternate screen,
	// so the terminal keeps no scrollback of it.
	FullScreen bool `json:"full_screen,omitempty"`
	// MissingSecrets names the secrets the session asked for but started
	// without, for example after a host restart.
	MissingSecrets []string `json:"missing_secrets,omitempty"`
	// Secrets names the secrets the session asked for at its start, never
	// their values. A resume fetches them again.
	Secrets []string `json:"secrets,omitempty"`
	// BoundSecrets names the secrets held only on the trusted egress gateway
	// for a walled session (never inside the sandbox).
	BoundSecrets []string `json:"bound_secrets,omitempty"`
	// ExposedSecrets names the secrets explicitly placed in a walled session's
	// environment (--expose).
	ExposedSecrets []string `json:"exposed_secrets,omitempty"`
	// SSHKeys names the SSH keys served by the sandbox's own SSH agent (spec 7.9).
	SSHKeys []string `json:"ssh_keys,omitempty"`
	// DebugUntil is when the session's debug stops by itself, while
	// `debug start` has it on.
	DebugUntil *time.Time `json:"debug_until,omitempty"`
	// Wall describes the sandbox wall of a walled session, or nil for an
	// unwalled session.
	Wall *WallInfo `json:"wall,omitempty"`
	// LayersHash is the SHA-256 of the session's config layers (spec 8.8).
	LayersHash string `json:"layers_hash,omitempty"`
	// Lockdown is true while the session carries an active lockdown layer (spec 8.8).
	Lockdown bool `json:"lockdown,omitempty"`
	// RepoSections lists the [repos."<origin>"] sections matched for this session.
	RepoSections []string `json:"repo_sections,omitempty"`
	// Claimed is true when State, Source and Reason come from the guest
	// inside the wall rather than from the trusted side.
	Claimed bool `json:"claimed,omitempty"`
	// Ports lists the guest ports currently granted for forwarding on a walled
	// session (spec 7.4).
	Ports []int `json:"ports,omitempty"`
	// Usage holds the session's cumulative model token usage and configured
	// budget (isolation spec 17.8).
	Usage *SessionUsage `json:"usage,omitempty"`
	// SandboxOf names the first session of this session's sandbox when this
	// session runs inside another session's sandbox (spec 6.11).
	SandboxOf string `json:"sandbox_of,omitempty"`
	// ForkOf is the source session ID when this session was created by fork (spec 6.5).
	ForkOf string `json:"fork_of,omitempty"`
	// ForkOfName is the source session's display name at fork time (spec 6.5).
	ForkOfName string `json:"fork_of_name,omitempty"`
	// Task is the short task description given at session start, if any.
	Task string `json:"task,omitempty"`
	// MaxRunSeconds is the sandbox.max_run cap in seconds when set (spec 17.6).
	MaxRunSeconds int64 `json:"max_run_seconds,omitempty"`
	// RemoveOnExit reports whether the session was started with `new --rm`.
	RemoveOnExit bool `json:"remove_on_exit,omitempty"`
	// Held lists destinations ("host:port") currently waiting for an approval
	// answer on a walled session (spec 7.2 and 10.6).
	Held []string `json:"held,omitempty"`
	// Unknown reports the session's network unknown-site action when set
	// (such as "ask", "deny" or "allow", spec 10.6).
	Unknown string `json:"unknown,omitempty"`
	// Profile reports the config profile name active on this session, if any.
	Profile string `json:"profile,omitempty"`
	// Repo reports the repository key associated with this session, if any.
	Repo string `json:"repo,omitempty"`
	// Notes holds informational notes from starting the session, such as
	// ignored loosening settings in a repository's .<name>/sandbox.toml.
	Notes []string `json:"notes,omitempty"`
	// LeftOnLaptop lists relative private paths skipped while mirroring a
	// laptop folder into this session (decision 0067).
	LeftOnLaptop []string `json:"left_on_laptop,omitempty"`
	// PlacedBy and PlaceReason record how placement chose this host (spec 14.10.5).
	PlacedBy    string `json:"placed_by,omitempty"`
	PlaceReason string `json:"place_reason,omitempty"`
	DecoyUsed   bool   `json:"decoy_used,omitempty"`
	DecoyDetail string `json:"decoy_detail,omitempty"`
}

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
}

// StopArgs asks a host to stop a session and keep its state on disk for a
// later resume or restore: the "stop" request. A helper that can do it
// offers the feature "stop".
type StopArgs struct {
	ID string `json:"id"`
}

// StopResult is what a stop did: the session's updated row, whether the
// session was already stopped, and every session stopped when stopping a
// multi-session sandbox (spec 6.11).
type StopResult struct {
	Session        SessionInfo   `json:"session"`
	AlreadyStopped bool          `json:"already_stopped,omitempty"`
	Sessions       []SessionInfo `json:"sessions,omitempty"`
}

// Check is one line of the host doctor.
type Check struct {
	ID     string `json:"id,omitempty"`
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix,omitempty"`
}

// HostInfo describes the host.
type HostInfo struct {
	Hostname  string            `json:"hostname"`
	OS        string            `json:"os"`
	Arch      string            `json:"arch"`
	Kernel    string            `json:"kernel,omitempty"`
	Distro    string            `json:"distro,omitempty"`
	CPUs      int               `json:"cpus"`
	MemTotal  int64             `json:"mem_total"`
	DiskFree  int64             `json:"disk_free"`
	Version   string            `json:"version"`
	User      string            `json:"user"`
	Route     string            `json:"route,omitempty"` // SSH route from `ssh -G` (spec 14.13)
	Agents    map[string]string `json:"agents"`
	Checks    []Check           `json:"checks"`
	MemoryMax int64             `json:"memory_max"`
	// AgentVersions is each agent's version by kind, as its `--version`
	// says. An agent that gives none is missing, and so is the shell. An
	// older helper sends no versions.
	AgentVersions map[string]string `json:"agent_versions,omitempty"`
	// AgentChecks come from a request of their own ("agents.check"), which
	// is slower: the client adds them for `host doctor`.
	AgentChecks []AgentCheck `json:"agent_checks,omitempty"`
	// Walls holds each wall driver's probe on this host (isolation spec 10.6).
	Walls []WallProbe `json:"walls,omitempty"`
	// Sandbox holds the full sandbox probe, added by `host doctor --json`
	// (isolation spec 14.3).
	Sandbox *CapProbe `json:"sandbox,omitempty"`
	// KernelBugs holds host kernel advisory check results from the embedded
	// list of known local root bugs (isolation spec 20.11).
	KernelBugs []KernelBugResult `json:"kernel_bugs,omitempty"`
	// HostTime is the host's UTC clock when the report was generated, used by
	// the client to detect clock skew (isolation spec 14.11.1).
	HostTime time.Time `json:"host_time,omitempty"`
	// Drain reports the host's active drain mark when draining
	// (isolation spec 14.11.3).
	Drain *DrainResult `json:"drain,omitempty"`
	// Health holds the host's structured health items (isolation spec 14.11.1).
	Health []Health `json:"health,omitempty"`
}

// SetupArgs asks the host to prepare itself.
type SetupArgs struct {
	Linger   bool              `json:"linger"`
	Terminfo map[string]string `json:"terminfo,omitempty"`
}

// SetupResult reports what setup did.
type SetupResult struct {
	Steps []Check `json:"steps"`
}

// DeleteResult says what deleting a session did.
type DeleteResult struct {
	Deleted  bool   `json:"deleted"`
	Worktree string `json:"worktree,omitempty"`
	// WorktreeCode and WorktreeHint come with a Worktree note when an error
	// kept the worktree, such as git_scope: the error's code, and what to
	// try. An older helper sends neither.
	WorktreeCode string `json:"worktree_code,omitempty"`
	WorktreeHint string `json:"worktree_hint,omitempty"`
	// Sessions lists every session removed when deleting the primary session
	// of a multi-session sandbox (spec 6.11).
	Sessions []SessionInfo `json:"sessions,omitempty"`
}
