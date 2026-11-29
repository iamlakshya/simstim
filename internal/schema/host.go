package schema

import "time"

// Check is one diagnostic check line from `doctor` or `host doctor`.
type Check struct {
	ID     string `json:"id,omitempty" jsonschema:"Stable check identifier."`
	Name   string `json:"name" jsonschema:"Short check name."`
	OK     bool   `json:"ok" jsonschema:"Whether the check passed."`
	Detail string `json:"detail,omitempty" jsonschema:"Diagnostic detail."`
	Fix    string `json:"fix,omitempty" jsonschema:"Suggested command or step to resolve a failure."`
}

// Fix is one repairable issue reported by `doctor` or `host doctor`.
type Fix struct {
	ID      string   `json:"id" jsonschema:"Stable fix identifier."`
	Problem string   `json:"problem" jsonschema:"Description of the problem found."`
	Action  string   `json:"action" jsonschema:"What applying the fix does."`
	Command string   `json:"command,omitempty" jsonschema:"Command run by the fix or printed for manual execution."`
	Manual  bool     `json:"manual,omitempty" jsonschema:"Whether the user must run the command manually."`
	Done    bool     `json:"done,omitempty" jsonschema:"Whether the fix succeeded."`
	Error   string   `json:"error,omitempty" jsonschema:"Failure message when applying the fix failed."`
	Changed []string `json:"changed,omitempty" jsonschema:"Individual changes completed by the fix."`
}

// DoctorResult is the output of `doctor --json`.
type DoctorResult struct {
	V      int     `json:"v" jsonschema:"Schema version number (1)."`
	Checks []Check `json:"checks" jsonschema:"Diagnostic check results."`
	Fixes  []Fix   `json:"fixes" jsonschema:"Available or applied local fixes."`
}

// AgentCheck describes one agent's installation and login state on a host.
type AgentCheck struct {
	Kind      string `json:"kind" jsonschema:"Agent kind."`
	Title     string `json:"title" jsonschema:"Display title."`
	Support   string `json:"support" jsonschema:"Support level: first-class, supported or best-effort."`
	Installed bool   `json:"installed" jsonschema:"Whether the agent binary was found."`
	Path      string `json:"path,omitempty" jsonschema:"Resolved binary path."`
	OnPath    bool   `json:"on_path" jsonschema:"Whether a login shell finds the binary on PATH."`
	Login     string `json:"login" jsonschema:"Login state: yes, no or unknown."`
	LoginHow  string `json:"login_how,omitempty" jsonschema:"How login status was detected."`
}

// WallProbe is one wall driver's capability probe result on a host.
type WallProbe struct {
	Driver  string            `json:"driver" jsonschema:"Wall driver name."`
	Level   string            `json:"level" jsonschema:"Wall isolation level."`
	OK      bool              `json:"ok" jsonschema:"Whether this wall driver can run now."`
	Reason  string            `json:"reason,omitempty" jsonschema:"Why the driver is unavailable."`
	Fix     string            `json:"fix,omitempty" jsonschema:"Next step to enable this driver."`
	Version string            `json:"version,omitempty" jsonschema:"Detected driver or runtime version."`
	Facts   map[string]string `json:"facts,omitempty" jsonschema:"Additional driver probe facts."`
}

// KVMProbe describes /dev/kvm availability on a host.
type KVMProbe struct {
	Present        bool   `json:"present" jsonschema:"Whether /dev/kvm exists."`
	Usable         bool   `json:"usable" jsonschema:"Whether the current user can open /dev/kvm."`
	Mode           string `json:"mode,omitempty" jsonschema:"File mode of /dev/kvm."`
	Group          string `json:"group,omitempty" jsonschema:"Owning group of /dev/kvm."`
	ACLUser        bool   `json:"acl_user,omitempty" jsonschema:"Whether a per-user ACL grants access."`
	InGroup        bool   `json:"in_group,omitempty" jsonschema:"Whether the user belongs to the KVM group in the user database."`
	InGroupNow     bool   `json:"in_group_now,omitempty" jsonschema:"Whether the current process holds the KVM supplementary group."`
	InGroupManager bool   `json:"in_group_manager,omitempty" jsonschema:"Whether the systemd user manager holds the KVM group."`
}

// NitroProbe describes /dev/nitro_enclaves availability on a host.
type NitroProbe struct {
	Present bool             `json:"present" jsonschema:"Whether /dev/nitro_enclaves exists."`
	Usable  bool             `json:"usable" jsonschema:"Whether the current user can open /dev/nitro_enclaves."`
	ACLUser bool             `json:"acl_user,omitempty" jsonschema:"Whether a per-user ACL grants access."`
	Pools   map[string]int64 `json:"pools,omitempty" jsonschema:"Configured Nitro allocator pools."`
}

// SandboxProbe is the host sandbox capability probe returned by host doctor and
// host show.
type SandboxProbe struct {
	OS               string      `json:"os" jsonschema:"Host operating system."`
	Arch             string      `json:"arch" jsonschema:"Host CPU architecture."`
	Kernel           string      `json:"kernel" jsonschema:"Host kernel release string."`
	Distro           string      `json:"distro" jsonschema:"Host Linux distribution."`
	User             string      `json:"user" jsonschema:"Remote account name."`
	UID              int         `json:"uid" jsonschema:"Remote account numeric UID."`
	Systemd          int         `json:"systemd" jsonschema:"Systemd major version, or 0 if absent."`
	UserManager      bool        `json:"user_manager" jsonschema:"Whether a systemd user manager is reachable."`
	Linger           bool        `json:"linger" jsonschema:"Whether systemd user sessions persist after logout."`
	CgroupV2         bool        `json:"cgroup_v2" jsonschema:"Whether cgroup v2 is active."`
	Delegated        []string    `json:"delegated,omitempty" jsonschema:"Delegated cgroup v2 controllers."`
	KVM              KVMProbe    `json:"kvm" jsonschema:"KVM probe results."`
	CPUVirt          string      `json:"cpu_virt,omitempty" jsonschema:"Detected CPU virtualisation feature."`
	Virt             string      `json:"virt,omitempty" jsonschema:"Detected hypervisor or container environment."`
	Nitro            *NitroProbe `json:"nitro,omitempty" jsonschema:"Nitro Enclaves probe results."`
	Bwrap            bool        `json:"bwrap" jsonschema:"Whether bubblewrap is installed."`
	BwrapPath        string      `json:"bwrap_path,omitempty" jsonschema:"Resolved bubblewrap path."`
	BwrapVersion     string      `json:"bwrap_version,omitempty" jsonschema:"Detected bubblewrap version."`
	BwrapAppArmor    string      `json:"bwrap_apparmor,omitempty" jsonschema:"AppArmor status for bubblewrap."`
	LandlockABI      int         `json:"landlock_abi" jsonschema:"Highest supported Landlock ABI version."`
	Seccomp          bool        `json:"seccomp" jsonschema:"Whether seccomp filtering is supported."`
	UserNS           bool        `json:"userns" jsonschema:"Whether unprivileged user namespaces work."`
	UserNSRestricted bool        `json:"apparmor_userns" jsonschema:"Whether AppArmor restricts unprivileged user namespaces."`
	IOURingDisabled  int         `json:"io_uring_disabled" jsonschema:"Value of kernel.io_uring_disabled sysctl."`
	VsockBlocked     bool        `json:"vsock_blocked" jsonschema:"Whether AF_VSOCK is blocked."`
	Subuid           bool        `json:"subuid" jsonschema:"Whether subordinate UIDs are configured."`
	HasSetfacl       bool        `json:"has_setfacl" jsonschema:"Whether setfacl is installed."`
	HasNewuidmap     bool        `json:"has_newuidmap" jsonschema:"Whether newuidmap is installed."`
	Sudo             bool        `json:"sudo" jsonschema:"Whether sudo is installed."`
	SudoPasswordless bool        `json:"sudo_passwordless" jsonschema:"Whether passwordless sudo is available."`
	DiskFree         int64       `json:"disk_free" jsonschema:"Free bytes on the state filesystem."`
	DiskFS           string      `json:"disk_fs,omitempty" jsonschema:"Filesystem type of the state directory."`
	Reflink          bool        `json:"reflink" jsonschema:"Whether copy-on-write reflinks are supported."`
	MemTotal         int64       `json:"mem_total" jsonschema:"Total host memory in bytes."`
	MemForSessions   int64       `json:"mem_for_sessions" jsonschema:"Memory budget available for sessions in bytes."`
	RootSteps        []string    `json:"root_steps,omitempty" jsonschema:"Optional privileged setup steps that unlock stronger walls."`
	Runtimes         []string    `json:"runtimes,omitempty" jsonschema:"Installed runtime labels."`
	ReleaseReachable *bool       `json:"release_reachable,omitempty" jsonschema:"Whether the host can reach release downloads directly."`
	Started          int         `json:"started" jsonschema:"Number of active sessions during probe."`
	Walls            []WallProbe `json:"walls" jsonschema:"Per-driver wall probe results."`
}

// KernelBug is one host kernel advisory check result.
type KernelBug struct {
	ID           string `json:"id" jsonschema:"Advisory identifier such as a CVE ID."`
	Name         string `json:"name,omitempty" jsonschema:"Short advisory name."`
	Status       string `json:"status" jsonschema:"Evaluation status: affected, maybe, mitigated, fixed or unknown."`
	Severity     string `json:"severity,omitempty" jsonschema:"Severity level."`
	Detail       string `json:"detail,omitempty" jsonschema:"Explanation of the match."`
	Fix          string `json:"fix,omitempty" jsonschema:"Mitigation or upgrade guidance."`
	URL          string `json:"url,omitempty" jsonschema:"Reference advisory URL."`
	FixedVersion string `json:"fixed_version,omitempty" jsonschema:"First kernel version with the fix."`
}

// HostInfo is a host's live system report nested inside HostShow.
type HostInfo struct {
	Hostname      string            `json:"hostname" jsonschema:"Host system hostname."`
	OS            string            `json:"os" jsonschema:"Host operating system."`
	Arch          string            `json:"arch" jsonschema:"Host CPU architecture."`
	Kernel        string            `json:"kernel,omitempty" jsonschema:"Host kernel release."`
	Distro        string            `json:"distro,omitempty" jsonschema:"Host distribution description."`
	CPUs          int               `json:"cpus" jsonschema:"Host CPU count."`
	MemTotal      int64             `json:"mem_total" jsonschema:"Total host memory in bytes."`
	DiskFree      int64             `json:"disk_free" jsonschema:"Free disk bytes."`
	Version       string            `json:"version" jsonschema:"Running host helper version."`
	User          string            `json:"user" jsonschema:"Remote account name."`
	Route         string            `json:"route,omitempty" jsonschema:"Resolved SSH route description."`
	Agents        map[string]string `json:"agents" jsonschema:"Installed agent binary paths keyed by kind."`
	Checks        []Check           `json:"checks" jsonschema:"Host diagnostic checks."`
	MemoryMax     int64             `json:"memory_max" jsonschema:"Default session memory limit in bytes."`
	AgentVersions map[string]string `json:"agent_versions,omitempty" jsonschema:"Detected agent versions keyed by kind."`
	AgentChecks   []AgentCheck      `json:"agent_checks,omitempty" jsonschema:"Detailed agent install and login checks."`
	Walls         []WallProbe       `json:"walls,omitempty" jsonschema:"Wall driver probe results."`
	Sandbox       *SandboxProbe     `json:"sandbox,omitempty" jsonschema:"Full sandbox capability probe."`
	KernelBugs    []KernelBug       `json:"kernel_bugs,omitempty" jsonschema:"Host kernel advisory evaluations."`
	HostTime      *time.Time        `json:"host_time,omitempty" jsonschema:"Host UTC clock when the report was generated."`
	Drain         *DrainState       `json:"drain,omitempty" jsonschema:"Host drain state when draining."`
	Health        []Health          `json:"health,omitempty" jsonschema:"Structured host health items."`
}

// HostDoctorResult is the output of `host doctor --json` and
// `host doctor --fix -y --json`.
type HostDoctorResult struct {
	V             int               `json:"v" jsonschema:"Schema version number (1)."`
	Hostname      string            `json:"hostname" jsonschema:"Host system hostname."`
	OS            string            `json:"os" jsonschema:"Host operating system."`
	Arch          string            `json:"arch" jsonschema:"Host CPU architecture."`
	Kernel        string            `json:"kernel,omitempty" jsonschema:"Host kernel release."`
	Distro        string            `json:"distro,omitempty" jsonschema:"Host distribution description."`
	CPUs          int               `json:"cpus" jsonschema:"Host CPU count."`
	MemTotal      int64             `json:"mem_total" jsonschema:"Total host memory in bytes."`
	DiskFree      int64             `json:"disk_free" jsonschema:"Free disk bytes."`
	Version       string            `json:"version" jsonschema:"Running host helper version."`
	User          string            `json:"user" jsonschema:"Remote account name."`
	Route         string            `json:"route,omitempty" jsonschema:"Resolved SSH route description."`
	Agents        map[string]string `json:"agents" jsonschema:"Installed agent binary paths keyed by kind."`
	Checks        []Check           `json:"checks" jsonschema:"Host diagnostic checks."`
	MemoryMax     int64             `json:"memory_max" jsonschema:"Default session memory limit in bytes."`
	AgentVersions map[string]string `json:"agent_versions,omitempty" jsonschema:"Detected agent versions keyed by kind."`
	AgentChecks   []AgentCheck      `json:"agent_checks,omitempty" jsonschema:"Detailed agent install and login checks."`
	Walls         []WallProbe       `json:"walls,omitempty" jsonschema:"Wall driver probe results."`
	Sandbox       *SandboxProbe     `json:"sandbox,omitempty" jsonschema:"Full sandbox capability probe."`
	KernelBugs    []KernelBug       `json:"kernel_bugs,omitempty" jsonschema:"Host kernel advisory evaluations."`
	HostTime      *time.Time        `json:"host_time,omitempty" jsonschema:"Host UTC clock when the report was generated."`
	Drain         *DrainState       `json:"drain,omitempty" jsonschema:"Host drain state when draining."`
	Health        []Health          `json:"health,omitempty" jsonschema:"Structured host health items."`
	Fixes         *[]Fix            `json:"fixes,omitempty" jsonschema:"Applied or manual fixes (present with --fix -y)."`
}

// HostProvider describes a saved host's provider script settings.
type HostProvider struct {
	Cost         string `json:"cost,omitempty" jsonschema:"Wake cost class for new auto: free or paid."`
	Script       string `json:"script" jsonschema:"Path to the provider script."`
	WakeOnAttach bool   `json:"wake_on_attach,omitempty" jsonschema:"Whether attaching automatically starts the host."`
}

// HostMachine describes a VM, container or cloud sandbox created by `host create`.
type HostMachine struct {
	Autostart    string `json:"autostart,omitempty" jsonschema:"Autostart mode (boot or login)."`
	BusyLease    string `json:"busy_lease,omitempty" jsonschema:"Busy lease duration."`
	Created      string `json:"created,omitempty" jsonschema:"Creation timestamp in RFC 3339 format."`
	ID           string `json:"id" jsonschema:"Provider-specific machine identifier."`
	IdleStop     string `json:"idle_stop,omitempty" jsonschema:"Idle stop duration or never."`
	Image        string `json:"image,omitempty" jsonschema:"Container image name."`
	Provider     string `json:"provider" jsonschema:"Machine provider name such as lima, docker or e2b."`
	Stdin        string `json:"stdin,omitempty" jsonschema:"Stdin transport mode."`
	Template     string `json:"template,omitempty" jsonschema:"Provider template name."`
	TokenCommand string `json:"token_command,omitempty" jsonschema:"Command that supplies the provider API token."`
	User         string `json:"user,omitempty" jsonschema:"Remote user account inside the machine."`
}

// HostSandbox holds per-host [host.sandbox] overrides from hosts.toml.
type HostSandbox struct {
	Caches          []string          `json:"caches,omitempty" jsonschema:"Relative cache paths kept across starts."`
	Checkpoints     *int              `json:"checkpoints,omitempty" jsonschema:"Maximum microvm disk checkpoints kept (0 turns checkpoints off)."`
	CopyIn          []string          `json:"copy_in,omitempty" jsonschema:"Laptop paths copied into new sessions."`
	CopyMax         string            `json:"copy_max,omitempty" jsonschema:"Upload size cap."`
	CPMax           string            `json:"cp_max,omitempty" jsonschema:"Copy command size cap."`
	CPUs            int               `json:"cpus,omitempty" jsonschema:"Default CPU quota cap."`
	DiskMax         string            `json:"disk_max,omitempty" jsonschema:"Default session disk cap."`
	Docker          *bool             `json:"docker,omitempty" jsonschema:"Enable dockerd inside microvm sessions."`
	Env             map[string]string `json:"env,omitempty" jsonschema:"Non-secret environment variables."`
	Host            []string          `json:"host,omitempty" jsonschema:"Invalid layer key captured for diagnostics."`
	IdleStop        string            `json:"idle_stop,omitempty" jsonschema:"Sandbox idle-stop duration."`
	Image           string            `json:"image,omitempty" jsonschema:"Default session image."`
	Include         []string          `json:"include,omitempty" jsonschema:"Repository files copied at seed time."`
	Keep            []string          `json:"keep,omitempty" jsonschema:"Home files kept across starts."`
	KeepCaches      *bool             `json:"keep_caches,omitempty" jsonschema:"Whether caches persist across starts."`
	MaxRun          string            `json:"max_run,omitempty" jsonschema:"Maximum unattended run duration."`
	Memory          string            `json:"memory,omitempty" jsonschema:"Default session memory cap."`
	Mounts          []string          `json:"mounts,omitempty" jsonschema:"Extra host folder mounts."`
	PackageManagers string            `json:"package_managers,omitempty" jsonschema:"Package manager guard mode."`
	Paste           string            `json:"paste,omitempty" jsonschema:"Allowed paste types."`
	Preset          string            `json:"preset,omitempty" jsonschema:"Default network preset."`
	Profile         string            `json:"profile,omitempty" jsonschema:"Default policy profile."`
	PullMax         string            `json:"pull_max,omitempty" jsonschema:"Git bundle pull size cap."`
	Push            *bool             `json:"push,omitempty" jsonschema:"Enable git push inside sessions."`
	Secrets         []string          `json:"secrets,omitempty" jsonschema:"Default secret names."`
	SeedMax         string            `json:"seed_max,omitempty" jsonschema:"Repository seed bundle size cap."`
	Shell           string            `json:"shell,omitempty" jsonschema:"Default interactive shell path."`
	SSHKeys         []string          `json:"ssh_keys,omitempty" jsonschema:"Default sandbox SSH key names."`
	Sudo            *bool             `json:"sudo,omitempty" jsonschema:"Enable passwordless sudo inside microvm sessions."`
	System          string            `json:"system,omitempty" jsonschema:"MicroVM rootfs persistence mode."`
	Wall            string            `json:"wall,omitempty" jsonschema:"Default sandbox wall level."`
}

// HostNetwork holds per-host [host.network] overrides from hosts.toml.
type HostNetwork struct {
	Allow         []string            `json:"allow,omitempty" jsonschema:"Allowed network destinations."`
	AskOpen       string              `json:"ask_open,omitempty" jsonschema:"How long a held request remains open."`
	Deny          []string            `json:"deny,omitempty" jsonschema:"Denied network destinations."`
	Hold          string              `json:"hold,omitempty" jsonschema:"How long flows wait on held requests."`
	LAN           *bool               `json:"lan,omitempty" jsonschema:"Whether LAN ranges are allowed."`
	MinReleaseAge string              `json:"min_release_age,omitempty" jsonschema:"Minimum package release age."`
	ModelBudget   int64               `json:"model_budget,omitempty" jsonschema:"Default model token budget."`
	ModelTools    map[string][]string `json:"model_tools,omitempty" jsonschema:"Allowed model server-side tools per host."`
	Push          []string            `json:"push,omitempty" jsonschema:"Repositories allowed for git push."`
	Unknown       string              `json:"unknown,omitempty" jsonschema:"Action for unknown destinations."`
	UploadBudget  string              `json:"upload_budget,omitempty" jsonschema:"Hourly upload budget."`
}

// HostClassifier holds per-host [host.classifier] overrides from hosts.toml.
type HostClassifier struct {
	Command    string `json:"command,omitempty" jsonschema:"Classifier command."`
	Endpoint   string `json:"endpoint,omitempty" jsonschema:"Model classifier endpoint URL."`
	Judge      string `json:"judge,omitempty" jsonschema:"Classifier judge mode: none, model or command."`
	Key        string `json:"key,omitempty" jsonschema:"Secret name for endpoint authentication."`
	MaxScope   string `json:"max_scope,omitempty" jsonschema:"Maximum scope a classifier may grant."`
	Model      string `json:"model,omitempty" jsonschema:"Classifier model name."`
	Popularity string `json:"popularity,omitempty" jsonschema:"Popularity signal mode."`
	Rate       *int   `json:"rate,omitempty" jsonschema:"Maximum decisions per minute per session."`
	RDAP       *bool  `json:"rdap,omitempty" jsonschema:"Whether RDAP domain-age lookups are enabled."`
	Timeout    string `json:"timeout,omitempty" jsonschema:"Decision timeout duration."`
	Unsure     string `json:"unsure,omitempty" jsonschema:"Fallback action when unsure."`
}

// HostLockSandbox holds locked sandbox keys under [host.lock.sandbox].
type HostLockSandbox struct {
	Checkpoints     *int   `json:"checkpoints,omitempty" jsonschema:"Locked microvm disk checkpoints count."`
	Docker          *bool  `json:"docker,omitempty" jsonschema:"Locked docker setting."`
	PackageManagers string `json:"package_managers,omitempty" jsonschema:"Locked package manager mode."`
	Paste           string `json:"paste,omitempty" jsonschema:"Locked paste mode."`
	Preset          string `json:"preset,omitempty" jsonschema:"Locked network preset."`
	Push            *bool  `json:"push,omitempty" jsonschema:"Locked git push setting."`
	Sudo            *bool  `json:"sudo,omitempty" jsonschema:"Locked sudo setting."`
	System          string `json:"system,omitempty" jsonschema:"Locked rootfs persistence mode."`
	Wall            string `json:"wall,omitempty" jsonschema:"Locked wall level."`
}

// HostLockNetwork holds locked network keys under [host.lock.network].
type HostLockNetwork struct {
	Deny          []string `json:"deny,omitempty" jsonschema:"Locked deny list."`
	LAN           *bool    `json:"lan,omitempty" jsonschema:"Locked LAN setting."`
	MinReleaseAge string   `json:"min_release_age,omitempty" jsonschema:"Locked minimum release age."`
	ModelBudget   *int64   `json:"model_budget,omitempty" jsonschema:"Locked model token budget."`
	Unknown       string   `json:"unknown,omitempty" jsonschema:"Locked unknown-destination action."`
	UploadBudget  string   `json:"upload_budget,omitempty" jsonschema:"Locked hourly upload budget."`
}

// HostLock holds per-host [host.lock] overrides from hosts.toml.
type HostLock struct {
	Classifier *HostClassifier  `json:"classifier,omitempty" jsonschema:"Locked classifier settings."`
	Deny       []string         `json:"deny,omitempty" jsonschema:"Locked top-level deny rules."`
	Network    *HostLockNetwork `json:"network,omitempty" jsonschema:"Locked network settings."`
	Sandbox    *HostLockSandbox `json:"sandbox,omitempty" jsonschema:"Locked sandbox settings."`
}

// HostPrepared records the cached sandbox prepare state in [host.prepared].
type HostPrepared struct {
	Arch           string     `json:"arch,omitempty" jsonschema:"Host CPU architecture."`
	Level          string     `json:"level,omitempty" jsonschema:"Proven sandbox wall level."`
	LevelAfterRoot string     `json:"level_after_root,omitempty" jsonschema:"Wall level reachable after optional root setup."`
	MemTotal       int64      `json:"mem_total,omitempty" jsonschema:"Host total memory in bytes at prepare time."`
	PreparedAt     *time.Time `json:"prepared_at,omitempty" jsonschema:"UTC timestamp of last prepare."`
	Runtime        string     `json:"runtime,omitempty" jsonschema:"Installed runtime label."`
}

// Host is the canonical snake_case representation of one saved host.
type Host struct {
	V          int               `json:"v" jsonschema:"Schema version number (1)."`
	Classifier *HostClassifier   `json:"classifier,omitempty" jsonschema:"Per-host classifier settings."`
	Labels     map[string]string `json:"labels,omitempty" jsonschema:"User-defined host labels."`
	Lock       *HostLock         `json:"lock,omitempty" jsonschema:"Per-host policy locks."`
	Machine    *HostMachine      `json:"machine,omitempty" jsonschema:"Managed machine details for host create hosts."`
	Name       string            `json:"name" jsonschema:"Saved host name."`
	Network    *HostNetwork      `json:"network,omitempty" jsonschema:"Per-host network policy overrides."`
	Place      *HostPlace        `json:"place,omitempty" jsonschema:"Per-host automatic placement overrides."`
	Prepared   *HostPrepared     `json:"prepared,omitempty" jsonschema:"Cached sandbox prepare metadata."`
	Provider   *HostProvider     `json:"provider,omitempty" jsonschema:"Provider script configuration."`
	Repos      string            `json:"repos,omitempty" jsonschema:"Default repository folder on the host."`
	Sandbox    *HostSandbox      `json:"sandbox,omitempty" jsonschema:"Per-host sandbox overrides."`
	Secrets    []string          `json:"secrets,omitempty" jsonschema:"Secret names automatically passed to sessions on this host."`
	SSH        string            `json:"ssh,omitempty" jsonschema:"SSH target alias or user@host[:port]."`
	SSHConfig  string            `json:"ssh_config,omitempty" jsonschema:"Extra SSH configuration file path."`
	Trusted    bool              `json:"trusted,omitempty" jsonschema:"Whether you control root on this host."`
	WallFloor  string            `json:"wall_floor,omitempty" jsonschema:"Weakest sandbox wall level allowed on this host."`
}

// HostShow is the output of `host show --json`.
type HostShow struct {
	V            int               `json:"v" jsonschema:"Schema version number (1)."`
	Classifier   *HostClassifier   `json:"classifier,omitempty" jsonschema:"Per-host classifier settings."`
	Error        string            `json:"error,omitempty" jsonschema:"Reachability error when the host did not answer."`
	Info         *HostInfo         `json:"info,omitempty" jsonschema:"Live host system info."`
	Labels       map[string]string `json:"labels,omitempty" jsonschema:"User-defined host labels."`
	Lock         *HostLock         `json:"lock,omitempty" jsonschema:"Per-host policy locks."`
	Machine      *HostMachine      `json:"machine,omitempty" jsonschema:"Managed machine details."`
	Name         string            `json:"name" jsonschema:"Saved host name."`
	Network      *HostNetwork      `json:"network,omitempty" jsonschema:"Per-host network overrides."`
	Place        *HostPlace        `json:"place,omitempty" jsonschema:"Per-host automatic placement overrides."`
	Prepared     *HostPrepared     `json:"prepared,omitempty" jsonschema:"Cached sandbox prepare metadata."`
	Provider     *HostProvider     `json:"provider,omitempty" jsonschema:"Provider script configuration."`
	Reachable    bool              `json:"reachable" jsonschema:"Whether the host answered without waking."`
	Repos        string            `json:"repos,omitempty" jsonschema:"Default repository folder on the host."`
	Sandbox      *SandboxProbe     `json:"sandbox,omitempty" jsonschema:"Live sandbox capability probe."`
	SandboxError string            `json:"sandbox_error,omitempty" jsonschema:"Error message when sandbox probing failed."`
	Secrets      []string          `json:"secrets,omitempty" jsonschema:"Default host secrets."`
	SessionCount *int              `json:"session_count,omitempty" jsonschema:"Number of sessions currently listed by the host."`
	SSH          string            `json:"ssh,omitempty" jsonschema:"SSH target alias or user@host[:port]."`
	SSHConfig    string            `json:"ssh_config,omitempty" jsonschema:"Extra SSH configuration file path."`
	Trusted      bool              `json:"trusted" jsonschema:"Whether you control root on this host."`
	Try          string            `json:"try,omitempty" jsonschema:"Suggested next step when the host did not answer."`
	WallFloor    string            `json:"wall_floor,omitempty" jsonschema:"Weakest sandbox wall level allowed on this host."`
}

// HostDefaultResult is the output of `host default --json`.
type HostDefaultResult struct {
	V           int    `json:"v" jsonschema:"Schema version number (1)."`
	DefaultHost string `json:"default_host" jsonschema:"Effective default host name, or empty when none is set."`
	Env         string `json:"env,omitempty" jsonschema:"Environment variable name when the default comes from the environment."`
	Source      string `json:"source" jsonschema:"Where the default came from: env, config or empty."`
}

// RuntimeInstalledFile describes one verified runtime file on a host.
type RuntimeInstalledFile struct {
	Kind            string `json:"kind" jsonschema:"Runtime artefact kind."`
	Name            string `json:"name" jsonschema:"Artefact name."`
	SHA256          string `json:"sha256" jsonschema:"Verified SHA-256 hex digest."`
	Size            int64  `json:"size" jsonschema:"Size in bytes."`
	Path            string `json:"path" jsonschema:"Stored path on the host."`
	DurationMS      int64  `json:"duration_ms,omitempty" jsonschema:"Transfer or install duration in milliseconds."`
	AlreadyPresent  bool   `json:"already_present,omitempty" jsonschema:"Whether the verified file was already present."`
	FSVerityEnabled bool   `json:"fsverity_enabled,omitempty" jsonschema:"Whether fs-verity was enabled on the file."`
}

// FeedInstallResult describes an installed malicious-package feed on a host.
type FeedInstallResult struct {
	SHA256 string `json:"sha256" jsonschema:"Verified SHA-256 hex digest."`
	Size   int64  `json:"size" jsonschema:"Size in bytes."`
	Count  int    `json:"count" jsonschema:"Number of malicious-package records."`
	Path   string `json:"path" jsonschema:"Stored path on the host."`
}

// HostUpgradeResult is the output of `host upgrade --json`.
type HostUpgradeResult struct {
	V            int                    `json:"v" jsonschema:"Schema version number (1)."`
	Host         string                 `json:"host" jsonschema:"Saved host name."`
	Helper       string                 `json:"helper" jsonschema:"Target helper version."`
	Outcome      string                 `json:"outcome" jsonschema:"Helper outcome: unchanged, installed or reinstalled."`
	RuntimeLabel string                 `json:"runtime_label,omitempty" jsonschema:"Verified runtime label."`
	Runtime      []RuntimeInstalledFile `json:"runtime,omitempty" jsonschema:"Verified or installed runtime files."`
	Feed         *FeedInstallResult     `json:"feed,omitempty" jsonschema:"Installed malicious-package feed result."`
}

// RestoreItem is one session evaluated by `host restore`.
type RestoreItem struct {
	ID     string   `json:"id" jsonschema:"Session identifier."`
	Name   string   `json:"name" jsonschema:"Session name."`
	Action string   `json:"action" jsonschema:"Restore outcome: restored, skipped or failed."`
	Why    string   `json:"why,omitempty" jsonschema:"Explanation of the outcome."`
	Hint   string   `json:"hint,omitempty" jsonschema:"Suggested next step after a failure."`
	Argv   []string `json:"argv,omitempty" jsonschema:"Command argv used to restore the session."`
}

// HostRestoreResult is the output of `host restore --json`.
type HostRestoreResult struct {
	V       int           `json:"v" jsonschema:"Schema version number (1)."`
	Host    string        `json:"host" jsonschema:"Saved host name."`
	Results []RestoreItem `json:"results" jsonschema:"Per-session restore results."`
}

// HostStatusResult is the output of `host status --json`.
type HostStatusResult struct {
	V        int    `json:"v" jsonschema:"Schema version number (1)."`
	Host     string `json:"host" jsonschema:"Saved host name."`
	ID       string `json:"id,omitempty" jsonschema:"Managed machine identifier."`
	Output   string `json:"output,omitempty" jsonschema:"Trimmed output from a provider script."`
	Provider string `json:"provider,omitempty" jsonschema:"Managed machine provider name."`
	State    string `json:"state,omitempty" jsonschema:"Machine state such as running, stopped, starting or missing."`
}

// AlertDestination describes one host alert destination.
type AlertDestination struct {
	Type      string            `json:"type" jsonschema:"Destination type: command, ntfy or webhook."`
	Events    []string          `json:"events,omitempty" jsonschema:"Event filter for this destination."`
	Run       string            `json:"run,omitempty" jsonschema:"Command line for command destinations."`
	URL       string            `json:"url,omitempty" jsonschema:"Topic or webhook URL."`
	Token     string            `json:"token,omitempty" jsonschema:"Redacted token marker when configured."`
	TokenFile string            `json:"token_file,omitempty" jsonschema:"Token file path on the host."`
	Priority  string            `json:"priority,omitempty" jsonschema:"ntfy priority level."`
	Click     string            `json:"click,omitempty" jsonschema:"Optional URI opened when tapping an ntfy alert."`
	Format    string            `json:"format,omitempty" jsonschema:"Webhook format: json, slack, discord or otlp."`
	Headers   map[string]string `json:"headers,omitempty" jsonschema:"Extra webhook HTTP headers."`
}

// AlertsConfig describes a host's parsed alerts.toml configuration.
type AlertsConfig struct {
	Events          []string           `json:"events,omitempty" jsonschema:"Enabled alert event kinds."`
	Delay           string             `json:"delay,omitempty" jsonschema:"Delay before sending needs_input alerts."`
	MinTurn         string             `json:"min_turn,omitempty" jsonschema:"Minimum turn duration for turn_done alerts."`
	Detail          *bool              `json:"detail,omitempty" jsonschema:"Whether agent questions are included."`
	QuietWhenTyping *bool              `json:"quiet_when_typing,omitempty" jsonschema:"Whether alerts pause while typing."`
	Destinations    []AlertDestination `json:"destinations,omitempty" jsonschema:"Configured alert destinations."`
}

// AlertsInfo describes a host's alerts file state.
type AlertsInfo struct {
	Path   string        `json:"path" jsonschema:"Path to alerts.toml on the host."`
	Exists bool          `json:"exists" jsonschema:"Whether alerts.toml exists."`
	Config *AlertsConfig `json:"config,omitempty" jsonschema:"Effective alerts configuration."`
	Error  string        `json:"error,omitempty" jsonschema:"Error if alerts.toml could not be loaded."`
	Hint   string        `json:"hint,omitempty" jsonschema:"Suggested fix for a broken alerts file."`
}

// AlertLogEntry is one alert delivery record nested inside HostAlertsResult.
type AlertLogEntry struct {
	Time    time.Time `json:"time" jsonschema:"UTC timestamp of delivery attempt."`
	Event   string    `json:"event" jsonschema:"Event kind."`
	Session string    `json:"session,omitempty" jsonschema:"Session name."`
	ID      string    `json:"id,omitempty" jsonschema:"Session identifier."`
	Type    string    `json:"type,omitempty" jsonschema:"Destination type."`
	Target  string    `json:"target,omitempty" jsonschema:"Redacted destination target."`
	OK      bool      `json:"ok" jsonschema:"Whether delivery succeeded."`
	Error   string    `json:"error,omitempty" jsonschema:"Delivery error message."`
	Skipped string    `json:"skipped,omitempty" jsonschema:"Reason the alert was skipped."`
	MS      int64     `json:"ms,omitempty" jsonschema:"Delivery latency in milliseconds."`
	Output  string    `json:"output,omitempty" jsonschema:"Truncated command destination output."`
}

// AlertLogItem is one top-level item in the array returned by
// `host alerts log --json`.
type AlertLogItem struct {
	V       int       `json:"v" jsonschema:"Schema version number (1)."`
	Time    time.Time `json:"time" jsonschema:"UTC timestamp of delivery attempt."`
	Event   string    `json:"event" jsonschema:"Event kind."`
	Session string    `json:"session,omitempty" jsonschema:"Session name."`
	ID      string    `json:"id,omitempty" jsonschema:"Session identifier."`
	Type    string    `json:"type,omitempty" jsonschema:"Destination type."`
	Target  string    `json:"target,omitempty" jsonschema:"Redacted destination target."`
	OK      bool      `json:"ok" jsonschema:"Whether delivery succeeded."`
	Error   string    `json:"error,omitempty" jsonschema:"Delivery error message."`
	Skipped string    `json:"skipped,omitempty" jsonschema:"Reason the alert was skipped."`
	MS      int64     `json:"ms,omitempty" jsonschema:"Delivery latency in milliseconds."`
	Output  string    `json:"output,omitempty" jsonschema:"Truncated command destination output."`
}

// HostAlertsResult is the output of `host alerts --json`.
type HostAlertsResult struct {
	V      int             `json:"v" jsonschema:"Schema version number (1)."`
	Alerts AlertsInfo      `json:"alerts" jsonschema:"Host alerts configuration and file status."`
	Log    []AlertLogEntry `json:"log" jsonschema:"Recent alert delivery entries."`
}
