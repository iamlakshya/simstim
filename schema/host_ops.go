package schema

// HostAddResult is the output of `host add --json`.
type HostAddResult struct {
	V              int               `json:"v" jsonschema:"Schema version number (1)."`
	Host           string            `json:"host" jsonschema:"Saved host name."`
	Target         string            `json:"target" jsonschema:"Resolved host target (SSH alias/address or provider machine)."`
	SSH            string            `json:"ssh,omitempty" jsonschema:"SSH target alias or user@host[:port]."`
	SSHConfig      string            `json:"ssh_config,omitempty" jsonschema:"Extra SSH configuration file path."`
	Trusted        bool              `json:"trusted" jsonschema:"Whether you control root on this host."`
	Local          bool              `json:"local,omitempty" jsonschema:"Whether this host was created as a local Mac Lima VM (--local)."`
	HostKey        string            `json:"host_key,omitempty" jsonschema:"Pinned SSH host key SHA-256 fingerprint."`
	HostKeySource  string            `json:"host_key_source,omitempty" jsonschema:"How the SSH host key pin was established."`
	Helper         string            `json:"helper" jsonschema:"Host helper version ensured on the host."`
	HelperOutcome  string            `json:"helper_outcome" jsonschema:"Helper install outcome: unchanged, installed or reinstalled."`
	OS             string            `json:"os,omitempty" jsonschema:"Detected host operating system."`
	Arch           string            `json:"arch,omitempty" jsonschema:"Detected host CPU architecture."`
	WallFloor      string            `json:"wall_floor,omitempty" jsonschema:"Pinned weakest sandbox wall level."`
	BootFailed     bool              `json:"boot_failed,omitempty" jsonschema:"Whether the sandbox prepare test boot failed (host saved without a floor)."`
	RootStep       string            `json:"root_step,omitempty" jsonschema:"Optional root-step action taken: run, print or skip."`
	RootStepScript string            `json:"root_step_script,omitempty" jsonschema:"Path to the written root-step script when root_step is print."`
	IdleStop       string            `json:"idle_stop,omitempty" jsonschema:"Applied idle-stop timer description for a local VM."`
	Labels         map[string]string `json:"labels,omitempty" jsonschema:"User-defined host labels."`
	Provider       *HostProvider     `json:"provider,omitempty" jsonschema:"Provider script configuration."`
	Machine        *HostMachine      `json:"machine,omitempty" jsonschema:"Managed machine details for --local hosts."`
	Prepared       *HostPrepared     `json:"prepared,omitempty" jsonschema:"Cached sandbox prepare metadata."`
	Steps          []Check           `json:"steps" jsonschema:"Host setup check steps."`
	Agents         []AgentCheck      `json:"agents,omitempty" jsonschema:"Detected agent install and login checks."`
}

// HostCreateResult is the output of `host create --json`.
type HostCreateResult struct {
	V              int           `json:"v" jsonschema:"Schema version number (1)."`
	Host           string        `json:"host" jsonschema:"Saved host name."`
	Provider       string        `json:"provider" jsonschema:"Machine provider name such as lima, docker or e2b."`
	ID             string        `json:"id" jsonschema:"Provider-specific machine identifier."`
	Trusted        bool          `json:"trusted" jsonschema:"Whether you control root on this host."`
	Helper         string        `json:"helper" jsonschema:"Host helper version ensured on the host."`
	HelperOutcome  string        `json:"helper_outcome" jsonschema:"Helper install outcome: unchanged, installed or reinstalled."`
	OS             string        `json:"os,omitempty" jsonschema:"Detected host operating system."`
	Arch           string        `json:"arch,omitempty" jsonschema:"Detected host CPU architecture."`
	WallFloor      string        `json:"wall_floor,omitempty" jsonschema:"Pinned weakest sandbox wall level."`
	BootFailed     bool          `json:"boot_failed,omitempty" jsonschema:"Whether the sandbox prepare test boot failed (host saved without a floor)."`
	RootStep       string        `json:"root_step,omitempty" jsonschema:"Optional root-step action taken: run, print or skip."`
	RootStepScript string        `json:"root_step_script,omitempty" jsonschema:"Path to the written root-step script when root_step is print."`
	IdleStop       string        `json:"idle_stop,omitempty" jsonschema:"Applied idle-stop timer description for a VM."`
	DurationMS     int64         `json:"duration_ms" jsonschema:"Total creation and setup duration in milliseconds."`
	Machine        HostMachine   `json:"machine" jsonschema:"Managed machine details saved for the host."`
	Prepared       *HostPrepared `json:"prepared,omitempty" jsonschema:"Cached sandbox prepare metadata."`
	Steps          []Check       `json:"steps" jsonschema:"Host setup check steps."`
	Agents         []AgentCheck  `json:"agents,omitempty" jsonschema:"Detected agent install and login checks."`
}

// HostRekeyResult is the output of `host rekey --json`.
type HostRekeyResult struct {
	V               int      `json:"v" jsonschema:"Schema version number (1)."`
	Host            string   `json:"host" jsonschema:"Saved host name."`
	Replaced        bool     `json:"replaced" jsonschema:"Whether the pinned SSH host key was replaced."`
	OldFingerprints []string `json:"old_fingerprints,omitempty" jsonschema:"Previously pinned SSH host key SHA-256 fingerprints."`
	NewFingerprints []string `json:"new_fingerprints" jsonschema:"Newly pinned SSH host key SHA-256 fingerprints."`
	Trusted         bool     `json:"trusted" jsonschema:"Host trust setting after rekeying."`
	ResetTrusted    bool     `json:"reset_trusted,omitempty" jsonschema:"Whether rekeying reset a previously trusted host to untrusted."`
}

// HostRmResult is the output of `host rm --json`.
type HostRmResult struct {
	V               int      `json:"v" jsonschema:"Schema version number (1)."`
	Host            string   `json:"host" jsonschema:"Removed host name."`
	Action          string   `json:"action" jsonschema:"Removal mode completed: forgot, destroyed, purged or purged_and_destroyed."`
	Forgot          bool     `json:"forgot" jsonschema:"Whether the host entry was removed from hosts.toml."`
	Destroyed       bool     `json:"destroyed,omitempty" jsonschema:"Whether the provider machine was deleted."`
	AlreadyGone     bool     `json:"already_gone,omitempty" jsonschema:"Whether the provider machine was already missing before destroy."`
	MachineKept     bool     `json:"machine_kept,omitempty" jsonschema:"Whether a created provider machine was kept because --destroy was not passed."`
	Provider        string   `json:"provider,omitempty" jsonschema:"Managed machine provider name when the host had a machine."`
	MachineID       string   `json:"machine_id,omitempty" jsonschema:"Managed machine identifier when the host had a machine."`
	Purged          bool     `json:"purged,omitempty" jsonschema:"Whether host purge ran."`
	HelperGone      bool     `json:"helper_gone,omitempty" jsonschema:"Whether the helper was already absent on the host during purge."`
	RemovedSessions []string `json:"removed_sessions,omitempty" jsonschema:"Sessions stopped and removed during purge."`
	Removed         []string `json:"removed,omitempty" jsonschema:"Host paths and units removed during purge."`
	Kept            []string `json:"kept,omitempty" jsonschema:"Host paths that could not be removed during purge."`
	Warnings        []string `json:"warnings,omitempty" jsonschema:"Purge notes or warnings returned by the host."`
	RootStep        string   `json:"root_step,omitempty" jsonschema:"Root-step undo action taken: run, print or skip."`
	RootStepScript  string   `json:"root_step_script,omitempty" jsonschema:"Path to the written root-undo script when root_step is print."`
	LoginFiles      []string `json:"login_files,omitempty" jsonschema:"Agent login files found on the host during purge."`
	DeletedLogins   bool     `json:"deleted_logins,omitempty" jsonschema:"Whether discovered agent login files were deleted."`
	BaselineChanged []string `json:"baseline_changed,omitempty" jsonschema:"Startup files, user units or crontab entries changed since host add."`
	BaselineError   string   `json:"baseline_error,omitempty" jsonschema:"Error message when comparing the host baseline failed."`
	RotateSecrets   []string `json:"rotate_secrets,omitempty" jsonschema:"Secret names that were configured for this host and should be rotated."`
}

// HostSetChange describes one setting updated by `host set`.
type HostSetChange struct {
	Key     string `json:"key" jsonschema:"Setting key, such as floor, idle, trusted, drain or label.<key>."`
	Old     string `json:"old,omitempty" jsonschema:"Previous setting value before the change."`
	New     string `json:"new,omitempty" jsonschema:"New setting value after the change."`
	Removed bool   `json:"removed,omitempty" jsonschema:"Whether a label key was removed."`
}

// HostSetResult is the output of `host set --json`.
type HostSetResult struct {
	V         int               `json:"v" jsonschema:"Schema version number (1)."`
	Host      string            `json:"host" jsonschema:"Saved host name."`
	Changes   []HostSetChange   `json:"changes" jsonschema:"Applied setting changes in command-line order."`
	Trusted   bool              `json:"trusted" jsonschema:"Host trust setting after the update."`
	WallFloor string            `json:"wall_floor,omitempty" jsonschema:"Weakest sandbox wall level after the update."`
	IdleStop  string            `json:"idle_stop,omitempty" jsonschema:"Configured idle-stop duration for a created host."`
	Drain     *DrainState       `json:"drain,omitempty" jsonschema:"Live host drain state when drain was updated."`
	Labels    map[string]string `json:"labels,omitempty" jsonschema:"Host labels after the update."`
}

// HostStartResult is the output of `host start --json`.
type HostStartResult struct {
	V        int    `json:"v" jsonschema:"Schema version number (1)."`
	Host     string `json:"host" jsonschema:"Saved host name."`
	Action   string `json:"action" jsonschema:"Action performed: start."`
	State    string `json:"state,omitempty" jsonschema:"Machine state after starting, such as running."`
	Provider string `json:"provider,omitempty" jsonschema:"Managed machine provider name."`
	ID       string `json:"id,omitempty" jsonschema:"Managed machine identifier."`
	Output   string `json:"output,omitempty" jsonschema:"Trimmed output from a provider script."`
}

// HostStopResult is the output of `host stop --json`.
type HostStopResult struct {
	V        int    `json:"v" jsonschema:"Schema version number (1)."`
	Host     string `json:"host" jsonschema:"Saved host name."`
	Action   string `json:"action" jsonschema:"Action performed: stop."`
	State    string `json:"state,omitempty" jsonschema:"Machine state after stopping, such as stopped."`
	Provider string `json:"provider,omitempty" jsonschema:"Managed machine provider name."`
	ID       string `json:"id,omitempty" jsonschema:"Managed machine identifier."`
	Output   string `json:"output,omitempty" jsonschema:"Trimmed output from a provider script."`
}

// HostAlertsSetResult is the output of `host alerts set --json`.
type HostAlertsSetResult struct {
	V      int        `json:"v" jsonschema:"Schema version number (1)."`
	Host   string     `json:"host" jsonschema:"Saved host name."`
	Added  bool       `json:"added" jsonschema:"Whether existing destinations were kept (--add or settings-only update) rather than replaced."`
	Alerts AlertsInfo `json:"alerts" jsonschema:"Effective host alerts configuration and file status after the update."`
}

// HostAlertsOffResult is the output of `host alerts off --json`.
type HostAlertsOffResult struct {
	V       int    `json:"v" jsonschema:"Schema version number (1)."`
	Host    string `json:"host" jsonschema:"Saved host name."`
	Removed bool   `json:"removed" jsonschema:"Whether an alerts file was removed (false when alerts were already off)."`
}

// AlertTestDelivery is one destination's outcome from `host alerts test`.
type AlertTestDelivery struct {
	Type   string `json:"type" jsonschema:"Destination type: command, ntfy or webhook."`
	Target string `json:"target" jsonschema:"Redacted destination target or command line."`
	OK     bool   `json:"ok" jsonschema:"Whether delivery succeeded."`
	Error  string `json:"error,omitempty" jsonschema:"Delivery error message when ok is false."`
	MS     int64  `json:"ms" jsonschema:"Delivery latency in milliseconds."`
}

// HostAlertsTestResult is the output of `host alerts test --json`.
type HostAlertsTestResult struct {
	V       int                 `json:"v" jsonschema:"Schema version number (1)."`
	Host    string              `json:"host" jsonschema:"Saved host name."`
	Event   string              `json:"event" jsonschema:"Event kind that was sent."`
	OK      bool                `json:"ok" jsonschema:"Whether every destination received the test alert."`
	Failed  int                 `json:"failed" jsonschema:"Number of destinations that did not receive the test alert."`
	Results []AlertTestDelivery `json:"results" jsonschema:"Per-destination delivery outcomes."`
}
