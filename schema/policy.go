package schema

import "time"

// HeldRequest describes one open held network request waiting for a user decision.
type HeldRequest struct {
	ID          string    `json:"id" jsonschema:"Opaque held-request identifier."`
	Host        string    `json:"host" jsonschema:"Requested destination host."`
	Port        int       `json:"port" jsonschema:"Requested destination port."`
	Waiting     int       `json:"waiting" jsonschema:"Number of connections waiting on this decision."`
	OpenedAt    time.Time `json:"opened_at" jsonschema:"UTC timestamp when the request opened."`
	ExpiresAt   time.Time `json:"expires_at" jsonschema:"UTC timestamp when the held request expires."`
	Registrable string    `json:"registrable,omitempty" jsonschema:"Registrable domain label."`
	UnicodeHost string    `json:"unicode_host,omitempty" jsonschema:"Decoded Unicode domain name for IDNs."`
}

// PolicyRule describes one effective policy rule returned in policy snapshots
// and rule mutations.
type PolicyRule struct {
	ID        string     `json:"id" jsonschema:"Deterministic rule identifier."`
	Action    string     `json:"action" jsonschema:"Rule action: allow or deny."`
	Door      string     `json:"door" jsonschema:"Policy door such as net or push."`
	Target    string     `json:"target" jsonschema:"Rule target such as a domain or repository."`
	Layer     string     `json:"layer" jsonschema:"Originating layer label."`
	Once      int        `json:"once,omitempty" jsonschema:"Remaining one-shot uses when set."`
	ExpiresAt *time.Time `json:"expires_at,omitempty" jsonschema:"UTC expiry timestamp for timed rules."`
	Tools     []string   `json:"tools,omitempty" jsonschema:"Allowed server-side model API tools."`
	Removable bool       `json:"removable,omitempty" jsonschema:"Whether the rule can be removed live."`
}

// LayerRule is one allow or deny rule stored on a policy layer.
type LayerRule struct {
	ID        string     `json:"id" jsonschema:"Deterministic rule identifier."`
	Action    string     `json:"action" jsonschema:"Rule action: allow or deny."`
	Door      string     `json:"door" jsonschema:"Policy door."`
	Target    string     `json:"target" jsonschema:"Rule target."`
	Mode      string     `json:"mode,omitempty" jsonschema:"Optional rule mode."`
	Layer     string     `json:"layer" jsonschema:"Policy layer kind."`
	LayerName string     `json:"layer_name,omitempty" jsonschema:"Layer instance name."`
	Locked    bool       `json:"locked,omitempty" jsonschema:"Whether the rule comes from a lock."`
	Once      bool       `json:"once,omitempty" jsonschema:"Whether the rule is one-shot."`
	ExpiresAt *time.Time `json:"expires_at,omitempty" jsonschema:"UTC expiry timestamp."`
	Source    string     `json:"source,omitempty" jsonschema:"Rule source."`
	Tools     []string   `json:"tools,omitempty" jsonschema:"Allowed model API tools."`
}

// LayerSandbox holds sandbox settings on one policy layer.
type LayerSandbox struct {
	Wall            string            `json:"wall,omitempty" jsonschema:"Sandbox wall level."`
	Preset          string            `json:"preset,omitempty" jsonschema:"Network preset."`
	Profile         string            `json:"profile,omitempty" jsonschema:"Policy profile name."`
	System          string            `json:"system,omitempty" jsonschema:"MicroVM rootfs persistence mode."`
	Image           string            `json:"image,omitempty" jsonschema:"Session image reference."`
	DiskMax         string            `json:"disk_max,omitempty" jsonschema:"Session disk cap."`
	Checkpoints     *int              `json:"checkpoints,omitempty" jsonschema:"Maximum microvm disk checkpoints kept (0 turns checkpoints off)."`
	IdleStop        string            `json:"idle_stop,omitempty" jsonschema:"Idle-stop duration."`
	IdleKeepMemory  *bool             `json:"idle_keep_memory,omitempty" jsonschema:"Whether idle_stop keeps microvm memory on disk."`
	Paste           string            `json:"paste,omitempty" jsonschema:"Allowed paste types."`
	PullMax         string            `json:"pull_max,omitempty" jsonschema:"Pull bundle size cap."`
	CPMax           string            `json:"cp_max,omitempty" jsonschema:"Copy size cap."`
	Docker          *bool             `json:"docker,omitempty" jsonschema:"Enable dockerd inside microvm."`
	Sudo            *bool             `json:"sudo,omitempty" jsonschema:"Enable passwordless sudo inside microvm."`
	Push            *bool             `json:"push,omitempty" jsonschema:"Enable git push."`
	PackageManagers string            `json:"package_managers,omitempty" jsonschema:"Package manager guard mode."`
	Shell           string            `json:"shell,omitempty" jsonschema:"Interactive shell path."`
	CPUs            *int              `json:"cpus,omitempty" jsonschema:"CPU quota cap."`
	Memory          string            `json:"memory,omitempty" jsonschema:"Memory cap."`
	CopyMax         string            `json:"copy_max,omitempty" jsonschema:"Copy-in size cap."`
	SeedMax         string            `json:"seed_max,omitempty" jsonschema:"Seed bundle size cap."`
	KeepCaches      *bool             `json:"keep_caches,omitempty" jsonschema:"Keep caches across starts."`
	Decoys          *bool             `json:"decoys,omitempty" jsonschema:"Plant decoy credential files and egress tripwires."`
	MaxRun          string            `json:"max_run,omitempty" jsonschema:"Maximum unattended run duration."`
	Host            []string          `json:"host,omitempty" jsonschema:"Host allowlist."`
	Mounts          []string          `json:"mounts,omitempty" jsonschema:"Extra host folder mounts."`
	Secrets         []string          `json:"secrets,omitempty" jsonschema:"Secret names."`
	SSHKeys         []string          `json:"ssh_keys,omitempty" jsonschema:"SSH key names."`
	Include         []string          `json:"include,omitempty" jsonschema:"Included repository files."`
	Keep            []string          `json:"keep,omitempty" jsonschema:"Kept home files."`
	CopyIn          []string          `json:"copy_in,omitempty" jsonschema:"Laptop paths copied at start."`
	Caches          []string          `json:"caches,omitempty" jsonschema:"Relative cache paths."`
	Env             map[string]string `json:"env,omitempty" jsonschema:"Non-secret environment variables."`
}

// LayerNetwork holds network settings on one policy layer.
type LayerNetwork struct {
	Allow         []string            `json:"allow,omitempty" jsonschema:"Allowed destinations."`
	Deny          []string            `json:"deny,omitempty" jsonschema:"Denied destinations."`
	Push          []string            `json:"push,omitempty" jsonschema:"Allowed git push repositories."`
	Unknown       string              `json:"unknown,omitempty" jsonschema:"Unknown-destination action."`
	LAN           *bool               `json:"lan,omitempty" jsonschema:"Whether private LAN ranges are allowed."`
	Hold          string              `json:"hold,omitempty" jsonschema:"Hold duration for unknown requests."`
	AskOpen       string              `json:"ask_open,omitempty" jsonschema:"Duration a held request stays open."`
	UploadBudget  string              `json:"upload_budget,omitempty" jsonschema:"Hourly upload budget."`
	MinReleaseAge string              `json:"min_release_age,omitempty" jsonschema:"Minimum package release age."`
	ModelBudget   *int64              `json:"model_budget,omitempty" jsonschema:"Model token budget."`
	ModelTools    map[string][]string `json:"model_tools,omitempty" jsonschema:"Allowed model tools per host."`
}

// LayerClassifier holds classifier settings on one policy layer.
type LayerClassifier struct {
	Judge      string `json:"judge,omitempty" jsonschema:"Classifier judge mode."`
	Endpoint   string `json:"endpoint,omitempty" jsonschema:"Model judge endpoint URL."`
	Model      string `json:"model,omitempty" jsonschema:"Judge model name."`
	Key        string `json:"key,omitempty" jsonschema:"Secret name for judge auth."`
	Command    string `json:"command,omitempty" jsonschema:"External classifier command."`
	Unsure     string `json:"unsure,omitempty" jsonschema:"Fallback action when unsure."`
	MaxScope   string `json:"max_scope,omitempty" jsonschema:"Maximum scope granted by the judge."`
	Timeout    string `json:"timeout,omitempty" jsonschema:"Judge decision timeout."`
	Rate       *int   `json:"rate,omitempty" jsonschema:"Maximum decisions per minute."`
	RDAP       *bool  `json:"rdap,omitempty" jsonschema:"Enable RDAP domain-age checks."`
	Popularity string `json:"popularity,omitempty" jsonschema:"Popularity signal mode."`
}

// LayerLock holds locked settings on a policy layer.
type LayerLock struct {
	Sandbox    *LayerSandbox    `json:"sandbox,omitempty" jsonschema:"Locked sandbox settings."`
	Network    *LayerNetwork    `json:"network,omitempty" jsonschema:"Locked network settings."`
	Classifier *LayerClassifier `json:"classifier,omitempty" jsonschema:"Locked classifier settings."`
	Deny       []string         `json:"deny,omitempty" jsonschema:"Locked deny rules."`
}

// PolicyLayer is one source layer in the merged policy stack.
type PolicyLayer struct {
	Kind       string           `json:"kind" jsonschema:"Layer kind: builtin, all, host, repo, repo_file, profile, session or lockdown."`
	Name       string           `json:"name,omitempty" jsonschema:"Layer instance name."`
	Sandbox    *LayerSandbox    `json:"sandbox,omitempty" jsonschema:"Sandbox settings in this layer."`
	Network    *LayerNetwork    `json:"network,omitempty" jsonschema:"Network settings in this layer."`
	Classifier *LayerClassifier `json:"classifier,omitempty" jsonschema:"Classifier settings in this layer."`
	Lock       *LayerLock       `json:"lock,omitempty" jsonschema:"Lock rules in this layer."`
	Rules      []LayerRule      `json:"rules,omitempty" jsonschema:"Explicit rules contributed by this layer."`
}

// MergedPolicy is the complete merged policy embedded in a PolicySnapshot.
type MergedPolicy struct {
	Sandbox      LayerSandbox      `json:"sandbox" jsonschema:"Effective sandbox settings."`
	Network      LayerNetwork      `json:"network" jsonschema:"Effective network settings."`
	Classifier   LayerClassifier   `json:"classifier" jsonschema:"Effective classifier settings."`
	Locks        []LayerRule       `json:"locks,omitempty" jsonschema:"Effective locked rules."`
	Rules        []LayerRule       `json:"rules,omitempty" jsonschema:"Effective merged rules."`
	ValueSources map[string]string `json:"value_sources,omitempty" jsonschema:"Winning layer label for each scalar setting."`
	LockedKeys   map[string]string `json:"locked_keys,omitempty" jsonschema:"Locking layer label for each locked setting."`
	WallNotice   string            `json:"wall_notice,omitempty" jsonschema:"Notice when the wall level was raised to a host floor."`
	LayersHash   string            `json:"layers_hash,omitempty" jsonschema:"SHA-256 hash of merged layers."`
	Layers       []PolicyLayer     `json:"layers,omitempty" jsonschema:"Ordered input layers."`
}

// PolicySnapshot is the output of `policy ls --json`, `policy refuse --json`
// and live `policy rm --in ... --json`.
type PolicySnapshot struct {
	V            int               `json:"v" jsonschema:"Schema version number (1)."`
	Revision     uint64            `json:"revision" jsonschema:"Monotonic snapshot revision."`
	Session      string            `json:"session,omitempty" jsonschema:"Session identifier when inspecting a live session."`
	Agent        string            `json:"agent,omitempty" jsonschema:"Session agent kind."`
	Level        string            `json:"level,omitempty" jsonschema:"Effective sandbox wall level."`
	Preset       string            `json:"preset,omitempty" jsonschema:"Effective network preset."`
	Unknown      string            `json:"unknown,omitempty" jsonschema:"Effective unknown-destination action."`
	LAN          *bool             `json:"lan,omitempty" jsonschema:"Whether private LAN ranges are allowed."`
	Profile      string            `json:"profile,omitempty" jsonschema:"Active profile name."`
	Repo         string            `json:"repo,omitempty" jsonschema:"Active repository origin."`
	RepoSections []string          `json:"repo_sections,omitempty" jsonschema:"Matched repository config section names."`
	Hold         string            `json:"hold,omitempty" jsonschema:"Effective hold duration."`
	AskOpen      string            `json:"ask_open,omitempty" jsonschema:"Effective open-hold duration."`
	AskPaused    bool              `json:"ask_paused,omitempty" jsonschema:"Whether unknown prompts are paused after repeated refusals."`
	Refusals     int               `json:"refusals,omitempty" jsonschema:"Recent held-request refusal count."`
	RefusalLimit int               `json:"refusal_limit,omitempty" jsonschema:"Refusal threshold before pausing prompts."`
	Held         []HeldRequest     `json:"held,omitempty" jsonschema:"Currently open held network requests."`
	Rules        []PolicyRule      `json:"rules,omitempty" jsonschema:"Effective policy rules."`
	Locks        []LayerRule       `json:"locks,omitempty" jsonschema:"Effective lock rules."`
	ValueSources map[string]string `json:"value_sources,omitempty" jsonschema:"Winning layer label for each scalar setting."`
	LockedKeys   map[string]string `json:"locked_keys,omitempty" jsonschema:"Locking layer label for each locked key."`
	Layers       []PolicyLayer     `json:"layers,omitempty" jsonschema:"Ordered policy layers."`
	Policy       *MergedPolicy     `json:"policy,omitempty" jsonschema:"Full merged policy structure."`
}

// PolicyRuleResult is the output of `policy allow --json` and `policy deny --json`.
type PolicyRuleResult struct {
	V         int                 `json:"v" jsonschema:"Schema version number (1)."`
	DryRun    bool                `json:"dry_run,omitempty" jsonschema:"Whether the command previewed without applying."`
	Rule      PolicyRule          `json:"rule" jsonschema:"Added or previewed policy rule."`
	When      string              `json:"when,omitempty" jsonschema:"When the rule takes effect: now or next_start."`
	Snapshot  *PolicySnapshot     `json:"snapshot,omitempty" jsonschema:"Updated live session policy snapshot."`
	Updated   []PolicyPushUpdate  `json:"updated,omitempty" jsonschema:"Running sandboxes updated immediately by policy.replace."`
	Failed    []PolicyPushFailure `json:"failed,omitempty" jsonschema:"Running sandboxes whose live policy update failed."`
	Unreached []string            `json:"unreached,omitempty" jsonschema:"Hosts that could not be reached and queued for next contact."`
}

// PolicyRemoveResult is the output of `policy rm --json` for config, host and
// dry-run removals.
type PolicyRemoveResult struct {
	V         int                 `json:"v" jsonschema:"Schema version number (1)."`
	DryRun    bool                `json:"dry_run,omitempty" jsonschema:"Whether the command previewed without removing."`
	Removed   string              `json:"removed,omitempty" jsonschema:"Rule target or ID removed."`
	Target    string              `json:"target,omitempty" jsonschema:"Requested target in dry-run previews."`
	Layer     string              `json:"layer" jsonschema:"Policy layer label."`
	When      string              `json:"when,omitempty" jsonschema:"When the removal takes effect: now or next_start."`
	Updated   []PolicyPushUpdate  `json:"updated,omitempty" jsonschema:"Running sandboxes updated immediately by policy.replace."`
	Failed    []PolicyPushFailure `json:"failed,omitempty" jsonschema:"Running sandboxes whose live policy update failed."`
	Unreached []string            `json:"unreached,omitempty" jsonschema:"Hosts that could not be reached and queued for next contact."`
}

// PolicyDecision is the output of `policy check --json`.
type PolicyDecision struct {
	V         int    `json:"v" jsonschema:"Schema version number (1)."`
	Action    string `json:"action" jsonschema:"Decided action: allow, deny, ask or classify."`
	Door      string `json:"door" jsonschema:"Evaluated policy door."`
	Target    string `json:"target" jsonschema:"Canonical evaluated target."`
	RuleID    string `json:"rule_id,omitempty" jsonschema:"Matching rule identifier when a rule matched."`
	Rule      string `json:"rule,omitempty" jsonschema:"Matching rule target pattern."`
	Layer     string `json:"layer" jsonschema:"Deciding policy layer label."`
	Reason    string `json:"reason" jsonschema:"Explanation of the decision."`
	Note      string `json:"note,omitempty" jsonschema:"Additional context note (for example offline IP checks)."`
	Locked    bool   `json:"locked,omitempty" jsonschema:"Whether a policy lock forced this decision."`
	IsUnknown bool   `json:"is_unknown,omitempty" jsonschema:"Whether the target fell through to the unknown-destination policy."`
}

// PolicyPushUpdate describes one running sandbox updated by policy.replace.
type PolicyPushUpdate struct {
	Host       string   `json:"host" jsonschema:"Saved host name."`
	SessionID  string   `json:"session_id" jsonschema:"Immutable session identifier."`
	Session    string   `json:"session" jsonschema:"Human-readable session name."`
	LayersHash string   `json:"layers_hash" jsonschema:"New SHA-256 hash of merged config layers."`
	NextStart  []string `json:"next_start,omitempty" jsonschema:"Settings that will take effect at the next start."`
}

// PolicyPushFailure describes one running sandbox whose live update failed.
type PolicyPushFailure struct {
	Host      string `json:"host" jsonschema:"Saved host name."`
	SessionID string `json:"session_id" jsonschema:"Immutable session identifier."`
	Session   string `json:"session" jsonschema:"Human-readable session name."`
	Error     string `json:"error" jsonschema:"Failure message."`
}

// PolicyDiff describes how local policy files differ from one running sandbox.
type PolicyDiff struct {
	Host          string   `json:"host" jsonschema:"Saved host name."`
	SessionID     string   `json:"session_id" jsonschema:"Immutable session identifier."`
	Session       string   `json:"session" jsonschema:"Human-readable session name."`
	ChangedLayers []string `json:"changed_layers,omitempty" jsonschema:"Policy layers whose settings changed."`
	LiveChanges   []string `json:"live_changes,omitempty" jsonschema:"Changes that apply immediately."`
	NextStart     []string `json:"next_start,omitempty" jsonschema:"Changes that wait for the next start."`
	MergeError    string   `json:"merge_error,omitempty" jsonschema:"Error evaluating or merging policy layers for this sandbox."`
}

// PolicyApplyResult is the output of `policy apply --json`.
type PolicyApplyResult struct {
	V         int                 `json:"v" jsonschema:"Schema version number (1)."`
	DryRun    bool                `json:"dry_run,omitempty" jsonschema:"Whether the command previewed without sending."`
	Changes   []PolicyDiff        `json:"changes" jsonschema:"Running sandboxes whose local policy files differ."`
	Updated   []PolicyPushUpdate  `json:"updated,omitempty" jsonschema:"Sandboxes updated by policy.replace."`
	Failed    []PolicyPushFailure `json:"failed,omitempty" jsonschema:"Sandboxes whose policy.replace failed."`
	Unreached []string            `json:"unreached,omitempty" jsonschema:"Hosts that could not be reached."`
}

// LockdownHostResult summarizes applying or lifting lockdown on one host.
type LockdownHostResult struct {
	Host      string   `json:"host" jsonschema:"Saved host name."`
	Updated   []string `json:"updated,omitempty" jsonschema:"Session IDs updated on this host."`
	Failed    []string `json:"failed,omitempty" jsonschema:"Session IDs that failed to update."`
	Unreached bool     `json:"unreached,omitempty" jsonschema:"Whether the host could not be reached."`
	Error     string   `json:"error,omitempty" jsonschema:"Reachability or update error message."`
}

// PolicyLockdownResult is the output of `policy lockdown --json`.
type PolicyLockdownResult struct {
	V         int                  `json:"v" jsonschema:"Schema version number (1)."`
	Enabled   bool                 `json:"enabled" jsonschema:"Whether lockdown is active after the command."`
	Hosts     []LockdownHostResult `json:"hosts" jsonschema:"Per-host lockdown outcomes."`
	Unreached []string             `json:"unreached,omitempty" jsonschema:"Hosts that could not be reached."`
}

// LearnedRule is one destination proposed by `policy learn`.
type LearnedRule struct {
	Target  string   `json:"target" jsonschema:"Proposed destination host or host:port."`
	Count   int      `json:"count" jsonschema:"Number of observed flows."`
	Sources []string `json:"sources" jsonschema:"Decision sources such as allow-unknown, judge or hold."`
}

// PolicyLearnResult is the output of `policy learn --json`.
type PolicyLearnResult struct {
	V         int                 `json:"v" jsonschema:"Schema version number (1)."`
	Session   string              `json:"session" jsonschema:"Source session address in host/id form."`
	Layer     string              `json:"layer" jsonschema:"Target policy layer label."`
	DryRun    bool                `json:"dry_run,omitempty" jsonschema:"Whether the command previewed without writing."`
	Proposals []LearnedRule       `json:"proposals" jsonschema:"Proposed rules extracted from the audit log."`
	Written   []PolicyRule        `json:"written,omitempty" jsonschema:"Rules written to the target layer."`
	Updated   []PolicyPushUpdate  `json:"updated,omitempty" jsonschema:"Running sandboxes updated immediately."`
	Failed    []PolicyPushFailure `json:"failed,omitempty" jsonschema:"Running sandboxes whose live policy update failed."`
	Unreached []string            `json:"unreached,omitempty" jsonschema:"Hosts that could not be reached."`
}
