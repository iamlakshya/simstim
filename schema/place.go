package schema

// HostPlace holds per-host [host.place] placement overrides from hosts.toml.
type HostPlace struct {
	Cost         string   `json:"cost,omitempty" jsonschema:"Wake cost override: free or paid."`
	Features     []string `json:"features,omitempty" jsonschema:"Capabilities offered for new auto --need."`
	Mandatory    []string `json:"mandatory,omitempty" jsonschema:"Features a request must name with --need before new auto picks this host."`
	MaxSandboxes int      `json:"max_sandboxes,omitempty" jsonschema:"Maximum sandboxes new auto may place on this host at once."`
	Pool         *bool    `json:"pool,omitempty" jsonschema:"Whether new auto may pick this host."`
}

// PlaceNeed describes the sandbox requirements evaluated by `new auto --dry-run --json`.
type PlaceNeed struct {
	Memory   int64    `json:"memory" jsonschema:"Requested session memory in bytes."`
	CPUs     int      `json:"cpus,omitempty" jsonschema:"Requested CPU count."`
	Disk     int64    `json:"disk,omitempty" jsonschema:"Requested disk space in bytes."`
	Arch     string   `json:"arch,omitempty" jsonschema:"Requested CPU architecture."`
	MinLevel string   `json:"min_level,omitempty" jsonschema:"Minimum sandbox wall level."`
	Image    string   `json:"image,omitempty" jsonschema:"Requested session image reference."`
	Runtime  []string `json:"runtime,omitempty" jsonschema:"Required runtime artefact digests."`
}

// PlaceCandidate is one pool host evaluated by `new auto --dry-run --json`.
type PlaceCandidate struct {
	Host         string `json:"host" jsonschema:"Saved host name."`
	Level        string `json:"level,omitempty" jsonschema:"Observed or cached sandbox wall level."`
	RoomBytes    int64  `json:"room_bytes,omitempty" jsonschema:"Effective free session memory in bytes."`
	RTTMs        int64  `json:"rtt_ms,omitempty" jsonschema:"Measured bridge round-trip time in milliseconds."`
	Wake         string `json:"wake" jsonschema:"Wake class: awake, free, paid or none."`
	Verdict      string `json:"verdict" jsonschema:"Evaluation verdict: fit, skipped or rejected."`
	Reason       string `json:"reason,omitempty" jsonschema:"Why this host was ranked, skipped or rejected."`
	Warning      string `json:"warning,omitempty" jsonschema:"Non-fatal warning such as prepared-host drift."`
	ImageCached  bool   `json:"image_cached,omitempty" jsonschema:"Whether the requested image is already cached on this host."`
	NeedsRuntime bool   `json:"needs_runtime,omitempty" jsonschema:"Whether microvm runtime artefacts will be installed before start."`
}

// PlaceDryRun is the output of `new auto --dry-run --json`.
type PlaceDryRun struct {
	V          int              `json:"v" jsonschema:"Schema version number (1)."`
	Need       PlaceNeed        `json:"need" jsonschema:"Requirements evaluated against the host pool."`
	Chosen     string           `json:"chosen,omitempty" jsonschema:"Host name that would be selected, or empty when no host fits."`
	Reason     string           `json:"reason,omitempty" jsonschema:"Why the chosen host ranked first."`
	Candidates []PlaceCandidate `json:"candidates" jsonschema:"Evaluated hosts in ranked order followed by skipped or rejected hosts."`
}
