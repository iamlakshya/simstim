package api

import (
	"slices"
	"time"
)

// LayerKind identifies one policy layer in precedence order (isolation spec 8.2).
type LayerKind string

// Policy layer kinds ordered broadest to narrowest (isolation spec 8.2).
const (
	LayerBuiltin  LayerKind = "builtin"
	LayerAll      LayerKind = "all"
	LayerHost     LayerKind = "host"
	LayerRepo     LayerKind = "repo"
	LayerRepoFile LayerKind = "repo_file"
	LayerProfile  LayerKind = "profile"
	LayerSession  LayerKind = "session"
	LayerLockdown LayerKind = "lockdown"
)

var validDoors = []string{
	string(DoorNet),
	string(DoorPush),
	string(DoorMount),
	string(DoorSecret),
	string(DoorSSHKey),
	string(DoorPort),
	string(DoorPaste),
	string(DoorDevice),
}

// ValidDoors returns a defensive copy of every policy door word in stable
// display order.
func ValidDoors() []string {
	return slices.Clone(validDoors)
}

// IsValidDoor reports whether door is one of the known policy door words.
func IsValidDoor(door string) bool {
	return slices.Contains(validDoors, door)
}

// Rule is a single allow or deny rule from one policy layer (spec 8.2, 9.1).
// ID is deterministic ("g" + 6 lower-case base32 chars of SHA-256 over layer
// kind, layer name, action, door, target and mode).
type Rule struct {
	ID        string     `json:"id"`
	Action    string     `json:"action"` // "allow" or "deny"
	Door      string     `json:"door"`   // "net", "push", "mount", ...
	Target    string     `json:"target"`
	Mode      string     `json:"mode,omitempty"`
	Layer     LayerKind  `json:"layer"`
	LayerName string     `json:"layer_name,omitempty"`
	Locked    bool       `json:"locked,omitempty"`
	Once      bool       `json:"once,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Source    string     `json:"source,omitempty"`
	Tools     []string   `json:"tools,omitempty"`
}

// LayerSandbox holds the [sandbox] settings that any policy layer may set.
// Pointer fields distinguish "unset" from explicit false/zero during merges.
type LayerSandbox struct {
	Wall            string            `json:"wall,omitempty"`
	Preset          string            `json:"preset,omitempty"`
	Profile         string            `json:"profile,omitempty"`
	System          string            `json:"system,omitempty"`
	Image           string            `json:"image,omitempty"`
	DiskMax         string            `json:"disk_max,omitempty"`
	Checkpoints     *int              `json:"checkpoints,omitempty"`
	IdleStop        string            `json:"idle_stop,omitempty"`
	IdleKeepMemory  *bool             `json:"idle_keep_memory,omitempty"`
	Paste           string            `json:"paste,omitempty"`
	PullMax         string            `json:"pull_max,omitempty"`
	CPMax           string            `json:"cp_max,omitempty"`
	Docker          *bool             `json:"docker,omitempty"`
	Sudo            *bool             `json:"sudo,omitempty"`
	Push            *bool             `json:"push,omitempty"`
	PackageManagers string            `json:"package_managers,omitempty"`
	Shell           string            `json:"shell,omitempty"`
	CPUs            *int              `json:"cpus,omitempty"`
	Memory          string            `json:"memory,omitempty"`
	CopyMax         string            `json:"copy_max,omitempty"`
	SeedMax         string            `json:"seed_max,omitempty"`
	KeepCaches      *bool             `json:"keep_caches,omitempty"`
	Decoys          *bool             `json:"decoys,omitempty"`
	MaxRun          string            `json:"max_run,omitempty"`
	Host            []string          `json:"host,omitempty"`
	Mounts          []string          `json:"mounts,omitempty"`
	Secrets         []string          `json:"secrets,omitempty"`
	SSHKeys         []string          `json:"ssh_keys,omitempty"`
	Include         []string          `json:"include,omitempty"`
	Keep            []string          `json:"keep,omitempty"`
	CopyIn          []string          `json:"copy_in,omitempty"`
	Caches          []string          `json:"caches,omitempty"`
	Env             map[string]string `json:"env,omitempty"`
}

// LayerNetwork holds the [network] settings that any policy layer may set.
type LayerNetwork struct {
	Allow         []string            `json:"allow,omitempty"`
	Deny          []string            `json:"deny,omitempty"`
	Push          []string            `json:"push,omitempty"`
	Unknown       string              `json:"unknown,omitempty"`
	LAN           *bool               `json:"lan,omitempty"`
	Hold          string              `json:"hold,omitempty"`
	AskOpen       string              `json:"ask_open,omitempty"`
	UploadBudget  string              `json:"upload_budget,omitempty"`
	MinReleaseAge string              `json:"min_release_age,omitempty"`
	ModelBudget   *int64              `json:"model_budget,omitempty"`
	ModelTools    map[string][]string `json:"model_tools,omitempty"`
}

// LayerClassifier holds the [classifier] settings that a policy layer may set.
type LayerClassifier struct {
	Judge      string `json:"judge,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	Model      string `json:"model,omitempty"`
	Key        string `json:"key,omitempty"`
	Command    string `json:"command,omitempty"`
	Unsure     string `json:"unsure,omitempty"`
	MaxScope   string `json:"max_scope,omitempty"`
	Timeout    string `json:"timeout,omitempty"`
	Rate       *int   `json:"rate,omitempty"`
	RDAP       *bool  `json:"rdap,omitempty"`
	Popularity string `json:"popularity,omitempty"`
}

// Lock holds values and denies in [lock] or [host.lock] that no narrower layer
// may override (isolation spec 8.2 rule 4).
type Lock struct {
	Sandbox    *LayerSandbox    `json:"sandbox,omitempty"`
	Network    *LayerNetwork    `json:"network,omitempty"`
	Classifier *LayerClassifier `json:"classifier,omitempty"`
	Deny       []string         `json:"deny,omitempty"`
}

// Layer is one source of policy settings and rules in the 6-layer stack
// (isolation spec 8.2).
type Layer struct {
	Kind       LayerKind        `json:"kind"`
	Name       string           `json:"name,omitempty"`
	Sandbox    *LayerSandbox    `json:"sandbox,omitempty"`
	Network    *LayerNetwork    `json:"network,omitempty"`
	Classifier *LayerClassifier `json:"classifier,omitempty"`
	Lock       *Lock            `json:"lock,omitempty"`
	Rules      []Rule           `json:"rules,omitempty"`
}

// Policy is the merged effective policy produced by merging an ordered slice
// of Layers, recording each winning scalar value's origin layer and active locks.
type Policy struct {
	Sandbox      LayerSandbox      `json:"sandbox"`
	Network      LayerNetwork      `json:"network"`
	Classifier   LayerClassifier   `json:"classifier"`
	Locks        []Rule            `json:"locks,omitempty"`
	Rules        []Rule            `json:"rules,omitempty"`
	ValueSources map[string]string `json:"value_sources,omitempty"`
	LockedKeys   map[string]string `json:"locked_keys,omitempty"`
	WallNotice   string            `json:"wall_notice,omitempty"`
	LayersHash   string            `json:"layers_hash,omitempty"`
	Layers       []Layer           `json:"layers,omitempty"`
}
