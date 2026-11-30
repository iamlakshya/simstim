package client

import (
	"context"
	"errors"
)

// StoppedError is the error of a change that a cancel or a timeout came
// before: nothing was changed. It is a UserError, of KindCancelled after a
// cancel, and it is the context's error too, for errors.Is.
type StoppedError struct {
	*UserError
	Err error
}

// Unwrap gives the UserError and the context's error.
func (e *StoppedError) Unwrap() []error { return []error{e.UserError, e.Err} }

// stoppedBefore is the StoppedError of what, which err stopped.
func stoppedBefore(what string, err error) error {
	ue := &UserError{Msg: "cancelled before it could " + what + "; nothing was changed", Hint: "Run the command again.", Code: "cancelled", Kind: KindCancelled}
	if errors.Is(err, context.DeadlineExceeded) {
		ue = &UserError{Msg: "timed out before it could " + what + "; nothing was changed", Hint: "Run the command again.", Code: "timeout"}
	}
	return &StoppedError{UserError: ue, Err: err}
}

// PolicyLayer holds per-profile or per-repository sandbox, network and
// classifier overrides in config.toml ([profiles.<name>] and [repos."<name>"]).
// Lock is decoded only so config check can reject locks in narrower layers
// with code layer_key.
type PolicyLayer struct {
	Sandbox    PolicySandbox       `toml:"sandbox,omitempty"`
	Network    PolicyNetwork       `toml:"network,omitempty"`
	Classifier *ClassifierSettings `toml:"classifier,omitempty"`
	Lock       *LockSettings       `toml:"lock,omitempty"`
}

// PolicySandbox holds sandbox fields allowed in a profile or repository layer.
type PolicySandbox struct {
	Preset          string            `toml:"preset,omitempty"`
	Profile         string            `toml:"profile,omitempty"`
	Wall            string            `toml:"wall,omitempty"`
	Paste           string            `toml:"paste,omitempty"`
	PackageManagers string            `toml:"package_managers,omitempty"`
	CPUs            int               `toml:"cpus,omitempty"`
	Memory          string            `toml:"memory,omitempty"`
	DiskMax         string            `toml:"disk_max,omitempty"`
	Checkpoints     *int              `toml:"checkpoints,omitempty"`
	IdleStop        string            `toml:"idle_stop,omitempty"`
	IdleKeepMemory  *bool             `toml:"idle_keep_memory,omitempty"`
	Env             map[string]string `toml:"env,omitempty"`
	KeepCaches      *bool             `toml:"keep_caches,omitempty"`
	Decoys          *bool             `toml:"decoys,omitempty"`
	Caches          []string          `toml:"caches,omitempty"`
	CopyIn          []string          `toml:"copy_in,omitempty"`
	CopyMax         string            `toml:"copy_max,omitempty"`
	SeedMax         string            `toml:"seed_max,omitempty"`
	Image           string            `toml:"image,omitempty"`
	System          string            `toml:"system,omitempty"`
	Sudo            bool              `toml:"sudo,omitempty"`
	Docker          bool              `toml:"docker,omitempty"`
	Push            bool              `toml:"push,omitempty"`
	Shell           string            `toml:"shell,omitempty"`
	Keep            []string          `toml:"keep,omitempty"`
	PullMax         string            `toml:"pull_max,omitempty"`
	CPMax           string            `toml:"cp_max,omitempty"`
	MaxRun          string            `toml:"max_run,omitempty"`
	Mounts          []string          `toml:"mounts,omitempty"`
	Secrets         []string          `toml:"secrets,omitempty"`
	SSHKeys         []string          `toml:"ssh_keys,omitempty"`
	Include         []string          `toml:"include,omitempty"`
	Host            any               `toml:"host,omitempty"`
}

// PolicyNetwork holds network fields allowed in a profile, repository or host layer.
type PolicyNetwork struct {
	// Allow lists extra network destinations allowed by this layer.
	Allow []string `toml:"allow,omitempty"`
	// Deny lists network destinations refused by this layer (deny wins).
	Deny []string `toml:"deny,omitempty"`
	// Push lists git repositories ("host/owner/repo") allowed for session branch pushes.
	Push []string `toml:"push,omitempty"`
	// Unknown sets the unknown-host action ("ask", "deny", "allow" or "classify").
	Unknown string `toml:"unknown,omitempty"`
	// LAN controls whether private LAN ranges are allowed under open access.
	LAN *bool `toml:"lan,omitempty"`
	// Hold sets how long explicit flows wait under network.unknown = "ask".
	Hold string `toml:"hold,omitempty"`
	// AskOpen sets how long a held request stays open after waiting flows end.
	AskOpen string `toml:"ask_open,omitempty"`
	// MinReleaseAge sets the minimum package release age ("0d" to "365d").
	MinReleaseAge string `toml:"min_release_age,omitempty"`
	// ModelBudget caps total model tokens for sessions in this layer.
	ModelBudget int64 `toml:"model_budget,omitempty"`
	// UploadBudget caps bytes uploaded per host per hour ("0" disables).
	UploadBudget string `toml:"upload_budget,omitempty"`
	// ModelTools grants extra server-side tools per model provider host.
	ModelTools map[string][]string `toml:"model_tools,omitempty"`
}

// ClassifierSettings holds [classifier] fields for a policy layer (spec 8.3).
type ClassifierSettings struct {
	// Judge chooses the destination classifier: "none" (default), "model" or "command".
	Judge string `toml:"judge,omitempty"`
	// Endpoint is the base URL of a model judge, such as `http://127.0.0.1:11434/v1`.
	Endpoint string `toml:"endpoint,omitempty"`
	// Model names the judge model on Endpoint.
	Model string `toml:"model,omitempty"`
	// Key names a secret from [secrets] sent to Endpoint.
	Key string `toml:"key,omitempty"`
	// Command is the command run when judge = "command".
	Command string `toml:"command,omitempty"`
	// Unsure chooses what happens when the judge is unsure: "ask" or "deny".
	Unsure string `toml:"unsure,omitempty"`
	// MaxScope caps the scope a judge may grant: "once" or "session".
	MaxScope string `toml:"max_scope,omitempty"`
	// Timeout caps how long one judge decision may take, such as "8s".
	Timeout string `toml:"timeout,omitempty"`
	// Rate caps judge decisions per minute per session.
	Rate *int `toml:"rate,omitempty"`
	// RDAP toggles RDAP domain-age lookups by the classifier.
	RDAP *bool `toml:"rdap,omitempty"`
	// Popularity sets the popularity signal mode for the classifier.
	Popularity string `toml:"popularity,omitempty"`
}

// LockSettings holds locked values and denies in [lock] or [host.lock]
// (isolation spec 8.2 rule 4, 8.3).
type LockSettings struct {
	// Deny locks network destinations at the top level of [lock].
	Deny []string `toml:"deny,omitempty"`
	// Sandbox locks sandbox settings so no narrower layer may change them.
	Sandbox *LockSandboxSettings `toml:"sandbox,omitempty"`
	// Network locks network settings and denies so no narrower layer may open them.
	Network *LockNetworkSettings `toml:"network,omitempty"`
	// Classifier locks classifier settings so no narrower layer may change them.
	Classifier *ClassifierSettings `toml:"classifier,omitempty"`
}

// LockSandboxSettings holds sandbox keys that [lock] or [host.lock] may lock.
type LockSandboxSettings struct {
	// Wall locks sandbox.wall to a fixed level.
	Wall string `toml:"wall,omitempty"`
	// Preset locks sandbox.preset ("locked", "balanced" or "open").
	Preset string `toml:"preset,omitempty"`
	// System locks sandbox.system ("reset" or "keep").
	System string `toml:"system,omitempty"`
	// Paste locks sandbox.paste ("images-and-pdf" or "any").
	Paste string `toml:"paste,omitempty"`
	// PackageManagers locks sandbox.package_managers ("guarded", "strict" or "off").
	PackageManagers string `toml:"package_managers,omitempty"`
	// Sudo locks sandbox.sudo.
	Sudo *bool `toml:"sudo,omitempty"`
	// Docker locks sandbox.docker.
	Docker *bool `toml:"docker,omitempty"`
	// Push locks sandbox.push.
	Push *bool `toml:"push,omitempty"`
	// Checkpoints locks sandbox.checkpoints.
	Checkpoints *int `toml:"checkpoints,omitempty"`
	// Decoys locks sandbox.decoys.
	Decoys *bool `toml:"decoys,omitempty"`
	// Host is not allowed in [lock] and is refused by config check with host_rule_layer.
	Host any `toml:"host,omitempty"`
}

// LockNetworkSettings holds network keys that [lock] or [host.lock] may lock.
type LockNetworkSettings struct {
	// Deny locks network destinations so no narrower layer or live grant may allow them.
	Deny []string `toml:"deny,omitempty"`
	// Unknown locks network.unknown ("ask", "deny", "allow" or "classify").
	Unknown string `toml:"unknown,omitempty"`
	// LAN locks network.lan.
	LAN *bool `toml:"lan,omitempty"`
	// MinReleaseAge locks network.min_release_age.
	MinReleaseAge string `toml:"min_release_age,omitempty"`
	// UploadBudget locks network.upload_budget.
	UploadBudget string `toml:"upload_budget,omitempty"`
	// ModelBudget locks network.model_budget.
	ModelBudget *int64 `toml:"model_budget,omitempty"`
}
