package client

import (
	"fmt"
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// HostSandbox overrides [sandbox] defaults from config.toml for sessions on
// one host in hosts.toml.
type HostSandbox struct {
	// Wall overrides sandbox.wall from config.toml for sessions on this host:
	// "auto", "process", "gvisor", "microvm" or "none". Cannot lower the host's
	// wall_floor.
	Wall string `toml:"wall,omitempty"`
	// Preset overrides sandbox.preset for sessions on this host.
	Preset string `toml:"preset,omitempty"`
	// Profile names a [profiles.<name>] table for sessions on this host.
	Profile string `toml:"profile,omitempty"`
	// Paste overrides sandbox.paste for sessions on this host.
	Paste string `toml:"paste,omitempty"`
	// PackageManagers overrides sandbox.package_managers for sessions on this host.
	PackageManagers string `toml:"package_managers,omitempty"`
	// CPUs caps the CPU quota of new sessions on this host.
	CPUs int `toml:"cpus,omitempty"`
	// Memory caps the memory of new sessions on this host, such as "4G".
	Memory string `toml:"memory,omitempty"`
	// DiskMax sets the session disk cap for walled sessions on this host, such as "10G".
	DiskMax string `toml:"disk_max,omitempty"`
	// Checkpoints overrides sandbox.checkpoints for microvm sessions on this host (0 turns checkpoints off).
	Checkpoints *int `toml:"checkpoints,omitempty"`
	// IdleStop overrides sandbox.idle_stop from config.toml for this host.
	IdleStop string `toml:"idle_stop,omitempty"`
	// IdleKeepMemory overrides sandbox.idle_keep_memory from config.toml for this host.
	IdleKeepMemory *bool `toml:"idle_keep_memory,omitempty"`
	// Env sets non-secret environment variables for new sessions on this host.
	Env map[string]string `toml:"env,omitempty"`
	// CopyIn lists laptop paths (or laptop:guest pairs) copied into new
	// sessions on this host at start.
	CopyIn []string `toml:"copy_in,omitempty"`
	// CopyMax overrides sandbox.copy_max for this host.
	CopyMax string `toml:"copy_max,omitempty"`
	// SeedMax overrides sandbox.seed_max for this host.
	SeedMax string `toml:"seed_max,omitempty"`
	// KeepCaches overrides sandbox.keep_caches from config.toml for this host.
	KeepCaches *bool `toml:"keep_caches,omitempty"`
	// Decoys overrides sandbox.decoys from config.toml for this host.
	Decoys *bool `toml:"decoys,omitempty"`
	// Caches adds relative cache paths under /home/agent, or drops one with
	// a leading "!", layered on top of sandbox.caches from config.toml.
	Caches []string `toml:"caches,omitempty"`
	// Image overrides sandbox.image for microvm sessions on this host.
	Image string `toml:"image,omitempty"`
	// System overrides sandbox.system ("reset" or "keep") for microvm sessions on this host.
	System string `toml:"system,omitempty"`
	// Sudo enables passwordless sudo inside microvm sessions on this host.
	Sudo *bool `toml:"sudo,omitempty"`
	// Docker enables dockerd inside microvm sessions on this host.
	Docker *bool `toml:"docker,omitempty"`
	// Push enables git push inside sessions on this host.
	Push *bool `toml:"push,omitempty"`
	// Shell overrides sandbox.shell for sessions on this host.
	Shell string `toml:"shell,omitempty"`
	// Keep adds relative home files to keep across starts on this host.
	Keep []string `toml:"keep,omitempty"`
	// PullMax overrides sandbox.pull_max for sessions on this host.
	PullMax string `toml:"pull_max,omitempty"`
	// CPMax overrides sandbox.cp_max for sessions on this host.
	CPMax string `toml:"cp_max,omitempty"`
	// MirrorPrivate overrides sandbox.mirror_private for sessions on this host ("skip" or "refuse").
	MirrorPrivate string `toml:"mirror_private,omitempty"`
	// MaxRun overrides sandbox.max_run from config.toml for this host.
	MaxRun string `toml:"max_run,omitempty"`
	// SSHKeys adds SSH key names from [secrets] (with kind = "ssh-key"), or
	// drops an inherited key with a leading "!", layered on top of
	// sandbox.ssh_keys from config.toml.
	SSHKeys []string `toml:"ssh_keys,omitempty"`
	// Mounts adds extra host folders mounted into sandboxes on this host.
	Mounts []string `toml:"mounts,omitempty"`
	// Secrets adds secret names from [secrets] for sessions on this host.
	Secrets []string `toml:"secrets,omitempty"`
	// Include adds repository files copied into clones on this host.
	Include []string `toml:"include,omitempty"`
	// Host is invalid in [host.sandbox] and caught by config check with layer_key.
	Host any `toml:"host,omitempty"`
}

func boolPtr(v bool) *bool    { return &v }
func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }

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
	Sudo            *bool             `toml:"sudo,omitempty"`
	Docker          *bool             `toml:"docker,omitempty"`
	Push            *bool             `toml:"push,omitempty"`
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
	ModelBudget *int64 `toml:"model_budget,omitempty"`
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

func normalizeNetworkPush(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		pt, err := ParsePushTarget(entry)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(out, func(existing string) bool {
			return strings.EqualFold(existing, pt.Canonical)
		}) {
			out = append(out, pt.Canonical)
		}
	}
	return out, nil
}

func normalizeNetworkModelTools(raw map[string][]string) (map[string][]string, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	out := make(map[string][]string, len(raw))
	for host, tools := range raw {
		nh, err := api.NormalizeModelToolHost(host)
		if err != nil {
			return nil, &UserError{Msg: err.Error(), Hint: configCheckHint(), Code: "model_tools_invalid", Kind: KindUsage}
		}
		for _, tool := range tools {
			name := strings.TrimSpace(tool)
			if !api.ValidModelToolGrant(name) {
				return nil, &UserError{
					Msg:  fmt.Sprintf("unknown model tool grant %q for %s", tool, nh),
					Hint: "Use web_fetch, web_search, code_execution, mcp, url_content or files.",
					Code: "model_tools_invalid",
					Kind: KindUsage,
				}
			}
			if !slices.Contains(out[nh], name) {
				out[nh] = append(out[nh], name)
			}
		}
	}
	return out, nil
}
