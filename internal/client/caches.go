package client

import (
	"slices"
	"strings"

	"github.com/iamlakshya/simstim/internal/sandbox"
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
	Host []string `toml:"host,omitempty"`
}

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

// CheckCacheRules validates a layer's sandbox.caches rules and returns a
// UserError with code "cache_path_invalid" when any rule is invalid or refused.
func CheckCacheRules(rules []string) error {
	if err := sandbox.ValidateCacheRules(rules); err != nil {
		msg, hint := splitCacheError(err.Error())
		return &UserError{
			Msg:  msg,
			Hint: hint,
			Code: "cache_path_invalid",
			Kind: KindUsage,
		}
	}
	return nil
}

// ResolveCacheConfig merges built-in defaults, config.toml, hosts.toml and any
// session overrides into the effective keep flag and ordered rule list.
func ResolveCacheConfig(s Settings, h Host, sessionKeep *bool, sessionRules []string) (keep bool, rules []string, err error) {
	keep = true
	if s.Sandbox.KeepCaches != nil {
		keep = *s.Sandbox.KeepCaches
	}
	if h.Sandbox != nil && h.Sandbox.KeepCaches != nil {
		keep = *h.Sandbox.KeepCaches
	}
	if sessionKeep != nil {
		keep = *sessionKeep
	}

	var hostRules []string
	if h.Sandbox != nil {
		hostRules = h.Sandbox.Caches
	}
	merged := make([]string, 0, len(s.Sandbox.Caches)+len(hostRules)+len(sessionRules))
	merged = append(merged, s.Sandbox.Caches...)
	merged = append(merged, hostRules...)
	merged = append(merged, sessionRules...)
	if err := CheckCacheRules(merged); err != nil {
		return false, nil, err
	}
	if _, err := sandbox.ResolveCaches(keep, merged); err != nil {
		msg, hint := splitCacheError(err.Error())
		return false, nil, &UserError{
			Msg:  msg,
			Hint: hint,
			Code: "cache_path_invalid",
			Kind: KindUsage,
		}
	}
	return keep, slices.Clone(merged), nil
}

// withCacheSettings fills and validates a walled session's kept-cache settings
// from config.toml and hosts.toml (spec 17.5). Unwalled sessions without
// explicit cache fields stay untouched for older helpers.
func (c *Conn) withCacheSettings(a NewArgs) (NewArgs, error) {
	walled := a.Wall != "" && a.Wall != "none"
	if !walled && a.KeepCaches == nil && len(a.Caches) == 0 {
		return a, nil
	}
	s := LoadSettings()
	keep, rules, err := ResolveCacheConfig(s, c.Host, a.KeepCaches, a.Caches)
	if err != nil {
		return a, err
	}
	a.KeepCaches = boolPtr(keep)
	a.Caches = rules
	return a, nil
}

func splitCacheError(raw string) (msg, hint string) {
	if before, after, ok := strings.Cut(raw, ". Try: "); ok {
		return before, after
	}
	return raw, "Check sandbox.caches in config.toml or hosts.toml."
}
