// Package client is the laptop side: hosts, SSH, installing the host helper,
// the bridge connection and the attach pump.
package client

import (
	"runtime"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/supply/sigstore"
)

// Host is one saved host.
type Host struct {
	// Name names the host in commands, as in `attach <name>/<session>`.
	Name string `toml:"name"`
	// SSH says how to reach the host: a Host alias from your SSH config, or
	// user@host[:port].
	SSH string `toml:"ssh"`
	// SSHConfig adds an SSH config file to read as well, for example a repo's
	// own.
	SSHConfig string `toml:"ssh_config,omitempty"`
	// Labels tags the host with key-value pairs of your own, for example
	// provider = "gcp".
	Labels map[string]string `toml:"labels,omitempty"`
	// Provider names a script that starts and stops the host. Optional.
	Provider *Provider `toml:"provider,omitempty"`
	// Machine records the VM, container or sandbox that `host create` made
	// for this host. Hosts you added yourself have none.
	Machine *Machine `toml:"machine,omitempty"`
	// Secrets lists secrets from config.toml that every new session on this
	// host gets, for example ["ANTHROPIC_API_KEY"]. `new --secret` adds more.
	Secrets []string `toml:"secrets,omitempty"`
	// WallFloor is the weakest sandbox level that new sessions on this host
	// may get: "none", "process", "gvisor" or "microvm".
	WallFloor string `toml:"wall_floor,omitempty" json:"-"`
	// Trusted marks a host where you control root (defaults to false;
	// required for sandbox SSH keys unless `on_hosts` names the host,
	// shown in `host show` and changed with `host set <host> trusted=true`).
	Trusted bool `toml:"trusted,omitempty" json:"-"`
	// Repos sets the default folder on this host where repositories live, such
	// as "~/src".
	Repos string `toml:"repos,omitempty" json:"-"`
	// Sandbox holds per-host defaults for session sizes, environment variables,
	// laptop copies and kept caches. Host settings win over config.toml's
	// [sandbox] table, and command-line flags win over both.
	Sandbox *HostSandbox `toml:"sandbox,omitempty" json:"-"`
	// Network holds per-host network policy overrides ([host.network]).
	Network *PolicyNetwork `toml:"network,omitempty" json:"-"`
	// Classifier holds per-host classifier overrides ([host.classifier]).
	Classifier *ClassifierSettings `toml:"classifier,omitempty" json:"-"`
	// Lock holds host-level locked values and denies ([host.lock]) that no
	// narrower layer may override.
	Lock *LockSettings `toml:"lock,omitempty" json:"-"`
	// Prepared caches the wall level, runtime label, architecture and memory
	// measured at the last `host add` or `host prepare`. The client probes again
	// when it is missing.
	Prepared *HostPrepared `toml:"prepared,omitempty" json:"-"`
	// Place configures how `new auto` treats this host: pool membership,
	// advertised and mandatory features, wake cost and sandbox cap ([host.place]).
	Place *HostPlace `toml:"place,omitempty" json:"-"`
}

// Settings are the user's preferences, from config.toml. The comments on its
// fields are the config reference: cmd/docgen turns them into
// docs/reference/config.md.
type Settings struct {
	// UI holds the launcher's look and feel.
	UI struct {
		// Motion turns the launcher's animation on or off: "auto" (off inside
		// SSH sessions, Emacs and JetBrains terminals, and with NO_COLOR or
		// TERM=dumb), "on" or "off".
		Motion string `toml:"motion"`
	} `toml:"ui"`
	// Attach holds what happens while you are attached to a session.
	Attach struct {
		// DetachKey leaves the session and keeps it running. Press it twice to
		// send it to the agent.
		DetachKey string `toml:"detach_key"`
		// ImagePasteKey uploads the image on the clipboard to the host and
		// pastes its path. Without an image, the key goes to the agent.
		ImagePasteKey string `toml:"image_paste_key"`
		// Scrollback says what happens to the terminal's scrollback when you
		// attach again: "keep" replays what you missed after what you saw,
		// "clear" starts from a clean screen.
		Scrollback string `toml:"scrollback"`
	} `toml:"attach"`
	// Agents holds how agents start.
	Agents struct {
		// Inline starts each agent that has one in its inline mode, where it
		// draws in the terminal's normal screen, so your terminal keeps its
		// scrollback: Claude Code's classic renderer, Codex with
		// --no-alt-screen. Off by default, so each agent starts as its own
		// defaults say. `new --inline` does it for one session.
		Inline bool `toml:"inline"`
	} `toml:"agents"`
	// Sessions holds what new sessions get.
	Sessions struct {
		// MemoryMax caps the memory of each new session, with everything it
		// starts. "auto" gives the default: the host's session limit on an
		// unwalled session, or the agent default (4 GiB) capped at the host's
		// session ceiling on a sandbox. A size is a number and a unit in powers
		// of 1024, such as "512M", "4G", "4GiB" or "1.5G", from 256M. An
		// unwalled session lowers a size above the host's limit to that limit;
		// a sandbox refuses an explicit size that does not fit.
		// `new --memory-max` sets it for one session.
		MemoryMax string `toml:"memory_max"`
		// Pull sets what happens on detach or exit of `run` when `--sync` is
		// not on: "ask" (prompt y/N, the default), "auto" (pull straight into
		// the session branch) or "never". `run --pull` overrides it for one
		// run.
		Pull string `toml:"pull"`
		// Editor sets the default editor for `open`: "code" (VS Code),
		// "cursor" (Cursor) or "zed" (Zed). Leave empty to pick the first one
		// on your PATH. `open --editor` overrides it for one run.
		Editor string `toml:"editor"`
		// ForwardPorts sets whether listening TCP ports in a session are
		// forwarded automatically to 127.0.0.1 while you are attached:
		// "attached" (the default) or "off".
		ForwardPorts string `toml:"forward_ports"`
	} `toml:"sessions"`
	// Sandbox holds defaults for walled sessions: wall level, paste types, sizes,
	// environment variables, files copied from this laptop and repository seeds.
	Sandbox struct {
		// Wall sets the default isolation wall for new sessions: "auto" (use
		// each host's wall floor, or the strongest level the host probes when
		// unpinned), "process", "gvisor", "microvm" or "none". A value weaker
		// than a host's floor is raised to the floor with a notice. Running at
		// "none" or below a host's floor requires `new --downgrade`.
		Wall string `toml:"wall"`
		// Preset picks the default network allowlist for walled sessions:
		// "locked", "balanced" or "open" (the default).
		Preset string `toml:"preset"`
		// Profile names a [profiles.<name>] table in config.toml that every
		// new walled session uses unless --profile names another.
		Profile string `toml:"profile"`
		// Paste sets which file types image paste and drag-and-drop may upload
		// into a walled session: "images-and-pdf" (PNG, JPEG, GIF, WebP and
		// PDF only, the default) or "any". The paste guard still refuses
		// private files and clipboard-written paths in either mode.
		Paste string `toml:"paste"`
		// PackageManagers controls the settings that guest init writes for
		// package managers inside a sandbox: "guarded" (minimum release age,
		// no dependency install scripts for npm, pnpm, Yarn and Bun, and Go
		// proxy settings), "strict" (also blocks pip and uv source builds), or
		// "off".
		PackageManagers string `toml:"package_managers"`
		// CPUs caps the CPU quota of each new session through systemd (100% per
		// CPU). 0 uses the agent's default on walled sessions and leaves
		// unwalled sessions unbounded. `new --cpus` overrides it.
		CPUs int `toml:"cpus"`
		// Memory caps the memory of each new session, such as "4G" or "auto".
		// When unset or "auto", a sandbox uses the agent default (4 GiB) capped
		// at the host's session ceiling. `new --memory` overrides it.
		Memory string `toml:"memory"`
		// DiskMax sets the session disk cap for a walled session, such as "10G":
		// a hard cap on microvm sandboxes, and a soft folder cap on process walls.
		// The supervisor also stops a session when host free space falls below 5%.
		DiskMax string `toml:"disk_max"`
		// Checkpoints sets how many reflinked disk checkpoints a microvm sandbox
		// keeps after completed turns when the filesystem supports reflinks
		// (default 10). Set to 0 to turn checkpoints off.
		Checkpoints *int `toml:"checkpoints"`
		// IdleStop stops a walled session after this long with no client attached
		// and no agent work (for example "30m" or "2h"), or "never". Off by
		// default; on microvm sandboxes idle_stop saves guest memory to disk by
		// default unless idle_keep_memory = false.
		IdleStop string `toml:"idle_stop"`
		// IdleKeepMemory saves a microvm's memory to disk when idle_stop fires so
		// attach or resume picks up running processes. Defaults to true on microvm
		// sandboxes; set to false for a cold idle stop.
		IdleKeepMemory *bool `toml:"idle_keep_memory"`
		// Env sets non-secret environment variables for each new session,
		// replacing guest init defaults for those names. A name listed in
		// [secrets] is refused with env_is_secret. `new --env` and `--env-file`
		// override it.
		Env map[string]string `toml:"env"`
		// KeepCaches keeps package and build caches across starts of a
		// sandbox, inside that sandbox only.
		KeepCaches *bool `toml:"keep_caches"`
		// Decoys plants fresh fake credential files in a walled session's home
		// on each start and registers their values as tripwires in the egress
		// process (default true). Setting false in any layer disables decoys
		// and a later true cannot turn them back on.
		Decoys *bool `toml:"decoys"`
		// Caches adds relative paths under /home/agent, or drops one with "!".
		Caches []string `toml:"caches"`
		// CopyIn lists laptop paths (or laptop:guest pairs) copied into each
		// new session at start over SFTP. Paths under your home land under
		// /home/agent; other paths land under /mnt/<name>. `new --copy` adds more.
		CopyIn []string `toml:"copy_in"`
		// CopyMax caps the total bytes copied by copy_in and --copy at one
		// start (default "64M").
		CopyMax string `toml:"copy_max"`
		// SeedMax caps the size of each git bundle created by --seed (default
		// "512M").
		SeedMax string `toml:"seed_max"`
		// Image names the OCI image reference or saved image for walled
		// sessions (`process`, `gvisor`, `microvm`). `new --image` overrides it.
		Image string `toml:"image"`
		// ImagePolicy requires OCI session images to carry a verified cosign
		// signature before they are pinned in images.lock or started. Leave
		// empty to trust each image's first resolved digest.
		ImagePolicy ImagePolicySettings `toml:"image_policy"`
		// System says whether a microvm's root filesystem resets at each start
		// ("reset", the default) or keeps its changes on the session disk
		// ("keep"). `new --keep-system` sets "keep" for one session.
		System string `toml:"system"`
		// Sudo lets the user `agent` run sudo without a password inside a
		// microvm sandbox. Refused on process and gvisor walls with sudo_wall.
		Sudo *bool `toml:"sudo"`
		// Docker starts the image's dockerd on first use inside a microvm
		// sandbox and adds `agent` to the docker group. `new --docker` turns
		// it on for one session. Refused on process and gvisor walls with
		// docker_wall.
		Docker *bool `toml:"docker"`
		// Shell names the shell started by `shell` inside a sandbox, such as
		// "/bin/bash" or "zsh". Leave empty to use the sandbox's login shell.
		Shell string `toml:"shell"`
		// Keep lists relative file paths under /home/agent to keep across
		// sandbox restarts, such as [".bash_history"]. Startup and hook files
		// such as .bashrc and .profile are refused (keep_refused).
		Keep []string `toml:"keep"`
		// PullMax caps the size of a git bundle streamed by pull, such as
		// "512M" or "1G".
		PullMax string `toml:"pull_max"`
		// CPMax caps the total bytes copied by one `cp` command in either
		// direction, and by mirroring a non-git folder or uncommitted files
		// into a session, such as "256M" or "1G" (default "256M").
		CPMax string `toml:"cp_max"`
		// MirrorPrivate sets what mirroring a laptop folder does with private
		// files matching the paste guard's rules (such as .env or *.pem):
		// "skip" (the default) leaves them on the laptop and names them, while
		// "refuse" fails the start with copy_sensitive. A private folder as the
		// workspace itself is always refused.
		MirrorPrivate string `toml:"mirror_private"`
		// MaxRun stops a sandbox this long after its start, such as "4h" or
		// "1m", keeping its work and raising sandbox_stopped with reason
		// "max_run". Empty turns the cap off.
		MaxRun string `toml:"max_run"`
		// SSHKeys names secrets from [secrets] with kind = "ssh-key" that a
		// walled session's own SSH agent serves without placing the keys in
		// the sandbox. A narrower layer drops an inherited key with "!NAME".
		SSHKeys []string `toml:"ssh_keys"`
		// Push allows walled sessions to push to their own branches on origin.
		Push *bool `toml:"push"`
		// Mounts lists extra host folders mounted into sandboxes (additive
		// across layers; prefix "!" to drop an inherited mount).
		Mounts []string `toml:"mounts"`
		// Secrets lists secret names from [secrets] passed to sessions
		// (additive across layers; prefix "!" to drop).
		Secrets []string `toml:"secrets"`
		// Include lists repository files copied into a clone at seed time
		// (additive across layers; prefix "!" to drop).
		Include []string `toml:"include"`
		// Host picks a host name, ordered list of host names, or "auto" in a
		// [profiles.<name>] or [repos."<origin>"] section (including "/*"
		// organisation patterns). Setting it at the top level or in [lock] is
		// refused by config check with host_rule_layer.
		Host any `toml:"host"`
	} `toml:"sandbox"`
	// Network holds defaults for sandbox network policy.
	Network struct {
		// Allow lists extra hosts (and optional ports, such as "github.com:22")
		// that walled sessions may reach beyond their preset.
		Allow []string `toml:"allow"`
		// Deny lists network destinations that walled sessions may not reach.
		// Deny wins over allow.
		Deny []string `toml:"deny"`
		// Push lists git repositories ("host/owner/repo") that walled sessions
		// may push session branches to over HTTPS (git-receive-pack). Pushing
		// is refused by default; allowed pushes still require the session's
		// own branch prefix.
		Push []string `toml:"push"`
		// ModelTools enables optional provider-hosted model API tools per
		// model host or provider (such as `network.model_tools."api.anthropic.com" = ["web_fetch"]`).
		// Valid names are web_fetch, web_search, code_execution, mcp, url_content and files.
		ModelTools map[string][]string `toml:"model_tools"`
		// LAN allows walled sessions using the open preset to reach private
		// ranges (10/8, 172.16/12, 192.168/16, 100.64/10 and fc00::/7), while
		// still refusing loopback, link-local, metadata and host interfaces.
		// Defaults to true; locked and balanced still refuse private ranges.
		LAN *bool `toml:"lan"`
		// Unknown says what happens when a walled session reaches a host that
		// no rule covers: "ask" (wait for an answer in the launcher or CLI),
		// "deny", "allow" or "classify" (fixed checks plus optional judge).
		Unknown string `toml:"unknown"`
		// Hold sets how long an explicit-proxy flow waits for an answer under
		// network.unknown = "ask" (default "20s"). Transparent flows wait at
		// most 3s.
		Hold string `toml:"hold"`
		// AskOpen sets how long a held network request stays open for an
		// answer after its waiting flows end (default "5m").
		AskOpen string `toml:"ask_open"`
		// MinReleaseAge sets the minimum release age for package managers
		// inside a sandbox, as a whole number of days from "0d" to "365d".
		// "0d" turns the age check off.
		MinReleaseAge string `toml:"min_release_age"`
		// ModelBudget caps the total model tokens a walled session may use
		// across gateway requests. 0 turns the cap off.
		ModelBudget *int64 `toml:"model_budget"`
		// UploadBudget caps bytes uploaded per host per hour from a walled
		// session to non-model hosts, such as "16M". "0" turns the cap off.
		UploadBudget string `toml:"upload_budget"`
	} `toml:"network"`
	// Classifier holds defaults for network.unknown = "classify".
	Classifier ClassifierSettings `toml:"classifier"`
	// Lock holds locked values and denies ([lock]) that no narrower layer may
	// override; attempts fail with policy_locked.
	Lock *LockSettings `toml:"lock"`
	// Profiles holds named [profiles.<name>] tables with sandbox and network
	// overrides picked by --profile or sandbox.profile.
	Profiles map[string]PolicyLayer `toml:"profiles"`
	// Repos holds per-repository [repos."<name>"] tables with sandbox and
	// network overrides.
	Repos map[string]PolicyLayer `toml:"repos"`
	// Images holds how runtime files and images reach a host.
	Images struct {
		// Fetch sets how runtime files and images reach a host: "auto" (the
		// host downloads from the release when reachable, falling back to a
		// copy from this laptop), "host" (host downloads only) or "laptop"
		// (always copied from this laptop).
		Fetch string `toml:"fetch"`
	} `toml:"images"`
	// Placement configures how `new auto` ranks and wakes hosts ([placement]).
	Placement PlacementSettings `toml:"placement"`
	// Machines holds per-provider defaults for `new --machine <provider>`.
	Machines struct {
		// E2B holds defaults for `new --machine e2b` ([machines.e2b]).
		E2B struct {
			// TokenCommand prints the E2B API key when E2B_API_KEY is not set
			// and the E2B CLI is not logged in, as `host create e2b --token-command` does.
			TokenCommand string `toml:"token_command"`
			// Template names the E2B template for `new --machine e2b`. Leave
			// empty for the default template of `host create e2b`.
			Template string `toml:"template"`
		} `toml:"e2b"`
	} `toml:"machines"`
	// Keymap rebinds launcher commands by name ("session: delete"). A value is
	// a key, a list of keys, or "" to unbind. `config keymap` lists the names.
	Keymap map[string]any `toml:"keymap"`
	// Secrets names secrets for sessions, each as a command string or a
	// [secrets.NAME] table with run (the command that prints the value) and
	// optional hosts, header, format and route bindings. In a walled session,
	// secrets whose hosts come from [secrets.NAME] or the agent table stay in
	// the egress process and never enter the sandbox. Values are never stored.
	Secrets map[string]any `toml:"secrets"`
	// Hooks lists laptop-side shell commands ([[hooks]] tables) that run on
	// this computer when client-side session events occur (detach, exited,
	// failed, pull, start, stop or rm). Nothing listens on a port or socket.
	Hooks []HookConfig `toml:"hooks"`
}

// ImagePolicySettings holds [sandbox.image_policy] settings for offline
// Sigstore verification of OCI session images (spec 20.8).
type ImagePolicySettings struct {
	// Identity names the exact cosign certificate subject alternative name (an
	// email address or workflow URI) that must sign session images.
	Identity string `toml:"identity"`
	// Issuer names the exact OIDC issuer URL of Identity, such as
	// `"https://token.actions.githubusercontent.com"`.
	Issuer string `toml:"issuer"`
	// TrustedRoot sets the path on this laptop to a Sigstore trusted_root.json
	// file. Leave empty to use the Sigstore public-good root embedded in the
	// client.
	TrustedRoot string `toml:"trusted_root"`
}

// ToSupply converts the config table into a sigstore.ImagePolicy, expanding a
// leading "~/" on TrustedRoot using the default Store.
func (p ImagePolicySettings) ToSupply() sigstore.ImagePolicy {
	return p.ToSupplyIn(nil)
}

// ToSupplyIn converts the config table into a sigstore.ImagePolicy, expanding a
// leading "~/" on TrustedRoot using st (or the default Store when st is nil).
func (p ImagePolicySettings) ToSupplyIn(st *Store) sigstore.ImagePolicy {
	return sigstore.ImagePolicy{
		Identity:    strings.TrimSpace(p.Identity),
		Issuer:      strings.TrimSpace(p.Issuer),
		TrustedRoot: st.orDefault().ExpandTildePath(p.TrustedRoot),
	}
}

// ExpandTildePath expands a leading "~/" to the current user's home directory.
func ExpandTildePath(path string) string {
	return DefaultStore().ExpandTildePath(path)
}

// DefaultSettings are the settings with nothing in config.toml.
func DefaultSettings() Settings {
	var s Settings
	s.UI.Motion = "auto"
	s.Attach.DetachKey = "ctrl+\\"
	// Windows Terminal keeps Ctrl+V for itself.
	s.Attach.ImagePasteKey = "ctrl+v"
	if runtime.GOOS == "windows" {
		s.Attach.ImagePasteKey = "alt+v"
	}
	s.Attach.Scrollback = "keep"
	s.Sessions.MemoryMax = "auto"
	s.Sessions.Pull = api.PullModeAsk
	s.Sessions.ForwardPorts = api.ForwardPortsAttached
	s.Sandbox.Wall = "auto"
	s.Sandbox.Preset = api.DefaultSandboxPreset
	s.Sandbox.Paste = "images-and-pdf"
	s.Sandbox.PackageManagers = api.DefaultPackageManagers
	s.Sandbox.KeepCaches = boolPtr(true)
	s.Sandbox.Decoys = boolPtr(true)
	s.Sandbox.Checkpoints = intPtr(api.DefaultCheckpoints)
	s.Sandbox.CopyMax = "64M"
	s.Sandbox.SeedMax = "512M"
	s.Sandbox.System = api.DefaultSandboxSystem
	s.Sandbox.Sudo = boolPtr(false)
	s.Sandbox.Docker = boolPtr(false)
	s.Sandbox.Push = boolPtr(false)
	s.Sandbox.PullMax = api.DefaultPullMax
	s.Sandbox.CPMax = api.DefaultCPMax
	s.Sandbox.MirrorPrivate = api.MirrorPrivateSkip
	s.Network.LAN = boolPtr(api.DefaultNetworkLAN)
	s.Network.Unknown = api.DefaultNetworkUnknown
	s.Network.Hold = api.DefaultNetworkHold
	s.Network.AskOpen = api.DefaultNetworkAskOpen
	s.Network.MinReleaseAge = api.DefaultMinReleaseAge
	s.Network.UploadBudget = api.DefaultUploadBudget
	s.Classifier.Judge = api.DefaultClassifierJudge
	s.Classifier.Unsure = api.DefaultClassifierUnsure
	s.Classifier.MaxScope = api.DefaultClassifierMaxScope
	s.Classifier.Timeout = api.DefaultClassifierTimeout
	defaultRate := api.DefaultClassifierRate
	s.Classifier.Rate = &defaultRate
	s.Classifier.RDAP = boolPtr(false)
	s.Images.Fetch = api.ImagesFetchAuto
	s.Placement.Strategy = StrategySpread
	s.Placement.Wake = WakeAsk
	return s
}

type hostsFile struct {
	// Default names the saved host (or "auto") used by `new`, `run` and the
	// launcher when no host is given (set with `host default <host>` or
	// `host default auto`, cleared with `host default --clear`, overridden by
	// the default-host environment variable). A shared host cannot be the default.
	Default string `toml:"default,omitempty"`
	Hosts   []Host `toml:"host"`
}

// ConfigDir is $XDG_CONFIG_HOME/<name>, or ~/.config/<name> (on macOS too).
func ConfigDir() string { return DefaultStore().ConfigDir() }

// CacheDir is $XDG_CACHE_HOME/<name>, or ~/.cache/<name>.
func CacheDir() string { return DefaultStore().CacheDir() }

// StateDir is $XDG_STATE_HOME/<name>, or ~/.local/state/<name>.
func StateDir() string { return DefaultStore().StateDir() }

func settingsPath() string { return DefaultStore().SettingsPath() }
