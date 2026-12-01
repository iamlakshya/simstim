package schema

import "time"

// AgentInline describes how an agent enters inline (non-alternate-screen) mode.
type AgentInline struct {
	Args []string          `json:"args,omitempty" jsonschema:"Extra command arguments for inline mode."`
	Env  map[string]string `json:"env,omitempty" jsonschema:"Extra environment variables for inline mode."`
}

// AgentSetup describes vendor installation and login metadata for an agent.
type AgentSetup struct {
	Install     string   `json:"install,omitempty" jsonschema:"Official vendor install command."`
	Source      string   `json:"source,omitempty" jsonschema:"Vendor documentation URL."`
	Paths       []string `json:"paths,omitempty" jsonschema:"Default install paths."`
	Login       string   `json:"login,omitempty" jsonschema:"Command that starts vendor login."`
	LoginStatus []string `json:"login_status,omitempty" jsonschema:"Command that exits 0 when logged in."`
	LoginFiles  []string `json:"login_files,omitempty" jsonschema:"Credential files checked for login state."`
	LoginEnv    []string `json:"login_env,omitempty" jsonschema:"Environment variables that provide login credentials."`
}

// AgentReleaseAsset describes one verified downloadable artefact for an agent.
type AgentReleaseAsset struct {
	URL           string `json:"url" jsonschema:"Upstream download URL."`
	SHA256        string `json:"sha256" jsonschema:"Verified SHA-256 hex digest."`
	Size          int64  `json:"size" jsonschema:"Artefact size in bytes."`
	Integrity     string `json:"integrity,omitempty" jsonschema:"Optional SRI integrity hash."`
	ArchiveMember string `json:"archive_member,omitempty" jsonschema:"Binary path inside a tar archive."`
	Entrypoint    string `json:"entrypoint,omitempty" jsonschema:"Entrypoint inside an npm package."`
}

// AgentReleasePlatform pairs a platform identifier with its verified asset.
type AgentReleasePlatform struct {
	Platform      string `json:"platform" jsonschema:"Target OS/architecture pair."`
	URL           string `json:"url" jsonschema:"Upstream download URL."`
	SHA256        string `json:"sha256" jsonschema:"Verified SHA-256 hex digest."`
	Size          int64  `json:"size" jsonschema:"Artefact size in bytes."`
	Integrity     string `json:"integrity,omitempty" jsonschema:"Optional SRI integrity hash."`
	ArchiveMember string `json:"archive_member,omitempty" jsonschema:"Binary path inside a tar archive."`
	Entrypoint    string `json:"entrypoint,omitempty" jsonschema:"Entrypoint inside an npm package."`
}

// AgentRelease describes a pinned upstream agent release for walled sessions.
type AgentRelease struct {
	Version   string                 `json:"version" jsonschema:"Pinned upstream version."`
	Format    string                 `json:"format" jsonschema:"Package format: binary, tar.gz or npm."`
	Binary    string                 `json:"binary" jsonschema:"Executable binary name."`
	Package   string                 `json:"package,omitempty" jsonschema:"Package name for npm releases."`
	Platforms []AgentReleasePlatform `json:"platforms,omitempty" jsonschema:"Per-platform verified assets."`
	Tarball   *AgentReleaseAsset     `json:"tarball,omitempty" jsonschema:"Platform-independent tarball asset."`
}

// AgentSecretBinding maps a credential variable to outbound HTTP headers.
type AgentSecretBinding struct {
	Env    string   `json:"env" jsonschema:"Credential environment variable name."`
	Hosts  []string `json:"hosts" jsonschema:"Allowed upstream API hostnames."`
	Header string   `json:"header" jsonschema:"Outbound HTTP header name."`
	Format string   `json:"format" jsonschema:"Header value template using {value}."`
	Source string   `json:"source,omitempty" jsonschema:"Vendor documentation URL."`
}

// AgentModelGateway describes a plain-HTTP model gateway route for an agent.
type AgentModelGateway struct {
	Route       string `json:"route" jsonschema:"Gateway path segment under /gw/."`
	Upstream    string `json:"upstream" jsonschema:"Verified upstream HTTPS origin."`
	BaseURLEnv  string `json:"base_url_env,omitempty" jsonschema:"Environment variable pointing at the gateway route."`
	BaseURLPath string `json:"base_url_path,omitempty" jsonschema:"Path suffix appended to the gateway route."`
	DummyEnv    string `json:"dummy_env,omitempty" jsonschema:"Placeholder credential environment variable."`
	ConfigFile  string `json:"config_file,omitempty" jsonschema:"Guest config file written for the gateway."`
	ConfigEnv   string `json:"config_env,omitempty" jsonschema:"Environment variable overriding the config directory."`
	ConfigTmpl  string `json:"config_tmpl,omitempty" jsonschema:"Config file template."`
	Source      string `json:"source,omitempty" jsonschema:"Vendor documentation URL."`
}

// AgentModelGuard describes allowed model API paths and tool types on a route.
type AgentModelGuard struct {
	Wire   string   `json:"wire" jsonschema:"Model wire format."`
	Hosts  []string `json:"hosts" jsonschema:"Model API hostnames blocked from direct CONNECT."`
	Paths  []string `json:"paths" jsonschema:"Allowed METHOD /path endpoints."`
	Files  []string `json:"files,omitempty" jsonschema:"File-upload endpoints gated by --tools files."`
	Tools  []string `json:"tools" jsonschema:"Allowed server-side tool types."`
	Search []string `json:"search,omitempty" jsonschema:"Web-search tool types."`
}

// AgentSubscriptionGateway describes an OAuth subscription model gateway route.
type AgentSubscriptionGateway struct {
	Route         string           `json:"route" jsonschema:"Gateway path segment under /gw/."`
	Upstream      string           `json:"upstream" jsonschema:"Verified upstream HTTPS origin."`
	BaseURLPath   string           `json:"base_url_path,omitempty" jsonschema:"Path suffix appended to the gateway route."`
	RootURLPath   string           `json:"root_url_path,omitempty" jsonschema:"Root path suffix."`
	SecretEnv     string           `json:"secret_env,omitempty" jsonschema:"Optional laptop-pushed auth secret variable."`
	AuthFile      string           `json:"auth_file,omitempty" jsonschema:"Relative OAuth auth file path."`
	AuthFormat    string           `json:"auth_format" jsonschema:"Auth file format identifier."`
	TokenURL      string           `json:"token_url" jsonschema:"OAuth token refresh endpoint URL."`
	ClientID      string           `json:"client_id" jsonschema:"OAuth client identifier."`
	AccountHeader string           `json:"account_header,omitempty" jsonschema:"Account identifier header name."`
	ConfigFile    string           `json:"config_file,omitempty" jsonschema:"Guest config file path."`
	ConfigEnv     string           `json:"config_env,omitempty" jsonschema:"Environment variable overriding the config directory."`
	ConfigTmpl    string           `json:"config_tmpl,omitempty" jsonschema:"Config file template."`
	Guard         *AgentModelGuard `json:"guard,omitempty" jsonschema:"Model API guard rules for this route."`
	Source        string           `json:"source,omitempty" jsonschema:"Vendor documentation URL."`
}

// AgentSettingsMirror lists non-secret user config paths mirrored into sandboxes.
type AgentSettingsMirror struct {
	Files []string `json:"files,omitempty" jsonschema:"Mirrored relative file paths."`
	Dirs  []string `json:"dirs,omitempty" jsonschema:"Mirrored relative directory paths."`
}

// AgentConversationMirror describes where per-project conversation files live
// under the user's home directory for `run --continue` and `pull`.
type AgentConversationMirror struct {
	Dir        string `json:"dir" jsonschema:"Home-relative directory holding conversation state."`
	Layout     string `json:"layout" jsonschema:"Per-project selection layout: slug_dir or jsonl_cwd."`
	FileSuffix string `json:"file_suffix,omitempty" jsonschema:"Optional filename suffix filter."`
}

// Agent is one entry in the array returned by `agents ls --json`.
type Agent struct {
	V                   int                       `json:"v" jsonschema:"Schema version number (1)."`
	Kind                string                    `json:"kind" jsonschema:"Agent identifier."`
	Title               string                    `json:"title" jsonschema:"Display name."`
	Binaries            []string                  `json:"binaries" jsonschema:"Executable names looked up on PATH."`
	Launch              []string                  `json:"launch" jsonschema:"Launch argv template."`
	Resume              []string                  `json:"resume,omitempty" jsonschema:"Resume argv template."`
	Continue            []string                  `json:"continue,omitempty" jsonschema:"Continue argv template."`
	IDCapture           string                    `json:"id_capture" jsonschema:"How the agent's own session ID is captured: choose, hook, scan or none."`
	Hooks               []string                  `json:"hooks,omitempty" jsonschema:"Hook arguments passed at launch."`
	IDPattern           string                    `json:"id_pattern,omitempty" jsonschema:"Validation regexp for captured agent session IDs."`
	DangerFlags         []string                  `json:"danger_flags,omitempty" jsonschema:"Flags that disable the agent's own approvals."`
	DangerText          []string                  `json:"danger_text,omitempty" jsonschema:"Argument text rules for approval-disabling settings."`
	Support             string                    `json:"support" jsonschema:"Support tier: first-class, supported or best-effort."`
	Inline              *AgentInline              `json:"inline,omitempty" jsonschema:"Inline mode switches when supported."`
	Memory              int64                     `json:"memory,omitempty" jsonschema:"Documented minimum machine memory in bytes."`
	InstallDirs         []string                  `json:"install_dirs,omitempty" jsonschema:"Home subdirectories containing agent files."`
	StateDirs           []string                  `json:"state_dirs,omitempty" jsonschema:"Relative home folders preserved across sandbox stops."`
	ProjectFiles        []string                  `json:"project_files,omitempty" jsonschema:"Repository files that can direct this agent."`
	Setup               *AgentSetup               `json:"setup,omitempty" jsonschema:"Vendor install and login metadata."`
	Release             *AgentRelease             `json:"release,omitempty" jsonschema:"Pinned upstream release for walled sessions."`
	Egress              []string                  `json:"egress,omitempty" jsonschema:"Required upstream hostnames."`
	ProxyEnv            map[string]string         `json:"proxy_env,omitempty" jsonschema:"Extra proxy environment variables."`
	CAEnv               []string                  `json:"ca_env,omitempty" jsonschema:"Environment variables pointing at the session CA."`
	Secrets             []AgentSecretBinding      `json:"secrets,omitempty" jsonschema:"Credential header bindings."`
	ModelGateway        *AgentModelGateway        `json:"model_gateway,omitempty" jsonschema:"Plain-HTTP model gateway configuration."`
	ModelGuard          *AgentModelGuard          `json:"model_guard,omitempty" jsonschema:"Model API guard rules."`
	SubscriptionGateway *AgentSubscriptionGateway `json:"subscription_gateway,omitempty" jsonschema:"Subscription OAuth gateway configuration."`
	SettingsMirror      *AgentSettingsMirror      `json:"settings_mirror,omitempty" jsonschema:"Non-secret laptop settings mirrored into sandboxes."`
	Conversations       *AgentConversationMirror  `json:"conversations,omitempty" jsonschema:"Per-project conversation storage carried by run --continue and pull."`
}

// KeymapEntry is one entry in the array returned by `config keymap --json`.
type KeymapEntry struct {
	V       int      `json:"v" jsonschema:"Schema version number (1)."`
	Command string   `json:"command" jsonschema:"Launcher command name."`
	Keys    []string `json:"keys" jsonschema:"Effective key bindings (empty for palette-only commands)."`
}

// ConfigFile records whether one checked configuration file exists.
type ConfigFile struct {
	Path   string `json:"path" jsonschema:"Configuration file path."`
	Exists bool   `json:"exists" jsonschema:"Whether the file exists on disk."`
}

// ConfigFinding describes one problem found by `config check`.
type ConfigFinding struct {
	Path        string   `json:"path" jsonschema:"Configuration file path."`
	Line        int      `json:"line,omitempty" jsonschema:"1-based line number when known."`
	Column      int      `json:"column,omitempty" jsonschema:"1-based column number when known."`
	Severity    string   `json:"severity" jsonschema:"Finding severity: error or warning."`
	Code        string   `json:"code" jsonschema:"Stable finding code."`
	Message     string   `json:"message" jsonschema:"Human-readable problem description."`
	Suggestions []string `json:"suggestions,omitempty" jsonschema:"Closest valid key names for typos."`
}

// ConfigCheckResult is the output of `config check --json`.
type ConfigCheckResult struct {
	V        int             `json:"v" jsonschema:"Schema version number (1)."`
	OK       bool            `json:"ok" jsonschema:"Whether no errors were found."`
	Files    []ConfigFile    `json:"files" jsonschema:"Configuration files inspected."`
	Findings []ConfigFinding `json:"findings" jsonschema:"Errors and warnings found."`
	Layers   []string        `json:"layers" jsonschema:"Active policy layers for the current directory when valid."`
}

// SecretSetResult is the output of `secret set --json`.
type SecretSetResult struct {
	V        int    `json:"v" jsonschema:"Schema version number (1)."`
	Name     string `json:"name" jsonschema:"Configured secret environment variable name."`
	Backend  string `json:"backend" jsonschema:"OS keychain backend used to store the secret."`
	Service  string `json:"service" jsonschema:"Keychain service label."`
	Account  string `json:"account" jsonschema:"Keychain account label."`
	Command  string `json:"command" jsonschema:"Lookup command written to [secrets] in config.toml."`
	Config   string `json:"config" jsonschema:"Abbreviated path to config.toml."`
	ConfigOK bool   `json:"config_ok" jsonschema:"Whether config check passed after writing the entry."`
}

// ImageRecord is one converted OCI or saved session image returned by
// `image ls --json`, `image pull --json` and `image rm --json`.
type ImageRecord struct {
	V              int       `json:"v" jsonschema:"Schema version number (1)."`
	Ref            string    `json:"ref" jsonschema:"OCI or saved image reference."`
	Digest         string    `json:"digest" jsonschema:"Pinned manifest list, image or saved rootfs.img digest."`
	PlatformDigest string    `json:"platform_digest" jsonschema:"Resolved platform manifest or saved rootfs.img digest."`
	Arch           string    `json:"arch" jsonschema:"Target CPU architecture."`
	RootHash       string    `json:"root_hash" jsonschema:"dm-verity root hash."`
	DataBlocks     uint64    `json:"data_blocks" jsonschema:"Number of dm-verity data blocks."`
	Size           int64     `json:"size" jsonschema:"Image size in bytes."`
	ConvertedAt    time.Time `json:"converted_at" jsonschema:"UTC timestamp when the image was converted."`
	UsedAt         time.Time `json:"used_at" jsonschema:"UTC timestamp when the image was last used."`
	Saved          bool      `json:"saved,omitempty" jsonschema:"Whether the image was created by image save on this host."`
	MadeOn         string    `json:"made_on,omitempty" jsonschema:"Host name where a saved image was made (host-scoped)."`
	DroppedPins    []string  `json:"dropped_pins,omitempty" jsonschema:"Saved image pin references dropped from images.lock by image rm."`
}

// ImageSaveFlagged describes one path in the guest's changes list flagged by
// review.toml during image save.
type ImageSaveFlagged struct {
	Path     string `json:"path" jsonschema:"Absolute path inside the saved image."`
	Category string `json:"category" jsonschema:"Review rule category (for example shell, git, path, systemd, cron, loader or setuid)."`
	Reason   string `json:"reason" jsonschema:"Why this path was flagged for review."`
}

// ImageSaveSkipped describes one path omitted from a saved image and why.
type ImageSaveSkipped struct {
	Path   string `json:"path" jsonschema:"Absolute path omitted from the saved image."`
	Reason string `json:"reason" jsonschema:"Why this path was omitted."`
}

// ImageSaveResult is returned by `image save --json`.
type ImageSaveResult struct {
	V              int                `json:"v" jsonschema:"Schema version number (1)."`
	Ref            string             `json:"ref" jsonschema:"Saved image name."`
	Host           string             `json:"host" jsonschema:"Host where the saved image lives."`
	Session        string             `json:"session" jsonschema:"Source session ID."`
	Digest         string             `json:"digest" jsonschema:"SHA-256 digest of the saved rootfs.img."`
	PlatformDigest string             `json:"platform_digest" jsonschema:"SHA-256 digest of the saved rootfs.img."`
	Arch           string             `json:"arch" jsonschema:"Target CPU architecture."`
	RootHash       string             `json:"root_hash" jsonschema:"dm-verity root hash."`
	DataBlocks     uint64             `json:"data_blocks" jsonschema:"Number of dm-verity data blocks."`
	Size           int64              `json:"size" jsonschema:"Saved image size in bytes."`
	Flagged        []ImageSaveFlagged `json:"flagged,omitempty" jsonschema:"Changed paths flagged by review.toml."`
	Skipped        []ImageSaveSkipped `json:"skipped,omitempty" jsonschema:"Paths omitted from the saved image."`
}
