package api

import (
	"fmt"
	"strings"
)

// Feature flags advertised in the bridge hello for files, editors and bundle pull.
const (
	FeatureSFTP       = "sftp"
	FeatureSSHExec    = "ssh-exec"
	FeatureSSHOpen    = "ssh.open"
	FeaturePullBundle = "pull.bundle"
	FeatureSeed       = "seed"
	FeaturePulled     = "pulled"
	FeatureSSHKey     = "ssh-key"
)

// Defaults and hints for sandbox.pull_max (isolation spec 6.10 and 8.1).
const (
	DefaultPullMax      = "512M"
	DefaultPullMaxBytes = 512 << 20
	PullMaxHint         = `Set sandbox.pull_max to a size such as "512M" or "1G" in config.toml.`
)

// PullMaxMessage returns the error sentence for an invalid sandbox.pull_max
// value, without a trailing Try: hint.
func PullMaxMessage(raw string) string {
	return fmt.Sprintf(`sandbox.pull_max is %q, and it must be a size such as "512M" or "1G".`, raw)
}

// ParsePullMax validates sandbox.pull_max (empty defaults to 512 MiB).
func ParsePullMax(raw string) (bytes int64, canonical string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultPullMaxBytes, DefaultPullMax, nil
	}
	n, perr := ParseSize(trimmed)
	if perr != nil {
		return 0, "", fmt.Errorf("%s Try: %s", PullMaxMessage(raw), PullMaxHint)
	}
	return n, trimmed, nil
}

// Defaults and hints for sandbox.cp_max (isolation spec 8.3 and 21.1).
const (
	DefaultCPMax      = "256M"
	DefaultCPMaxBytes = 256 << 20
	CPMaxHint         = `Set sandbox.cp_max to a size such as "256M" or "1G" in config.toml.`
)

// CPMaxMessage returns the error sentence for an invalid sandbox.cp_max value,
// without a trailing Try: hint.
func CPMaxMessage(raw string) string {
	return fmt.Sprintf(`sandbox.cp_max is %q, and it must be a size such as "256M" or "1G".`, raw)
}

// ParseCPMax validates sandbox.cp_max (empty defaults to 256 MiB).
func ParseCPMax(raw string) (bytes int64, canonical string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultCPMaxBytes, DefaultCPMax, nil
	}
	n, perr := ParseSize(trimmed)
	if perr != nil {
		return 0, "", fmt.Errorf("%s Try: %s", CPMaxMessage(raw), CPMaxHint)
	}
	return n, trimmed, nil
}

// GitOpBundleCreate is the host helper's git operation that creates a git
// bundle for a session's branch inside the git scope, with hooks and
// fsmonitor off.
const GitOpBundleCreate = "bundle.create"

// GitOpSeedClone is the host helper's git operation that clones a staged seed
// bundle into a session's workspace inside the git scope, with hooks and
// fsmonitor off.
const GitOpSeedClone = "seed.clone"

// SSHExecArgs starts an exec command or ephemeral shell over the helper's
// ssh-exec command.
type SSHExecArgs struct {
	Command string            `json:"command,omitempty"`
	PTY     bool              `json:"pty,omitempty"`
	Term    string            `json:"term,omitempty"`
	Cols    int               `json:"cols,omitempty"`
	Rows    int               `json:"rows,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

// SessionStreamArgs identifies a walled session for a streaming bridge op
// (such as "sftp", spec 10.5).
type SessionStreamArgs struct {
	ID string `json:"id"`
	// AllowStopped lets a streaming SFTP request boot a short-lived
	// stopped-sandbox helper (no agent, no network, no secrets) when the
	// session is stopped or exited, so pull can read persisted conversation
	// files from StateDirs (decision 0067).
	AllowStopped bool `json:"allow_stopped,omitempty"`
}

// SSHExecStreamArgs starts an ssh-proxy exec or shell stream inside a walled
// session through the supervisor (spec 10.5, 17.7).
type SSHExecStreamArgs struct {
	ID   string      `json:"id"`
	Exec SSHExecArgs `json:"exec"`
}

// PortStreamArgs opens a direct-tcpip port stream to a granted TCP port in a
// walled session through the supervisor (spec 10.5, 17.7).
type PortStreamArgs struct {
	ID   string `json:"id"`
	Port int    `json:"port"`
}

// SSHSignalEvent delivers a POSIX signal name (such as "INT" or "TERM") to a
// running ssh-exec process.
type SSHSignalEvent struct {
	Signal string `json:"signal"`
}

// DialPortReply is the one-line JSON header written by dial-port before
// splicing raw TCP bytes.
type DialPortReply struct {
	OK    bool   `json:"ok,omitempty"`
	Error string `json:"error,omitempty"`
}

// Pull modes for on-detach/exit pull in `<brand> <agent>` (decision 0061).
const (
	PullModeAsk   = "ask"
	PullModeAuto  = "auto"
	PullModeNever = "never"
)

// ParsePullMode validates a --pull flag or [sessions] pull config value.
// Empty defaults to PullModeAsk.
func ParsePullMode(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "", PullModeAsk:
		return PullModeAsk, nil
	case PullModeAuto:
		return PullModeAuto, nil
	case PullModeNever:
		return PullModeNever, nil
	default:
		return "", hintError(fmt.Sprintf(`pull mode must be "auto", "ask" or "never", not %q`, raw), "Pass --pull=auto, --pull=ask or --pull=never.")
	}
}

// PullBundleArgs asks the host helper to bundle a session's branch and stream
// it back on stdout.
type PullBundleArgs struct {
	Base     string `json:"base,omitempty"`
	Full     bool   `json:"full,omitempty"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
	// Repo selects one repository by base name when a session has more than one
	// seeded or configured repository (spec 17.4).
	Repo string `json:"repo,omitempty"`
	// IncludeDirty packs uncommitted tracked and non-ignored untracked changes
	// as a temporary snapshot commit on top of HEAD without modifying the
	// session's working tree, index or HEAD (decision 0061).
	IncludeDirty bool `json:"include_dirty,omitempty"`
	// ProbeOnly inspects commits and dirty state and returns PullBundleHeader
	// without packing or streaming bundle bytes.
	ProbeOnly bool `json:"probe_only,omitempty"`
}

// CopyInSpec records one laptop-to-session file copy configured for a session
// (spec 17.3). Only the paths are stored in the manifest; the host keeps no
// copy of the laptop's bytes.
type CopyInSpec struct {
	Source string `json:"source"`
	Guest  string `json:"guest"`
}

// CopyInFile identifies one uploaded file or folder inside the session's SFTP
// staging folder and its destination path inside the session.
type CopyInFile struct {
	StageRel  string `json:"stage_rel"`
	GuestPath string `json:"guest_path"`
	IsDir     bool   `json:"is_dir,omitempty"`
}

// SeedRepoSpec describes one laptop git bundle uploaded into the session's SFTP
// staging folder before start (spec 17.4, decision 0061).
type SeedRepoSpec struct {
	Name         string `json:"name"`
	Branch       string `json:"branch"`
	Origin       string `json:"origin,omitempty"`
	UserName     string `json:"user_name,omitempty"`
	UserEmail    string `json:"user_email,omitempty"`
	BundleRel    string `json:"bundle_rel"`
	PatchRel     string `json:"patch_rel,omitempty"`
	UntrackedRel string `json:"untracked_rel,omitempty"`
	Detached     bool   `json:"detached,omitempty"`
}

// SeedRepoRecord records one repository cloned into a session from a laptop
// seed bundle so `pull --repo` can locate it later.
type SeedRepoRecord struct {
	Name     string `json:"name"`
	Dir      string `json:"dir"`
	Branch   string `json:"branch"`
	SeedHead string `json:"seed_head,omitempty"`
}

// SessionStartArgs finishes starting a deferred session after its copy-in files
// and seed bundles have been uploaded over SFTP (spec 17.3, 17.4, decision 0061).
type SessionStartArgs struct {
	ID               string                `json:"id"`
	CopyFiles        []CopyInFile          `json:"copy_files,omitempty"`
	Seeds            []SeedRepoSpec        `json:"seeds,omitempty"`
	WorkspaceCopy    *WorkspaceCopySpec    `json:"workspace_copy,omitempty"`
	ConversationCopy *ConversationCopySpec `json:"conversation_copy,omitempty"`
	HomeFiles        []HomeFile            `json:"home_files,omitempty"`
	HomeCleanDirs    []string              `json:"home_clean_dirs,omitempty"`
	LeftOnLaptop     []string              `json:"left_on_laptop,omitempty"`
	GitUserName      string                `json:"git_user_name,omitempty"`
	GitUserEmail     string                `json:"git_user_email,omitempty"`
	Secrets          map[string]Secret     `json:"secrets,omitempty"`
	SecretBinds      map[string]SecretBind `json:"secret_binds,omitempty"`
	ExposedSecrets   []string              `json:"exposed_secrets,omitempty"`
	SSHKeys          []string              `json:"ssh_keys,omitempty"`
}

// CopyApplyArgs places staged copy-in files into an already-running session
// (for example on attach after a boot-time restore, spec 17.3).
type CopyApplyArgs struct {
	ID        string       `json:"id"`
	CopyFiles []CopyInFile `json:"copy_files,omitempty"`
}

// PullBundleHeader is the one-line JSON header written by pull-bundle before
// the raw bundle bytes (when Empty is false and Error is nil).
type PullBundleHeader struct {
	Repo       *RepoInfo `json:"repo,omitempty"`
	Head       string    `json:"head,omitempty"`
	CommitHead string    `json:"commit_head,omitempty"`
	BundleRef  string    `json:"bundle_ref,omitempty"`
	Commits    int       `json:"commits,omitempty"`
	HasDirty   bool      `json:"has_dirty,omitempty"`
	Full       bool      `json:"full,omitempty"`
	Size       int64     `json:"size,omitempty"`
	Empty      bool      `json:"empty,omitempty"`
	Error      *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Hint    string `json:"hint,omitempty"`
	} `json:"error,omitempty"`
}

// PulledArgs records commit OIDs successfully pulled from a session into a
// local clone (isolation spec 6.10).
type PulledArgs struct {
	ID      string   `json:"id"`
	Commits []string `json:"commits"`
}
