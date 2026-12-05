// Package guest runs inside a session's wall as the guest init process
// (<helper> wall-init) together with the loopback network shims (HTTP proxy,
// DNS stub, transparent TCP proxy and SSH-agent bridge). It speaks
// internal/link to the supervisor outside the wall, manages guest session
// holders, relays streams byte-for-byte, accepts pasted uploads, sends
// heartbeats and reaps orphaned children when running as PID 1.
package guest

import (
	"net"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// MaxCtlMessageBytes caps each ctl TEvent and default ctl TResponse JSON
// payload exchanged between guest init and supervisor (spec 5.3 & 10.3).
const MaxCtlMessageBytes = 64 << 10

// RunOptions configures optional guest loopback services, microvm mode and
// unwalled ("--wall none") mode started by wall-init.
type RunOptions struct {
	WallNone           bool
	Proxy              bool
	ProxyAddrs         []string
	DNS                bool
	DNSAddr            string
	OnDNSReady         func(udpAddr, tcpAddr net.Addr)
	Transparent        bool
	TransparentAddr    string
	OnTransparentReady func(net.Addr)
	MicroVM            bool
	IsolatedPIDNS      bool
	ReportMem          bool
	AgentCgroupDir     string
	AgentsBinDir       string
	Sudo               bool
	Docker             bool
	DockerGID          int
	DockerdPaths       []string
	SessionMount       string
	OverlayUpper       string
	GuestHome          string
	SaveRootDir        string
	SaveSyncFunc       func()
	FreezeFS           func(path string) (any, error)
	ThawFS             func(handle any) error
	AcceptNext         func() (net.Conn, error) // accepts replacement supervisor links after a memory pause (DX 17)
	CloseAccept        func() error             // closes AcceptNext on shutdown
	ExtraManaged       func(pid int) bool       // additional child PIDs owned outside runner.managed (e.g. dockerd)
}

// HolderHeader is the JSON header of a link.KindHolder stream.
type HolderHeader struct {
	Session string `json:"session"`
}

// PortHeader is the JSON header of a link.KindPort stream (supervisor -> guest).
type PortHeader struct {
	Port int `json:"port"`
}

// SFTPHeader is the JSON header of a link.KindSFTP stream (supervisor -> guest).
type SFTPHeader struct {
	Session string `json:"session,omitempty"`
	WorkDir string `json:"work_dir,omitempty"`
}

// ExecHeader is the JSON header of a link.KindExec stream (supervisor -> guest).
type ExecHeader struct {
	ID      string           `json:"id,omitempty"`
	Session string           `json:"session,omitempty"`
	Mode    string           `json:"mode,omitempty"`
	SSH     *api.SSHExecArgs `json:"ssh,omitempty"`
}

// BundleHeader is the JSON header of a link.KindBundle stream (supervisor -> guest).
type BundleHeader struct {
	Dir          string `json:"dir,omitempty"`
	Session      string `json:"session,omitempty"`
	WorkDir      string `json:"work_dir,omitempty"`
	Base         string `json:"base,omitempty"`
	Full         bool   `json:"full,omitempty"`
	MaxBytes     int64  `json:"max_bytes,omitempty"`
	IncludeDirty bool   `json:"include_dirty,omitempty"`
	ProbeOnly    bool   `json:"probe_only,omitempty"`
}

// PutHeader is the JSON header of a link.KindPut stream.
type PutHeader struct {
	Session string `json:"session,omitempty"`
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256,omitempty"`
	Sync    bool   `json:"sync,omitempty"`
}

// PutResp is the single JSON reply written by guest init at the end of a
// link.KindPut stream.
type PutResp struct {
	Path   string       `json:"path,omitempty"`
	SHA256 string       `json:"sha256,omitempty"`
	Error  *proto.Error `json:"error,omitempty"`
}

// StartReq is the arguments object of the ctl "start" request.
type StartReq struct {
	Session           string            `json:"session"`
	Name              string            `json:"name,omitempty"`
	Agent             string            `json:"agent"`
	Argv              []string          `json:"argv"`
	Env               []string          `json:"env"`
	Secrets           []string          `json:"secrets,omitempty"`
	Cwd               string            `json:"cwd"`
	Term              string            `json:"term,omitempty"`
	Cols              int               `json:"cols"`
	Rows              int               `json:"rows"`
	RunHook           string            `json:"run_hook,omitempty"`
	RunHookKind       string            `json:"run_hook_kind,omitempty"`
	RunHookRoot       string            `json:"run_hook_root,omitempty"`
	RunHookSHA256     string            `json:"run_hook_sha256,omitempty"`
	WorktreeNew       bool              `json:"worktree_new,omitempty"`
	RepoRoot          string            `json:"repo_root,omitempty"`
	Notes             []string          `json:"notes,omitempty"`
	AgentID           string            `json:"agent_session_id,omitempty"`
	IDSource          string            `json:"id_source,omitempty"`
	PackageManagers   string            `json:"package_managers,omitempty"`
	MinReleaseAge     string            `json:"min_release_age,omitempty"`
	UserEnv           []string          `json:"user_env,omitempty"`
	CacheDirs         []string          `json:"cache_dirs,omitempty"`
	ProxyURL          string            `json:"proxy_url,omitempty"`
	CACertPEM         string            `json:"ca_cert_pem,omitempty"`
	BoundSecretEnv    string            `json:"bound_secret_env,omitempty"`
	BoundPlaceholders []string          `json:"bound_placeholders,omitempty"`
	SubscriptionRoute string            `json:"subscription_route,omitempty"`
	Keep              []string          `json:"keep,omitempty"`
	SSHAgent          bool              `json:"ssh_agent,omitempty"`
	HomeFiles         []api.HomeFile    `json:"home_files,omitempty"`
	HomeCleanDirs     []string          `json:"home_clean_dirs,omitempty"`
	GitUserName       string            `json:"git_user_name,omitempty"`
	GitUserEmail      string            `json:"git_user_email,omitempty"`
	WorkspaceGuest    string            `json:"workspace_guest,omitempty"`
	ForkFromID        string            `json:"fork_from_id,omitempty"`
	DecoyFiles        []proto.DecoyFile `json:"decoy_files,omitempty"`
	WallLevel         string            `json:"wall_level,omitempty"`
	ImageRef          string            `json:"image_ref,omitempty"`
	RequireUnit       bool              `json:"require_unit,omitempty"`
}

// SpawnReq is the arguments object of the ctl "spawn" request (spec 6.11, 10.3).
type SpawnReq struct {
	Session           string   `json:"session"`
	Name              string   `json:"name,omitempty"`
	Agent             string   `json:"agent"`
	Argv              []string `json:"argv"`
	Env               []string `json:"env,omitempty"`
	Secrets           []string `json:"secrets,omitempty"`
	Cwd               string   `json:"cwd"`
	Term              string   `json:"term,omitempty"`
	Cols              int      `json:"cols"`
	Rows              int      `json:"rows"`
	RunHook           string   `json:"run_hook,omitempty"`
	Notes             []string `json:"notes,omitempty"`
	AgentID           string   `json:"agent_session_id,omitempty"`
	IDSource          string   `json:"id_source,omitempty"`
	Ephemeral         bool     `json:"ephemeral,omitempty"`
	WallLevel         string   `json:"wall_level,omitempty"`
	ImageRef          string   `json:"image_ref,omitempty"`
	ProxyURL          string   `json:"proxy_url,omitempty"`
	BoundSecretEnv    string   `json:"bound_secret_env,omitempty"`
	BoundPlaceholders []string `json:"bound_placeholders,omitempty"`
	SubscriptionRoute string   `json:"subscription_route,omitempty"`
	RequireUnit       bool     `json:"require_unit,omitempty"`
}

// SpawnResp is the result object of the ctl "spawn" request (spec 10.3).
type SpawnResp struct {
	PID       int `json:"pid"`
	HolderPID int `json:"holder_pid,omitempty"`
	Cols      int `json:"cols,omitempty"`
	Rows      int `json:"rows,omitempty"`
}

// KillSessionReq stops one spawned session's holder inside a running sandbox.
type KillSessionReq struct {
	Session string `json:"session"`
	GraceMS int    `json:"grace_ms,omitempty"`
}

// ExecReq is the arguments object of the ctl "exec" request (spec 10.3).
type ExecReq struct {
	ID        string   `json:"id"`
	Argv      []string `json:"argv"`
	Cwd       string   `json:"cwd,omitempty"`
	TimeoutMS int64    `json:"timeout_ms,omitempty"`
	Env       []string `json:"env,omitempty"`
}

// StartResp is the result object of the ctl "start" request.
type StartResp struct {
	HolderPID int  `json:"holder_pid"`
	AgentPID  int  `json:"agent_pid"`
	Cols      int  `json:"cols"`
	Rows      int  `json:"rows"`
	CtlPorts  bool `json:"ctl_ports,omitempty"`
}

// StopReq is the arguments object of the ctl "stop" request.
type StopReq struct {
	GraceMS int `json:"grace_ms"`
}

// FreezeReq is the arguments object of the ctl "freeze" request (spec 6.5, 10.3).
type FreezeReq struct {
	MaxMS int  `json:"max_ms"`
	Renew bool `json:"renew,omitempty"`
}

// FreezeResp is the result object of the ctl "freeze" request.
type FreezeResp struct {
	Frozen  bool `json:"frozen"`
	MaxMS   int  `json:"max_ms"`
	Renewed bool `json:"renewed,omitempty"`
}

// PauseReq is the arguments object of the ctl "prepare_pause" request sent
// before pausing a microvm with memory kept on disk (decision 0067, DX 17).
type PauseReq struct {
	FreezeMaxMS int `json:"freeze_max_ms,omitempty"`
}

// PauseResp is the result object of the ctl "prepare_pause" request.
type PauseResp struct {
	Frozen bool `json:"frozen"`
}

// ResumeReq is the arguments object of the ctl "resume" request sent by a
// fresh supervisor after restoring a microvm from a memory snapshot.
type ResumeReq struct {
	CACertPEM        string `json:"ca_cert_pem,omitempty"`
	HostTimeUnixNano int64  `json:"host_time_unix_nano,omitempty"`
	SSHAgent         bool   `json:"ssh_agent,omitempty"`
}

// ResumedHolder describes one still-running guest holder reported by ctl "resume".
type ResumedHolder struct {
	Session    string `json:"session"`
	HolderPID  int    `json:"holder_pid,omitempty"`
	AgentPID   int    `json:"agent_pid,omitempty"`
	Cols       int    `json:"cols,omitempty"`
	Rows       int    `json:"rows,omitempty"`
	Alive      bool   `json:"alive"`
	State      string `json:"state,omitempty"`
	Source     string `json:"source,omitempty"`
	Reason     string `json:"reason,omitempty"`
	FullScreen bool   `json:"full_screen,omitempty"`
}

// ResumeResp is the result object of the ctl "resume" request.
type ResumeResp struct {
	Holders []ResumedHolder `json:"holders,omitempty"`
}

// Event is one ctl TEvent sent from the guest init to the supervisor.
type Event struct {
	Type         string            `json:"type"`
	Session      string            `json:"session,omitempty"`
	State        string            `json:"state,omitempty"`
	Source       string            `json:"source,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	FullScreen   bool              `json:"full_screen,omitempty"`
	Kind         string            `json:"kind,omitempty"`
	Detail       string            `json:"detail,omitempty"`
	Lines        []string          `json:"lines,omitempty"`
	TurnNS       int64             `json:"turn_ns,omitempty"`
	AgentID      string            `json:"id,omitempty"`
	IDSource     string            `json:"id_source,omitempty"`
	ExitCode     int               `json:"exit_code,omitempty"`
	Signal       string            `json:"signal,omitempty"`
	Ports        []api.Port        `json:"ports,omitempty"`
	Cols         int               `json:"cols,omitempty"`
	Rows         int               `json:"rows,omitempty"`
	MemUsed      int64             `json:"mem_used,omitempty"`
	MemTotal     int64             `json:"mem_total,omitempty"`
	MemAvailable int64             `json:"mem_available,omitempty"`
	MemAgentRSS  int64             `json:"mem_agent_rss,omitempty"`
	MemOverhead  int64             `json:"mem_overhead,omitempty"`
	OOMKills     int64             `json:"oom_kills,omitempty"`
	Refs         map[string]string `json:"refs,omitempty"`
	DebugUntil   *time.Time        `json:"debug_until,omitempty"`
}

// RefsResp is the result object of the ctl "refs" request (spec 10.3, 21.2).
type RefsResp struct {
	Refs map[string]string `json:"refs,omitempty"`
}

// ChangesReq is the arguments object of the ctl "changes" request (spec 10.3, 21.3).
type ChangesReq struct {
	Offset     int    `json:"offset,omitempty"`
	MaxEntries int    `json:"max_entries,omitempty"`
	GuestHome  string `json:"guest_home,omitempty"`
}

// ChangesResp is the result object of the ctl "changes" request (spec 10.3, 21.3).
type ChangesResp struct {
	Paths      []string `json:"paths,omitempty"`
	NextOffset int      `json:"next_offset,omitempty"`
	Truncated  bool     `json:"truncated,omitempty"`
}

// LayerHeader is the JSON header of a link.KindLayer stream (spec 10.2, 21.3).
type LayerHeader struct {
	GuestHome      string   `json:"guest_home,omitempty"`
	WorkspaceGuest string   `json:"workspace_guest,omitempty"`
	StateDirs      []string `json:"state_dirs,omitempty"`
	CacheDirs      []string `json:"cache_dirs,omitempty"`
	DecoyPaths     []string `json:"decoy_paths,omitempty"`
}
