package host

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/paths"
)

// GuestStartConfig is delivered on stdin to a holder started in guest mode by
// guest init, so secret values stay in memory only and are never written to
// disk (decision 0032).
type GuestStartConfig struct {
	Manifest      Manifest `json:"manifest"`
	SecretEnv     []string `json:"secret_env,omitempty"`
	Notes         []string `json:"notes,omitempty"`
	AgentUID      int      `json:"agent_uid,omitempty"`
	AgentGID      int      `json:"agent_gid,omitempty"`
	AgentGroups   []uint32 `json:"agent_groups,omitempty"`
	HolderUID     int      `json:"holder_uid,omitempty"`
	HolderGID     int      `json:"holder_gid,omitempty"`
	HookGID       int      `json:"hook_gid,omitempty"`
	AgentCgroup   string   `json:"agent_cgroup,omitempty"`
	RunHookKind   string   `json:"run_hook_kind,omitempty"`
	WorktreeNew   bool     `json:"worktree_new,omitempty"`
	HostPeerCheck bool     `json:"host_peer_check,omitempty"`
	RequireUnit   bool     `json:"require_unit,omitempty"`
	UnitSessionID string   `json:"unit_session_id,omitempty"`
	InitPID       int      `json:"init_pid,omitempty"`
}

// GuestEvent is one event written by a guest-mode holder on fd 3 for guest
// init to forward on the link's ctl stream.
type GuestEvent struct {
	Type       string     `json:"type"` // "started", "start_failed", "status", "alert", "agent_id", "ended", "resize", "activity", "setup", "setup_output", "debug"
	Session    string     `json:"session,omitempty"`
	HolderPID  int        `json:"holder_pid,omitempty"`
	AgentPID   int        `json:"agent_pid,omitempty"`
	State      string     `json:"state,omitempty"`
	Source     string     `json:"source,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	FullScreen bool       `json:"full_screen,omitempty"`
	Kind       string     `json:"kind,omitempty"`      // alert kind: "needs_input" or "turn_done"
	Detail     string     `json:"detail,omitempty"`    // alert detail
	Lines      []string   `json:"lines,omitempty"`     // setup_output lines
	TurnNS     int64      `json:"turn_ns,omitempty"`   // working duration for turn_done
	AgentID    string     `json:"id,omitempty"`        // agent_id event
	IDSource   string     `json:"id_source,omitempty"` // hook source
	ExitCode   int        `json:"exit_code,omitempty"`
	Signal     string     `json:"signal,omitempty"`
	Cols       int        `json:"cols,omitempty"`
	Rows       int        `json:"rows,omitempty"`
	DebugUntil *time.Time `json:"debug_until,omitempty"`
}

// guestConfig holds the guest-mode paths and event pipe when RunHolder runs
// inside a wall under guest init.
type guestConfig struct {
	socket        string
	hookSocket    string
	manifestPath  string
	logPath       string
	secretEnv     []string
	notes         []string
	agentUID      int
	agentGID      int
	agentGroups   []uint32
	holderUID     int
	holderGID     int
	hookGID       int
	agentCgroup   string
	runHookKind   string
	worktreeNew   bool
	hostPeerCheck bool
	requireUnit   bool
	unitSessionID string
	initPID       int
	initPin       *initPin

	evMu               sync.Mutex
	events             *os.File
	eventsNonblockErr  error
	evQueue            []guestEventMsg
	evPendingStatus    []byte
	evPendingStatusVal Status
	evPendingAgentID   []byte
	evWake             chan struct{}
	evDrain            bool
	evStop             chan struct{}
	evDone             chan struct{}
	evStarted          bool
	evClosed           bool
	lastAct            time.Time
	lastSent           Status
}

// loadHolderManifest loads the manifest for RunHolder. When GUEST_SOCKET is
// set in the environment, the holder runs in guest mode: it reads its startup
// manifest and in-memory secrets from stdin, and uses the guest paths named in
// the environment instead of the host's paths.
func loadHolderManifest(id string) (*guestConfig, *Manifest, error) {
	sock := os.Getenv(brand.Env("GUEST_SOCKET"))
	if sock == "" {
		m, err := LoadManifest(id)
		if err != nil {
			return nil, nil, fmt.Errorf("load manifest: %w", err)
		}
		return nil, m, nil
	}
	g := &guestConfig{
		socket:       sock,
		hookSocket:   os.Getenv(brand.Env("GUEST_HOOK_SOCKET")),
		manifestPath: os.Getenv(brand.Env("GUEST_MANIFEST")),
		logPath:      os.Getenv(brand.Env("GUEST_LOG")),
	}
	if g.hookSocket == "" {
		g.hookSocket = filepath.Join(filepath.Dir(sock), "hook.sock")
	}
	if g.manifestPath == "" {
		g.manifestPath = filepath.Join(filepath.Dir(sock), "manifest-"+id+".json")
	}
	if g.logPath == "" {
		g.logPath = filepath.Join(filepath.Dir(sock), "holder-"+id+".log")
	}
	if os.Getenv(brand.Env("GUEST_EVENTS_FD")) == "3" {
		// Make fd 3 non-blocking before wrapping it so Go registers it with the
		// netpoller and SetWriteDeadline/Close unblocks a stalled Write promptly.
		if err := syscall.SetNonblock(3, true); err != nil {
			g.eventsNonblockErr = err
		}
		g.events = os.NewFile(3, "guest-events")
	}
	inheritedInitFD := -1
	keepInitFD := false
	if os.Getenv(brand.Env("GUEST_INIT_PIDFD")) == "4" {
		syscall.CloseOnExec(4)
		inheritedInitFD = 4
		defer func() {
			if !keepInitFD && inheritedInitFD >= 0 {
				closeFD(inheritedInitFD)
			}
		}()
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 2<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("read guest start config: %w", err)
	}
	var cfg GuestStartConfig
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, nil, fmt.Errorf("decode guest start config: %w", err)
		}
		g.secretEnv = cfg.SecretEnv
		g.notes = cfg.Notes
		g.agentUID = cfg.AgentUID
		g.agentGID = cfg.AgentGID
		g.agentGroups = cfg.AgentGroups
		g.holderUID = cfg.HolderUID
		g.holderGID = cfg.HolderGID
		g.hookGID = cfg.HookGID
		g.agentCgroup = cfg.AgentCgroup
		g.runHookKind = cfg.RunHookKind
		g.worktreeNew = cfg.WorktreeNew
		g.hostPeerCheck = cfg.HostPeerCheck
		g.requireUnit = cfg.RequireUnit
		g.unitSessionID = cfg.UnitSessionID
		g.initPID = cfg.InitPID
		if inheritedInitFD >= 0 && cfg.HostPeerCheck {
			keepInitFD = true // pinFromInheritedPidfd owns and closes on error
			pin, err := pinFromInheritedPidfd(inheritedInitFD, cfg.InitPID)
			if err != nil {
				return nil, nil, fmt.Errorf("pin guest init identity: %w", err)
			}
			g.initPin = pin
		}
		m := cfg.Manifest
		if m.ID == "" {
			m.ID = id
		}
		return g, &m, nil
	}
	m, err := LoadManifestPath(g.manifestPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load guest manifest: %w", err)
	}
	return g, m, nil
}

func holderLogPath(id string, g *guestConfig) string {
	if g != nil {
		return g.logPath
	}
	return paths.HolderLog(id)
}

func (h *Holder) isGuest() bool { return h.guest != nil }

func (h *Holder) socketPath() string {
	if h.guest != nil {
		return h.guest.socket
	}
	return paths.Socket(h.id)
}

func (h *Holder) hookSocketPath() string {
	if h.guest != nil {
		return h.guest.hookSocket
	}
	return paths.HookSocket(h.id)
}
