package supervisor

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

const (
	defaultSpawnTimeout  = 15 * time.Second
	spawnRollbackTimeout = 5 * time.Second
	spawnRollbackGraceMS = 1000
)

type sandboxSession struct {
	id                string
	m                 *host.Manifest
	ln                net.Listener
	starting          bool
	earlyEvents       []guest.Event
	dirty             bool
	ended             bool
	guestEnded        bool
	sshOpen           int
	setupPending      bool
	setupLogMu        sync.Mutex
	setupLog          io.WriteCloser
	setupLogClosed    bool
	setupLogBytes     int64
	setupLogLines     int
	setupLogTruncated bool
	lastAgentIDSave   time.Time
	acceptDone        chan struct{}
}

// closeSetupLog closes sess.setupLog under sess.setupLogMu so it can run safely
// without holding s.mu.
func (sess *sandboxSession) closeSetupLog() {
	if sess == nil {
		return
	}
	sess.setupLogMu.Lock()
	defer sess.setupLogMu.Unlock()
	sess.setupLogClosed = true
	if sess.setupLog != nil {
		_ = sess.setupLog.Close()
		sess.setupLog = nil
	}
}

// SpawnPayload aliases host.SpawnSocketRequest so the bridge and supervisor
// share one wire schema.
type SpawnPayload = host.SpawnSocketRequest

func (s *Supervisor) spawnTimeout() time.Duration {
	if s.spawnTimeoutOverride > 0 {
		return s.spawnTimeoutOverride
	}
	return defaultSpawnTimeout
}

func (s *Supervisor) cancelPendingChild(id string, pending *sandboxSession) {
	removed := false
	s.mu.Lock()
	if s.sessions[id] == pending {
		delete(s.sessions, id)
		removed = true
	}
	s.mu.Unlock()
	if removed {
		pending.closeSetupLog()
	}
}

func (s *Supervisor) rollbackCommittedChild(id string, child *sandboxSession, sock string, ln net.Listener) {
	removed := false
	s.mu.Lock()
	if s.sessions[id] == child {
		child.ended = true
		delete(s.sessions, id)
		removed = true
	}
	s.mu.Unlock()
	if removed {
		child.closeSetupLog()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if sock != "" {
		_ = os.Remove(sock)
	}
	if s.ctl == nil {
		return
	}
	killCtx, killCancel := context.WithTimeout(context.Background(), spawnRollbackTimeout)
	_, _ = s.ctlCall(killCtx, "kill_session", guest.KillSessionReq{Session: id, GraceMS: spawnRollbackGraceMS})
	killCancel()
}

func (s *Supervisor) handleSpawn(w *proto.Writer, req proto.Request) {
	var payload SpawnPayload
	if err := json.Unmarshal(req.Args, &payload); err != nil {
		writeResponseError(w, req.ID, "bad_request", "invalid spawn request", "Update the host helper.")
		return
	}
	defer clear(payload.SecretEnv)
	s.rememberSecretEnv(payload.SecretEnv)

	cm := payload.Manifest
	launchArgv := cm.Agent.EffectiveLaunchArgv()
	if !api.ValidSessionID(cm.ID) || len(launchArgv) == 0 {
		writeResponseError(w, req.ID, "bad_request", "spawn requires a valid session id and command", "Update the host helper.")
		return
	}
	if cm.SandboxOf != "" && cm.SandboxOf != s.id {
		writeResponseError(w, req.ID, "bad_request", "sandbox_of does not match this sandbox", "Use the primary session ID.")
		return
	}
	cm.SandboxOf = s.id

	pending, primaryUnit, primaryImageRef, wallLevel, perr := s.reservePendingChild(&cm)
	if perr != nil {
		writeResponse(w, req.ID, nil, perr)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.spawnTimeout())
	defer cancel()

	proxyURL, boundSecretEnv, subscriptionRoute, boundPlaceholders := s.gatewayStartSettingsFor(cm.Agent.Kind)
	spawnReq := guest.SpawnReq{
		Session:           cm.ID,
		Name:              cm.Name,
		Agent:             cm.Agent.Kind,
		Argv:              launchArgv,
		Env:               cm.Env,
		Secrets:           payload.SecretEnv,
		Cwd:               cm.Cwd,
		Term:              cm.Term.Term,
		Cols:              cm.Term.Cols,
		Rows:              cm.Term.Rows,
		RunHook:           cm.RunHook,
		Notes:             payload.Notes,
		AgentID:           cm.Agent.AgentSessionID,
		IDSource:          cm.Agent.IDSource,
		Ephemeral:         payload.Ephemeral,
		WallLevel:         wallLevel,
		ImageRef:          primaryImageRef,
		ProxyURL:          proxyURL,
		BoundSecretEnv:    boundSecretEnv,
		BoundPlaceholders: boundPlaceholders,
		SubscriptionRoute: subscriptionRoute,
	}
	resp, err := s.ctlCall(ctx, "spawn", spawnReq)
	clear(spawnReq.Secrets)
	if err != nil {
		s.rollbackCommittedChild(cm.ID, pending, "", nil)
		writeResponseError(w, req.ID, "sandbox_stopped", "the sandbox did not answer spawn: "+err.Error(), "Check ls and resume the sandbox if stopped.")
		return
	}
	if !resp.OK {
		s.cancelPendingChild(cm.ID, pending)
		writeResponse(w, req.ID, nil, cleanGuestError(resp.Error, "spawn_failed", "guest spawn failed", "Check the command and try again."))
		return
	}
	var sr guest.SpawnResp
	if err := json.Unmarshal(resp.Result, &sr); err != nil || sr.PID <= 0 {
		s.rollbackCommittedChild(cm.ID, pending, "", nil)
		writeResponseError(w, req.ID, "spawn_failed", "guest spawn reply did not include a valid PID", "Check the session logs and try again.")
		return
	}

	sock, ln, lerr := listenChildSocket(cm.ID)
	if lerr != nil {
		s.rollbackCommittedChild(cm.ID, pending, "", nil)
		writeResponse(w, req.ID, nil, lerr)
		return
	}

	savedCopy, ok := s.commitSpawnedChild(pending, cm, sock, ln, sr, primaryUnit)
	if !ok {
		writeResponseError(w, req.ID, "sandbox_stopped", "the sandbox stopped while starting the session", "Resume the sandbox and try again.")
		return
	}

	if err := s.saveChild(cm.ID); err != nil {
		if s.log != nil {
			s.log.Error("spawned manifest not saved; rolling back child", "session", cm.ID, "err", err)
		}
		s.rollbackCommittedChild(cm.ID, pending, sock, ln)
		writeResponseError(w, req.ID, "save_failed", "could not save spawned session manifest: "+err.Error(), "Check disk space and permissions on the host.")
		return
	}
	s.allowAndRecordExtraAgent(ctx, cm.Agent.Kind)
	s.audit.Record(AuditEntry{Event: "spawn", Session: cm.ID, Detail: cm.Agent.Kind})
	go s.acceptChildLoop(pending)
	writeResponse(w, req.ID, savedCopy, nil)
}

func (s *Supervisor) reservePendingChild(cm *host.Manifest) (pending *sandboxSession, primaryUnit, primaryImageRef, wallLevel string, perr *proto.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended || s.stopping {
		return nil, "", "", "", &proto.Error{Code: "sandbox_stopped", Message: "the sandbox is stopped", Hint: "Wake the sandbox first with resume, then try again."}
	}
	if _, dup := s.sessions[cm.ID]; dup {
		return nil, "", "", "", &proto.Error{Code: "bad_request", Message: "session " + cm.ID + " already exists in this sandbox", Hint: "Try again."}
	}
	primaryUnit = s.m.Run.Unit
	primaryImageRef = host.SessionImageLabel(s.m)
	if cm.Cwd == "" {
		cm.Cwd = s.m.Cwd
	}
	if s.m.Wall != nil && cm.Wall == nil {
		wCopy := *s.m.Wall
		cm.Wall = &wCopy
	}
	if cm.Wall != nil {
		wallLevel = cm.Wall.Level
	}
	// Register a pending placeholder before dispatching ctl "spawn" so concurrent
	// duplicate spawns are rejected and early guest ctl events for this child are
	// buffered and replayed in order instead of dropped as foreign.
	placeholderM := snapshotManifest(cm)
	placeholderM.Status = host.Status{State: host.StateStarting, Since: time.Now().UTC(), Source: "spawn"}
	pending = &sandboxSession{
		id:           cm.ID,
		m:            &placeholderM,
		starting:     true,
		setupPending: cm.RunHook != "",
		acceptDone:   make(chan struct{}),
	}
	s.sessions[cm.ID] = pending
	return pending, primaryUnit, primaryImageRef, wallLevel, nil
}

func listenChildSocket(id string) (string, net.Listener, *proto.Error) {
	sock := paths.Socket(id)
	for _, dir := range []string{filepath.Dir(filepath.Dir(sock)), filepath.Dir(sock)} {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			return "", nil, &proto.Error{Code: "spawn_failed", Message: err.Error(), Hint: "Check runtime directory permissions."}
		}
	}
	ln, err := host.ListenPrivate(sock, "the spawned session's socket")
	if err != nil {
		return "", nil, &proto.Error{Code: "spawn_failed", Message: err.Error(), Hint: "Try again."}
	}
	return sock, ln, nil
}

func (s *Supervisor) commitSpawnedChild(pending *sandboxSession, cm host.Manifest, sock string, ln net.Listener, sr guest.SpawnResp, primaryUnit string) (host.Manifest, bool) {
	now := time.Now()
	nowUTC := now.UTC()
	cm.RunHook = ""
	cm.Run = host.Runtime{
		HolderPID: os.Getpid(),
		AgentPID:  sr.PID,
		Unit:      primaryUnit,
		Socket:    sock,
		BootID:    host.BootID(),
		StartedAt: nowUTC,
	}
	if exe, eerr := os.Executable(); eerr == nil {
		cm.HolderBinary = exe
	}
	cm.HostVersion = version.Version
	if sr.Cols > 0 && sr.Rows > 0 {
		cm.Term.Cols, cm.Term.Rows = sr.Cols, sr.Rows
	}
	cm.Status = host.Status{State: host.StateWorking, Since: nowUTC, Source: "spawn"}

	var fx eventSideEffects
	s.mu.Lock()
	if s.ended || s.stopping || s.sessions[cm.ID] != pending {
		removed := false
		if s.sessions[cm.ID] == pending {
			delete(s.sessions, cm.ID)
			removed = true
		}
		s.mu.Unlock()
		if removed {
			pending.closeSetupLog()
		}
		s.rollbackCommittedChild(cm.ID, pending, sock, ln)
		return host.Manifest{}, false
	}
	pending.m = &cm
	pending.ln = ln
	pending.starting = false
	queued := pending.earlyEvents
	pending.earlyEvents = nil
	for _, ev := range queued {
		s.applyGuestEventLocked(ev, now, nowUTC, &fx)
	}
	savedCopy := snapshotManifest(pending.m)
	s.enqueueEventSideEffectsLocked(&fx)
	s.mu.Unlock()
	s.drainEventSideEffects()
	return savedCopy, true
}

func (s *Supervisor) acceptChildLoop(child *sandboxSession) {
	defer close(child.acceptDone)
	for {
		conn, err := child.ln.Accept()
		if err != nil {
			return
		}
		if !s.trackConn(conn) {
			continue
		}
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			s.serveSessionConn(child.id, c)
		}(conn)
	}
}

func (s *Supervisor) killChildSession(id string) *proto.Error {
	s.mu.Lock()
	child := s.sessions[id]
	if child == nil || id == s.id || child.starting {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	resp, err := s.ctlCall(ctx, "kill_session", guest.KillSessionReq{Session: id, GraceMS: 1000})
	cancel()
	if err != nil {
		if s.log != nil {
			s.log.Warn("kill child session failed", "session", id, "err", err)
		}
		return &proto.Error{
			Code:    "kill_failed",
			Message: "could not stop child session: " + err.Error(),
			Hint:    "Check the session status with ls and retry kill.",
		}
	}
	if !resp.OK {
		return cleanGuestError(resp.Error, "kill_failed", "guest refused to stop child session", "Check the session status with ls and retry kill.")
	}

	s.mu.Lock()
	if s.sessions[id] != child {
		s.mu.Unlock()
		return nil
	}
	child.ended = true
	delete(s.sessions, id)
	s.mu.Unlock()
	child.closeSetupLog()

	if child.ln != nil {
		_ = child.ln.Close()
		if child.acceptDone != nil {
			<-child.acceptDone
		}
	}
	_ = os.Remove(paths.Socket(id))

	var saveErr error
	s.saveMu.Lock()
	if !s.closed {
		s.mu.Lock()
		child.m.SSHConnections = 0
		child.m.Status = host.Status{State: host.StateExited, Since: time.Now().UTC(), Reason: "killed by request", Claimed: false}
		cp := snapshotManifest(child.m)
		s.mu.Unlock()
		saveErr = cp.Save()
	}
	s.saveMu.Unlock()
	if saveErr != nil && s.log != nil {
		s.log.Warn("killed child manifest not saved", "session", id, "err", saveErr)
	}
	s.audit.Record(AuditEntry{Event: "kill", Session: id, Detail: "child session stopped"})
	if saveErr != nil {
		return &proto.Error{
			Code:    "save_failed",
			Message: "child session stopped, but saving its manifest failed: " + saveErr.Error(),
			Hint:    "Check disk space and permissions on the host.",
		}
	}
	return nil
}

func (s *Supervisor) closeChildSockets() {
	s.mu.Lock()
	var children []*sandboxSession
	for id, sess := range s.sessions {
		if id != s.id {
			children = append(children, sess)
		}
	}
	s.mu.Unlock()
	for _, child := range children {
		if child.ln != nil {
			_ = child.ln.Close()
			if child.acceptDone != nil {
				<-child.acceptDone
			}
		}
		_ = os.Remove(paths.Socket(child.id))
	}
}

// finalizeChildrenLocked marks all committed child sessions ended according to
// sr and returns copies of their manifests to save. Caller holds s.mu.
func (s *Supervisor) finalizeChildrenLocked(sr stopRequest, now time.Time) []*host.Manifest {
	var out []*host.Manifest
	for id, sess := range s.sessions {
		if id == s.id || sess.starting {
			continue
		}
		sess.ended = true
		applyStopToManifest(sess.m, sr, now)
		cp := snapshotManifest(sess.m)
		out = append(out, &cp)
	}
	return out
}

func (s *Supervisor) allowAndRecordExtraAgent(ctx context.Context, kind string) {
	ag, ok := agents.Find(kind)
	if !ok || len(ag.Egress) == 0 {
		return
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.recordExtraAgent(kind)
	s.allowAgentEgress(ctx, kind)
}

func (s *Supervisor) allowAgentEgress(ctx context.Context, kind string) {
	if s.egress == nil {
		return
	}
	ag, ok := agents.Find(kind)
	if !ok {
		return
	}
	for _, h := range ag.Egress {
		if h == "" {
			continue
		}
		if err := s.egress.Allow(ctx, h); err != nil {
			// Model gateway hosts and locked hosts intentionally refuse direct Allow.
			s.log.Debug("joining agent egress host not directly allowed", "agent", kind, "host", h, "err", err)
		}
	}
}

func (s *Supervisor) recordExtraAgent(kind string) {
	s.mu.Lock()
	if s.m.Wall == nil || kind == s.m.Agent.Kind || slices.Contains(s.m.Wall.ExtraAgents, kind) {
		s.mu.Unlock()
		return
	}
	wallCopy := *s.m.Wall
	wallCopy.ExtraAgents = append(slices.Clone(s.m.Wall.ExtraAgents), kind)
	s.m.Wall = &wallCopy
	s.dirty = true
	s.mu.Unlock()
	_ = s.save(false)
}
