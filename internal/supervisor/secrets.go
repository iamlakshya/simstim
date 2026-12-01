package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func (s *Supervisor) secretsBeforeStart(restored bool) (secretEnv, notes []string) {
	if note := s.armHostSubscription(); note != "" {
		notes = append(notes, note)
	}
	want := s.m.Secrets
	s.setMissingSecrets(nil)
	if len(want) == 0 {
		return nil, notes
	}
	var received map[string]api.Secret
	if !restored {
		received = s.awaitSecrets(want, s.opt.SecretsWait)
	}
	if received == nil {
		s.setMissingSecrets(append([]string(nil), want...))
		notes = append(notes, host.MissingSecretsNote(want, restored))
		return nil, notes
	}
	s.rememberSecretMap(received)
	exposedEnv, err := s.splitAndArmSecrets(want, received)
	if err != nil {
		s.log.Error("arm bound secrets failed", "err", err)
		boundMap := s.boundSecretMap()
		sshSet := s.sshKeySet()
		var missing []string
		for _, k := range want {
			if _, ok := boundMap[k]; ok || sshSet[k] {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			s.setMissingSecrets(missing)
			notes = append(notes, host.MissingSecretsNote(missing, restored))
		}
	}
	return exposedEnv, notes
}

// setMissingSecrets records the secrets the session lacks. It holds s.mu,
// because the egress loop may already be saving the manifest (initEgress runs
// before secretsBeforeStart).
func (s *Supervisor) setMissingSecrets(names []string) {
	s.mu.Lock()
	s.m.MissingSecrets = names
	s.mu.Unlock()
}

func (s *Supervisor) awaitSecrets(want []string, timeout time.Duration) map[string]api.Secret {
	ul, ok := s.ln.(*net.UnixListener)
	if !ok {
		return nil
	}
	deadline := time.Now().Add(timeout)
	_ = ul.SetDeadline(deadline)
	defer func() { _ = ul.SetDeadline(time.Time{}) }()
	for {
		conn, err := ul.Accept()
		if err != nil {
			s.log.Warn("secrets did not arrive, starting without them", "waited", timeout)
			return nil
		}
		vals, err := s.readSecrets(conn, want, deadline)
		_ = conn.Close()
		if err == nil {
			s.log.Info("secrets received", "count", len(vals))
			return vals
		}
	}
}

func (s *Supervisor) readSecrets(conn net.Conn, want []string, deadline time.Time) (map[string]api.Secret, error) {
	dl := time.Now().Add(3 * time.Second)
	if deadline.Before(dl) {
		dl = deadline
	}
	_ = conn.SetDeadline(dl)
	r := bufio.NewReader(conn)
	w := proto.NewWriter(conn)
	if f, err := proto.Read(r); err != nil || f.Type != proto.THello {
		return nil, errors.New("no hello")
	}
	if err := w.WriteJSON(proto.THello, proto.Hello{
		Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "supervisor",
	}); err != nil {
		return nil, err
	}
	if !s.fullPeer(conn) {
		s.serveLimited(conn, r, w)
		return nil, errors.New(host.ErrInside().Message)
	}
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.TRequest {
		return nil, errors.New("no request")
	}
	var req proto.Request
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		return nil, fmt.Errorf("read secrets request: %w", err)
	}
	fail := func(code, msg string) error {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: "Try again in a moment."}})
		return errors.New(msg)
	}
	if req.Op != "secrets" {
		return nil, fail("starting", "the session is starting")
	}
	var msg host.SecretsPayload
	if err := json.Unmarshal(req.Args, &msg); err != nil {
		return nil, fail("bad_request", "the secrets are not valid JSON")
	}
	vals := make(map[string]api.Secret, len(want))
	for _, k := range want {
		v, ok := msg.Env[k]
		if !ok {
			return nil, fail("bad_request", "the secret "+k+" is missing")
		}
		vals[k] = v
	}
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{"ok":true}`)})
	return vals, nil
}

func (s *Supervisor) finishSandboxExit(ex Exit) {
	close(s.doneCh)
	_ = s.link.Close()
	s.waitActiveImageSaves(2 * time.Second)
	s.mu.Lock()
	s.cpClosed = true
	s.mu.Unlock()
	s.closeAllPorts()
	s.closeAllConns()
	s.cpWG.Wait()
	s.wg.Wait()
	_ = s.sb.Destroy()

	var sandboxErrReason string
	var sandboxErrCode *int
	var sandboxErrSig string
	s.mu.Lock()
	s.m.GrantedPorts = nil
	s.m.SSHConnections = 0
	if !s.ended && !s.stopping {
		s.ended = true
		newKills := s.mem.Reap(s.id)
		oom := newKills && ex.Signal == syscall.SIGKILL.String()
		code := ex.Code
		if code == 0 && ex.Err != nil {
			code = 1
		}
		st := host.Status{
			State:    host.StateErrored,
			Since:    time.Now().UTC(),
			ExitCode: &code,
			Signal:   ex.Signal,
			OOM:      oom,
			Source:   "sandbox",
			Reason:   "the sandbox exited unexpectedly",
			Claimed:  false,
		}
		if oom {
			st.Reason = "oom"
		}
		s.m.Status = st
		if !s.alertedEnd {
			s.alertedEnd = true
			s.alertEnded(code, ex.Signal, oom)
		}
		sandboxErrReason = st.Reason
		sandboxErrCode = &code
		sandboxErrSig = ex.Signal
		s.audit.Record(AuditEntry{Event: "link_error", Session: s.id, ExitCode: &code, Signal: ex.Signal, OOM: oom})
	}
	childCopies := s.finalizeChildrenLocked(stopRequest{kind: stopKindKill, reason: "the sandbox exited unexpectedly"}, time.Now().UTC())
	s.mu.Unlock()
	if sandboxErrReason != "" {
		s.emitSandboxError(sandboxErrReason, sandboxErrCode, sandboxErrSig)
	}
	s.closeAlerts()
	_ = s.save(true)
	for _, cc := range childCopies {
		_ = cc.Save()
	}
	s.closeChildSockets()
	s.closeSocket()
	<-s.acceptDone
	s.clearSecretRules()
}

func (s *Supervisor) finishLinkClosed() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = s.sb.Stop(ctx, 2*time.Second)
	cancel()
	s.finishSandboxExit(s.sb.Wait())
}

// applyStartedRuntimeLocked populates the trusted host runtime metadata shared
// by cold start (finishStart) and memory restore (finishMemoryResume).
// Caller holds s.mu.
func (s *Supervisor) applyStartedRuntimeLocked(agentPID, cols, rows int, nowUTC time.Time) {
	s.m.RunHook = ""
	s.m.ForkPending = false
	s.m.SSHConnections = 0
	if u := host.OwnUnit(s.id); u != "" {
		s.m.Run.Unit = u
	}
	s.m.Run.HolderPID = os.Getpid()
	if agentPID > 0 {
		s.m.Run.AgentPID = agentPID
	}
	s.m.Run.Socket = paths.Socket(s.id)
	s.m.Run.BootID = host.BootID()
	s.m.Run.StartedAt = nowUTC
	if exe, err := os.Executable(); err == nil {
		s.m.HolderBinary = exe
	}
	s.m.HostVersion = version.Version
	if cols > 0 && rows > 0 {
		s.m.Term.Cols, s.m.Term.Rows = cols, rows
	}
}

// finishStart records the trusted start metadata from StartResp, logs the
// start audit event, and replays any guest ctl events that arrived before
// start completed. All of this happens before the first post-start manifest is
// written, so an early guest exit can never write StateErrored with AgentPID 0.
func (s *Supervisor) finishStart(sr guest.StartResp, restored bool) {
	now := time.Now()
	nowUTC := now.UTC()
	var fx eventSideEffects
	s.mu.Lock()
	s.applyStartedRuntimeLocked(sr.AgentPID, sr.Cols, sr.Rows, nowUTC)
	if s.memoryFallback != "" {
		if s.m.Labels == nil {
			s.m.Labels = map[string]string{}
		}
		s.m.Labels[host.MemoryFallbackLabel] = s.memoryFallback
	} else {
		delete(s.m.Labels, host.MemoryFallbackLabel)
	}
	if !s.ended {
		s.m.Status = host.Status{State: host.StateWorking, Since: nowUTC, Source: "start"}
	}
	s.lastHB = now
	s.starting = false
	s.guestCtlPorts = sr.CtlPorts
	wallLvl, wallDrv, downgradeDetail, exposedDetail := "", "", "", ""
	if s.m.Wall != nil {
		wallLvl, wallDrv = s.m.Wall.Level, s.m.Wall.Driver
		downgradeDetail = host.WallDowngradeDetail(s.m.Wall)
		if len(s.m.Wall.ExposedSecrets) > 0 {
			exposedDetail = strings.Join(s.m.Wall.ExposedSecrets, ", ")
		}
	}
	s.audit.Record(AuditEntry{Event: "start", Session: s.id, Wall: wallLvl, Driver: wallDrv})
	if !restored && downgradeDetail != "" {
		s.audit.Record(AuditEntry{Event: "wall_downgraded", Session: s.id, Wall: wallLvl, Driver: wallDrv, Detail: downgradeDetail})
	}
	if !restored && exposedDetail != "" {
		s.audit.Record(AuditEntry{Event: "secret_exposed", Session: s.id, Wall: wallLvl, Driver: wallDrv, Detail: exposedDetail})
	}
	queued := s.earlyEvents
	s.earlyEvents = nil
	for _, ev := range queued {
		s.applyGuestEventLocked(ev, now, nowUTC, &fx)
	}
	s.mu.Unlock()
	s.runEventSideEffects(&fx)
}
