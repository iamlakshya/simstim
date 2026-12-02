package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

type vsockRedialer interface {
	RedialVsock(ctx context.Context) (net.Conn, error)
}

// bootFromMemorySnapshot restores a paused microvm from paths.MemorySnapshotDir,
// reconnects internal/link over vsock, sends ctl "resume", removes the snapshot
// directory to reclaim disk space, and reopens host sockets for any live child
// sessions inside the restored microvm.
func (s *Supervisor) bootFromMemorySnapshot(bootTimeout time.Duration) error {
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
	defer cancel()

	conn, err := s.sb.Start(ctx)
	if err != nil {
		return err
	}
	tSB := time.Now()

	caCertPEM := ""
	if s.egress != nil {
		caCertPEM = s.egress.CACertPEM()
	}
	rr, tCtl, err := s.connectAndResumeRestoredGuest(bootTimeout, conn, caCertPEM)
	if err != nil {
		return err
	}
	primary, ok := findPrimaryResumedHolder(rr.Holders, s.id)
	if !ok {
		return errors.New("restored guest reported no primary session holder")
	}

	s.finishMemoryResume(primary, rr.Holders)
	_ = host.RemoveMemorySnapshot(s.id)
	s.log.Info("sandbox restored from memory",
		"vmm_restore_ms", tSB.Sub(t0).Milliseconds(),
		"link_ctl_ms", tCtl.Sub(tSB).Milliseconds(),
		"total_ms", time.Since(t0).Milliseconds(),
		"holders", len(rr.Holders),
	)
	return nil
}

// connectAndResumeRestoredGuest opens the ctl stream and sends ctl "resume" to
// the restored guest. When the VMM supports vsock redial (Firecracker emits
// VIRTIO_VSOCK_EVENT_TRANSPORT_RESET asynchronously right after snapshot load),
// a dropped initial connection is retried cleanly while the VMM stays alive.
func (s *Supervisor) connectAndResumeRestoredGuest(bootTimeout time.Duration, conn net.Conn, caCertPEM string) (guest.ResumeResp, time.Time, error) {
	redialer, canRedial := s.sb.(vsockRedialer)
	maxAttempts := 1
	if canRedial {
		maxAttempts = 6
	}
	deadline := time.Now().Add(bootTimeout)
	var lastErr error
	curConn := conn
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		s.link = link.New(curConn, link.Supervisor, link.Options{})
		openCtx, openCancel := context.WithDeadline(context.Background(), deadline)
		ctl, err := s.link.Open(openCtx, link.KindCtl, nil)
		openCancel()
		if err != nil {
			_ = s.link.Close()
			lastErr = fmt.Errorf("open ctl stream after memory restore: %w", err)
			if attempt < maxAttempts && time.Now().Before(deadline) {
				redialCtx, redialCancel := context.WithDeadline(context.Background(), deadline)
				curConn, err = redialAfterReset(redialCtx, redialer)
				redialCancel()
				if err != nil {
					return guest.ResumeResp{}, time.Time{}, fmt.Errorf("redial vsock after memory restore: %w", err)
				}
				continue
			}
			return guest.ResumeResp{}, time.Time{}, attachVMMStderr(s.sb, lastErr)
		}
		tCtl := time.Now()
		s.ctl = ctl
		s.ctlW = proto.NewWriter(ctl)
		s.initAlerts()
		s.wg.Add(2)
		go s.ctlReadLoop()
		go s.linkAcceptLoop()

		req := guest.ResumeReq{
			CACertPEM:        caCertPEM,
			HostTimeUnixNano: time.Now().UnixNano(),
			SSHAgent:         s.hasSSHKeys(),
		}
		callCtx, callCancel := context.WithDeadline(context.Background(), deadline)
		resp, err := s.ctlCall(callCtx, "resume", req)
		callCancel()
		if err != nil {
			lastErr = fmt.Errorf("ctl resume after memory restore: %w", err)
			if attempt < maxAttempts && time.Now().Before(deadline) {
				s.resetRestoreLink()
				redialCtx, redialCancel := context.WithDeadline(context.Background(), deadline)
				curConn, err = redialAfterReset(redialCtx, redialer)
				redialCancel()
				if err != nil {
					return guest.ResumeResp{}, time.Time{}, fmt.Errorf("redial vsock after memory restore: %w", err)
				}
				continue
			}
			return guest.ResumeResp{}, time.Time{}, attachVMMStderr(s.sb, lastErr)
		}
		if !resp.OK {
			ce := cleanGuestError(resp.Error, "resume_failed", "guest resume after memory restore failed", "Stop and resume the session cold.")
			return guest.ResumeResp{}, time.Time{}, ce
		}
		var rr guest.ResumeResp
		if err := json.Unmarshal(resp.Result, &rr); err != nil {
			return guest.ResumeResp{}, time.Time{}, fmt.Errorf("decode guest resume response: %w", err)
		}
		return rr, tCtl, nil
	}
	return guest.ResumeResp{}, time.Time{}, attachVMMStderr(s.sb, lastErr)
}

func redialAfterReset(ctx context.Context, r vsockRedialer) (net.Conn, error) {
	t := time.NewTimer(50 * time.Millisecond)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return r.RedialVsock(ctx)
}

func (s *Supervisor) resetRestoreLink() {
	s.closeAlerts()
	if s.link != nil {
		_ = s.link.Close()
	}
	s.wg.Wait()
	s.mu.Lock()
	s.link = nil
	s.ctl = nil
	s.ctlW = nil
	s.ctlDone = make(chan struct{})
	s.earlyEvents = nil
	s.mu.Unlock()
}

func attachVMMStderr(sb Sandbox, err error) error {
	if sr, ok := sb.(interface{ Stderr() string }); ok {
		if msg := sr.Stderr(); msg != "" {
			return fmt.Errorf("%w (%s)", err, api.CleanText(msg, 240))
		}
	}
	return err
}

func findPrimaryResumedHolder(holders []guest.ResumedHolder, primaryID string) (guest.ResumedHolder, bool) {
	for _, h := range holders {
		if h.Session == primaryID {
			return h, true
		}
	}
	return guest.ResumedHolder{}, false
}

// resumedHolderStatus validates and cleans a guest holder's cached status
// reported by ctl "resume" so idle or needs_input sessions remain accurately
// reported after a memory restore without trusting arbitrary guest strings.
func resumedHolderStatus(h guest.ResumedHolder, nowUTC time.Time) (host.Status, *host.GuestClaims) {
	switch h.State {
	case api.StateWorking, api.StateIdle, api.StateNeedsInput, api.StateErrored:
		src := h.Source
		if src == "" || !sourcePattern.MatchString(src) {
			src = "guest"
		}
		reason := api.CleanText(h.Reason, maxReasonRunes)
		st := host.Status{
			State:      h.State,
			Since:      nowUTC,
			Source:     src,
			Reason:     reason,
			FullScreen: h.FullScreen,
			Claimed:    true,
		}
		gc := &host.GuestClaims{
			State:      h.State,
			Source:     src,
			Reason:     reason,
			FullScreen: h.FullScreen,
			Since:      nowUTC,
			UpdatedAt:  nowUTC,
		}
		return st, gc
	default:
		return host.Status{State: host.StateWorking, Since: nowUTC, Source: "memory_restore"}, nil
	}
}

func (s *Supervisor) finishMemoryResume(primary guest.ResumedHolder, all []guest.ResumedHolder) {
	now := time.Now()
	nowUTC := now.UTC()

	s.mu.Lock()
	unitName := s.m.Run.Unit
	s.mu.Unlock()
	if u := host.OwnUnit(s.id); u != "" {
		unitName = u
	}

	// Prepare resumed child sessions before clearing s.starting so early ctl
	// events for those children are applied in order rather than dropped as
	// foreign.
	prepared := s.prepareResumedChildren(all, unitName, nowUTC)

	var fx eventSideEffects
	var registered []*sandboxSession
	var duplicates []*sandboxSession
	s.mu.Lock()
	if s.ended || s.stopping {
		s.mu.Unlock()
		closePreparedChildren(prepared)
		return
	}
	s.applyStartedRuntimeLocked(primary.AgentPID, primary.Cols, primary.Rows, nowUTC)
	if s.m.Wall != nil {
		s.m.Wall.MemoryKept = false
	}
	if s.m.Labels == nil {
		s.m.Labels = map[string]string{}
	}
	s.m.Labels[host.MemoryRestoredLabel] = nowUTC.Format(time.RFC3339Nano)
	delete(s.m.Labels, host.MemoryFallbackLabel)
	st, gc := resumedHolderStatus(primary, nowUTC)
	st.OOM = s.m.Status.OOM
	s.m.Status = st
	if gc != nil {
		s.m.Guest = gc
	}
	for _, child := range prepared {
		if _, exists := s.sessions[child.id]; exists {
			duplicates = append(duplicates, child)
			continue
		}
		s.sessions[child.id] = child
		registered = append(registered, child)
	}
	s.lastHB = now
	s.starting = false
	s.guestCtlPorts = true
	wallLvl, wallDrv := "", ""
	if s.m.Wall != nil {
		wallLvl, wallDrv = s.m.Wall.Level, s.m.Wall.Driver
	}
	s.audit.Record(AuditEntry{Event: "resume_memory", Session: s.id, Wall: wallLvl, Driver: wallDrv, Detail: "restored from memory snapshot"})
	queued := s.earlyEvents
	s.earlyEvents = nil
	for _, ev := range queued {
		s.applyGuestEventLocked(ev, now, nowUTC, &fx)
	}
	s.enqueueEventSideEffectsLocked(&fx)
	s.mu.Unlock()
	closePreparedChildren(duplicates)
	s.drainEventSideEffects()

	for _, child := range registered {
		if err := s.saveChild(child.id); err != nil && s.log != nil {
			s.log.Warn("resumed child manifest not saved", "session", child.id, "err", err)
		}
		go s.acceptChildLoop(child)
	}
}

const maxResumedChildren = 64

func (s *Supervisor) prepareResumedChildren(all []guest.ResumedHolder, unitName string, nowUTC time.Time) []*sandboxSession {
	var out []*sandboxSession
	seen := make(map[string]struct{}, len(all))
	for _, h := range all {
		if h.Session == "" || h.Session == s.id || !h.Alive {
			continue
		}
		if !api.ValidSessionID(h.Session) {
			if s.log != nil {
				s.log.Warn("ignoring invalid resumed child session id", "session", api.CleanText(h.Session, 64))
			}
			continue
		}
		if _, dup := seen[h.Session]; dup {
			if s.log != nil {
				s.log.Warn("ignoring duplicate resumed child session id", "session", h.Session)
			}
			continue
		}
		if len(out) >= maxResumedChildren {
			if s.log != nil {
				s.log.Warn("resumed child session limit reached", "limit", maxResumedChildren)
			}
			break
		}
		seen[h.Session] = struct{}{}
		if child := s.prepareResumedChild(h, unitName, nowUTC); child != nil {
			out = append(out, child)
		}
	}
	return out
}

func closePreparedChildren(children []*sandboxSession) {
	for _, child := range children {
		if child.ln != nil {
			_ = child.ln.Close()
		}
		_ = os.Remove(paths.Socket(child.id))
	}
}

func (s *Supervisor) prepareResumedChild(h guest.ResumedHolder, unitName string, nowUTC time.Time) *sandboxSession {
	cm, err := host.LoadManifest(h.Session)
	if err != nil || cm.SandboxOf != s.id {
		return nil
	}
	sock := paths.Socket(cm.ID)
	for _, dir := range []string{filepath.Dir(filepath.Dir(sock)), filepath.Dir(sock)} {
		if err := paths.EnsurePrivateDir(dir); err != nil {
			if s.log != nil {
				s.log.Warn("reopen resumed child socket dir failed", "session", cm.ID, "err", err)
			}
			return nil
		}
	}
	ln, err := host.ListenPrivate(sock, "the resumed child session's socket")
	if err != nil {
		if s.log != nil {
			s.log.Warn("reopen resumed child socket failed", "session", cm.ID, "err", err)
		}
		return nil
	}
	cm.SSHConnections = 0
	cm.Run = host.Runtime{
		HolderPID: os.Getpid(),
		AgentPID:  h.AgentPID,
		Unit:      unitName,
		Socket:    sock,
		BootID:    host.BootID(),
		StartedAt: nowUTC,
	}
	if exe, eerr := os.Executable(); eerr == nil {
		cm.HolderBinary = exe
	}
	cm.HostVersion = version.Version
	if h.Cols > 0 && h.Rows > 0 {
		cm.Term.Cols, cm.Term.Rows = h.Cols, h.Rows
	}
	if cm.Wall != nil {
		cm.Wall.MemoryKept = false
	}
	st, gc := resumedHolderStatus(h, nowUTC)
	st.OOM = cm.Status.OOM
	cm.Status = st
	if gc != nil {
		cm.Guest = gc
	}
	return &sandboxSession{
		id:         cm.ID,
		m:          cm,
		ln:         ln,
		acceptDone: make(chan struct{}),
	}
}

const maxLoggedVMMStderrBytes = 8 << 10

func (s *Supervisor) recordPreBootMemoryFallback(raw string) {
	if raw == "" {
		return
	}
	reason := memoryFallbackSummary(s.redactText(raw))
	s.memoryFallback = reason
	s.log.Warn("memory snapshot skipped; starting cold", "reason", reason)
	s.audit.Record(AuditEntry{Event: "resume_memory_fallback", Session: s.id, Detail: reason})
}

func (s *Supervisor) tryRestoreMemoryBeforeColdBoot(bootTimeout time.Duration, secretEnv []string) (restored bool, err error) {
	rerr := s.bootFromMemorySnapshot(bootTimeout)
	if rerr == nil {
		clear(secretEnv)
		host.RemoveGuestSeedStage(s.id)
		return true, nil
	}
	s.handleFailedMemoryRestore(rerr)
	if s.opt.ColdSandbox == nil {
		clear(secretEnv)
		return false, rerr
	}
	coldSB, cerr := s.opt.ColdSandbox()
	if cerr != nil {
		clear(secretEnv)
		return false, cerr
	}
	s.sb = coldSB
	return false, nil
}

func (s *Supervisor) handleFailedMemoryRestore(rerr error) {
	vmmStderr := ""
	if sr, ok := s.sb.(interface{ Stderr() string }); ok {
		if raw := strings.TrimSpace(sr.Stderr()); raw != "" {
			vmmStderr = tailUTF8(s.redactText(raw), maxLoggedVMMStderrBytes)
		}
	}
	cleanErr := s.redactText(rerr.Error())
	summary := memoryFallbackSummary(cleanErr)
	logAttrs := []any{"err", cleanErr}
	if vmmStderr != "" {
		logAttrs = append(logAttrs, "vmm_stderr", vmmStderr)
	}
	s.log.Warn("memory snapshot restore failed; falling back to cold boot", logAttrs...)
	s.audit.Record(AuditEntry{Event: "resume_memory_fallback", Session: s.id, Detail: summary})
	s.mu.Lock()
	s.memoryFallback = summary
	s.mu.Unlock()
	s.cleanupFailedMemoryRestore()
}

func memoryFallbackSummary(raw string) string {
	msg := strings.TrimSpace(raw)
	msg = strings.TrimPrefix(msg, "sandbox_boot:")
	msg = strings.TrimSpace(msg)
	if i := strings.Index(msg, ". Try:"); i > 0 {
		msg = strings.TrimSpace(msg[:i])
	} else if i := strings.Index(msg, " Try:"); i > 0 {
		msg = strings.TrimSpace(msg[:i])
	}
	msg = strings.TrimRight(msg, ".")
	msg = api.CleanText(msg, maxReasonRunes)
	if msg == "" {
		return "memory restore failed"
	}
	return msg
}

func tailUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func (s *Supervisor) cleanupFailedMemoryRestore() {
	s.closeAlerts()
	if s.link != nil {
		_ = s.link.Close()
	}
	_ = s.sb.Kill()
	_ = s.sb.Destroy()
	s.wg.Wait()

	s.mu.Lock()
	s.link = nil
	s.ctl = nil
	s.ctlW = nil
	s.ctlDone = make(chan struct{})
	s.starting = true
	s.earlyEvents = nil
	if s.m != nil && s.m.Wall != nil {
		s.m.Wall.MemoryKept = false
	}
	s.mu.Unlock()
	_ = host.RemoveMemorySnapshot(s.id)
}
