package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

type vsockRedialer interface {
	RedialVsock(ctx context.Context) (net.Conn, error)
}

// bootFromMemorySnapshot restores a paused microvm from paths.MemorySnapshotDir,
// reconnects internal/link over vsock, sends ctl "resume", removes the snapshot
// directory to reclaim disk space, and registers host sockets for any live child
// sessions inside the restored microvm.
func (s *Supervisor) bootFromMemorySnapshot(bootTimeout time.Duration) error {
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
	defer cancel()

	conn, err := s.sb.Start(ctx)
	if err != nil {
		return err
	}
	s.sbStarted = true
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
	if rmErr := host.RemoveMemorySnapshot(s.id); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) && s.log != nil {
		s.log.Warn("remove memory snapshot after restore failed", "err", rmErr)
	}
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
	if cerr := s.handleFailedMemoryRestore(rerr); cerr != nil {
		clear(secretEnv)
		return false, errors.Join(rerr, cerr)
	}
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
	s.sbStarted = false
	s.bootSandboxCleaned = false
	s.bootStopUnconfirmed = false
	return false, nil
}

func (s *Supervisor) handleFailedMemoryRestore(rerr error) error {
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
	return s.cleanupFailedMemoryRestore()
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

func (s *Supervisor) cleanupFailedMemoryRestore() error {
	s.closeAlerts()
	if s.link != nil {
		_ = s.link.Close()
	}
	s.wg.Wait()
	// Require confirmed VMM termination and clean teardown before discarding
	// recovery state or permitting a cold-boot replacement against the same disks.
	s.bootSandboxCleaned = true
	if kerr := s.sb.Kill(); kerr != nil {
		s.bootStopUnconfirmed = true
		return fmt.Errorf("kill failed-restore sandbox: %w", kerr)
	}
	if s.sbStarted && !s.confirmSandboxExitAfterKill() {
		s.bootStopUnconfirmed = true
		return fmt.Errorf("failed-restore sandbox did not confirm exit within %s", s.sandboxExitWait())
	}
	if derr := s.sb.Destroy(); derr != nil {
		return fmt.Errorf("destroy failed-restore sandbox: %w", derr)
	}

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
	if rmErr := host.RemoveMemorySnapshot(s.id); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return fmt.Errorf("remove failed memory snapshot: %w", rmErr)
	}
	return nil
}
