package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/supply"
	"github.com/iamlakshya/simstim/internal/version"
)

const defaultSandboxExitWait = 5 * time.Second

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
	s.m.Run.StopUnconfirmed = false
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
	s.enqueueEventSideEffectsLocked(&fx)
	s.mu.Unlock()
	s.drainEventSideEffects()
}

func (s *Supervisor) sandboxExitWait() time.Duration {
	if s.sbExitWaitOverride > 0 {
		return s.sbExitWaitOverride
	}
	return defaultSandboxExitWait
}

func (s *Supervisor) waitSandboxExitBounded(sbExit <-chan Exit, timeout time.Duration) (Exit, bool) {
	if sbExit == nil {
		return Exit{}, true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case ex := <-sbExit:
		return ex, true
	case <-timer.C:
		return Exit{}, false
	}
}

func (s *Supervisor) stopAndWaitSandbox(grace time.Duration, sbExit <-chan Exit) (Exit, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	stopErr := s.sb.Stop(ctx, grace)
	cancel()
	if stopErr != nil && s.log != nil {
		s.log.Warn("sandbox stop failed", "err", stopErr)
	}
	if sbExit == nil {
		if stopErr == nil {
			return Exit{}, true, nil
		}
		killErr := s.sb.Kill()
		if killErr != nil && s.log != nil {
			s.log.Warn("sandbox kill escalation failed", "err", killErr)
		}
		if killErr == nil {
			return Exit{}, true, stopErr
		}
		combined := errors.Join(stopErr, killErr)
		if s.log != nil {
			s.log.Error("sandbox exit unconfirmed; preserving runtime ownership", "err", combined)
		}
		return Exit{Code: 1, Err: combined}, false, combined
	}
	waitLimit := s.sandboxExitWait()
	if ex, ok := s.waitSandboxExitBounded(sbExit, waitLimit); ok {
		return ex, true, stopErr
	}
	killErr := s.sb.Kill()
	if killErr != nil && s.log != nil {
		s.log.Warn("sandbox kill escalation failed", "err", killErr)
	}
	if ex, ok := s.waitSandboxExitBounded(sbExit, waitLimit); ok {
		return ex, true, errors.Join(stopErr, killErr)
	}
	timeoutErr := fmt.Errorf("sandbox did not confirm exit within %s", 2*waitLimit)
	combined := errors.Join(stopErr, killErr, timeoutErr)
	if s.log != nil {
		s.log.Error("sandbox exit unconfirmed; preserving runtime ownership", "err", combined)
	}
	return Exit{Code: 1, Err: combined}, false, combined
}

func (s *Supervisor) confirmSandboxExitAfterKill() bool {
	waitCh := make(chan Exit, 1)
	go func() { waitCh <- s.sb.Wait() }()
	_, ok := s.waitSandboxExitBounded(waitCh, s.sandboxExitWait())
	return ok
}

// cleanupFailedBoot terminates s.sb after a bootSandbox error and gates
// destructive cleanup (Destroy) strictly on confirmed termination so recovery
// endpoints are preserved if the VMM or sandbox process failed to exit.
func (s *Supervisor) cleanupFailedBoot() {
	if s.bootSandboxCleaned || s.sb == nil {
		return
	}
	s.bootSandboxCleaned = true
	if kerr := s.sb.Kill(); kerr != nil {
		s.bootStopUnconfirmed = true
		if s.log != nil {
			s.log.Error("failed-boot sandbox kill failed; skipping destroy", "err", kerr)
		}
		return
	}
	if s.sbStarted && !s.confirmSandboxExitAfterKill() {
		s.bootStopUnconfirmed = true
		if s.log != nil {
			s.log.Error("failed-boot sandbox exit unconfirmed; skipping destroy", "timeout", s.sandboxExitWait())
		}
		return
	}
	if derr := s.sb.Destroy(); derr != nil && s.log != nil {
		s.log.Warn("failed-boot sandbox destroy failed", "err", derr)
	}
}

func (s *Supervisor) logBootFailure(err error) {
	if s.log == nil {
		return
	}
	cleanErr := s.redactText(err.Error())
	attrs := []any{"err", cleanErr}
	if s.id != "" {
		attrs = append(attrs, "log", paths.SupervisorLog(s.id))
	}
	if s.sb != nil {
		if exiter, ok := s.sb.(interface{ ExitStatus() (Exit, bool) }); ok {
			if ex, exited := exiter.ExitStatus(); exited {
				if ex.Signal != "" {
					attrs = append(attrs, "vmm_signal", ex.Signal)
				} else {
					attrs = append(attrs, "vmm_exit_code", ex.Code)
				}
			}
		}
		if sr, ok := s.sb.(interface{ Stderr() string }); ok {
			if raw := strings.TrimSpace(sr.Stderr()); raw != "" {
				attrs = append(attrs, "vmm_stderr", tailUTF8(s.redactText(raw), maxLoggedVMMStderrBytes))
			}
		}
	}
	s.log.Error("sandbox start failed", attrs...)
}

func (s *Supervisor) finishBootFailure(err error) error {
	s.logBootFailure(err)
	code, source, reason := 127, "", startErrorReason(s.redactText(err.Error()))
	if varDM := (*supply.DigestMismatchError)(nil); errors.As(err, &varDM) {
		source, reason = supply.CodeDigestMismatch, api.CleanText(varDM.Msg, maxDetailRunes)
	}
	if reason == "" {
		reason = "sandbox failed to start"
	}
	s.wg.Wait()
	s.cleanupFailedBoot()
	s.mu.Lock()
	if s.bootStopUnconfirmed {
		s.m.Run.StopUnconfirmed = true
		if s.m.Run.BootID == "" {
			s.m.Run.BootID = host.BootID()
		}
	}
	s.m.Status = host.Status{State: host.StateErrored, Since: time.Now().UTC(), Source: source, ExitCode: &code, Reason: reason}
	s.mu.Unlock()
	if serr := s.save(true); serr != nil {
		s.log.Error("final manifest save failed", "err", serr)
	}
	s.emitStartError(reason)
	if s.bootStopUnconfirmed {
		s.closeSocketKeepFile()
	}
	return err
}
