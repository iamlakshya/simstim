package supervisor

import (
	"os"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/version"
)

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
	s.enqueueEventSideEffectsLocked(&fx)
	s.mu.Unlock()
	s.drainEventSideEffects()
}
