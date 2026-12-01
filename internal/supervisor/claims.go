package supervisor

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	// MaxCtlEventBytes caps each ctl TEvent payload from the guest (spec 5.3 & 10.3).
	MaxCtlEventBytes = 64 << 10
	// MaxClaimPorts caps the number of ports accepted in one guest claim (spec 10.3).
	MaxClaimPorts = 64
	// MaxClaimRefs caps the number of git branch heads accepted in one guest claim (spec 10.3, 21.2).
	MaxClaimRefs = 128
	// MaxCtlEventsPerSec caps the sustained rate of ctl events from the guest (spec 10.3).
	MaxCtlEventsPerSec = 20

	maxReasonRunes     = 200
	maxDetailRunes     = 500
	maxSignalRunes     = 32
	maxAgentIDLen      = 256
	maxRefNameRunes    = 256
	maxSetupEventLines = 64
)

var (
	sourcePattern    = regexp.MustCompile(`^[a-z0-9:._-]{1,64}$`)
	errorCodePattern = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
)

// cleanGuestError cleans an untrusted proto.Error returned by the guest so no
// control characters, bidi overrides, invalid codes or raw Data fields cross
// the wall (spec 5.3).
func cleanGuestError(e *proto.Error, fallbackCode, fallbackMsg, fallbackHint string) *proto.Error {
	if e == nil {
		return &proto.Error{Code: fallbackCode, Message: fallbackMsg, Hint: fallbackHint}
	}
	code := e.Code
	if !errorCodePattern.MatchString(code) {
		code = fallbackCode
	}
	msg := api.CleanText(e.Message, maxDetailRunes)
	if msg == "" {
		msg = fallbackMsg
	}
	hint := api.CleanText(e.Hint, maxReasonRunes)
	if hint == "" {
		hint = fallbackHint
	}
	return &proto.Error{Code: code, Message: msg, Hint: hint}
}

// ParseEvent validates and cleans one ctl TEvent JSON payload from the guest.
// Every string kept from a guest claim is cleaned through api.CleanText.
func ParseEvent(raw []byte) (guest.Event, error) {
	if len(raw) == 0 {
		return guest.Event{}, errors.New("ctl event is empty")
	}
	if len(raw) > MaxCtlEventBytes {
		return guest.Event{}, fmt.Errorf("ctl event has %d bytes, over the %d-byte limit", len(raw), MaxCtlEventBytes)
	}
	var ev guest.Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		return guest.Event{}, fmt.Errorf("decode ctl event: %w", err)
	}
	ev.Session = api.CleanText(ev.Session, 64)
	switch ev.Type {
	case "status":
		if ev.Source == "" {
			ev.Source = "guest"
		} else if !sourcePattern.MatchString(ev.Source) {
			return guest.Event{}, fmt.Errorf("invalid claimed status source %q", api.CleanText(ev.Source, 64))
		}
		switch ev.State {
		case api.StateWorking, api.StateIdle, api.StateNeedsInput:
		case api.StateErrored:
			if !api.IsStatusSequenceSource(ev.Source) {
				return guest.Event{}, fmt.Errorf("invalid claimed status state %q", api.CleanText(ev.State, 32))
			}
		default:
			return guest.Event{}, fmt.Errorf("invalid claimed status state %q", api.CleanText(ev.State, 32))
		}
		ev.Reason = api.CleanText(ev.Reason, maxReasonRunes)
		return ev, nil

	case "alert":
		switch ev.Kind {
		case alerts.NeedsInput, alerts.TurnDone, alerts.Memory:
		default:
			return guest.Event{}, fmt.Errorf("invalid guest alert kind %q", api.CleanText(ev.Kind, 32))
		}
		ev.Detail = api.CleanText(ev.Detail, maxDetailRunes)
		if ev.TurnNS < 0 {
			ev.TurnNS = 0
		}
		return ev, nil

	case "agent_id":
		if ev.AgentID == "" || len(ev.AgentID) > maxAgentIDLen {
			return guest.Event{}, errors.New("invalid agent_id length")
		}
		ev.IDSource = api.CleanText(ev.IDSource, 64)
		return ev, nil

	case "ports":
		ev.Ports = cleanPorts(ev.Ports)
		return ev, nil

	case "ended":
		ev.Signal = api.CleanText(ev.Signal, maxSignalRunes)
		return ev, nil

	case "resize":
		if ev.Cols <= 0 || ev.Rows <= 0 {
			return guest.Event{}, errors.New("invalid resize dimensions")
		}
		ev.Cols = min(ev.Cols, 4096)
		ev.Rows = min(ev.Rows, 2048)
		return ev, nil

	case "mem":
		ev.MemUsed = max(ev.MemUsed, 0)
		ev.MemTotal = max(ev.MemTotal, 0)
		ev.MemAvailable = max(ev.MemAvailable, 0)
		ev.MemAgentRSS = max(ev.MemAgentRSS, 0)
		ev.MemOverhead = max(ev.MemOverhead, 0)
		ev.OOMKills = max(ev.OOMKills, 0)
		return ev, nil

	case "refs":
		ev.Refs = cleanRefs(ev.Refs)
		return ev, nil

	case "setup":
		ev.Detail = api.CleanText(ev.Detail, maxDetailRunes)
		ev.Reason = api.CleanText(ev.Reason, maxReasonRunes)
		if ev.ExitCode < 0 || ev.ExitCode > 255 {
			return guest.Event{}, fmt.Errorf("invalid setup exit code %d", ev.ExitCode)
		}
		return ev, nil

	case "setup_skipped":
		ev.Detail = api.CleanText(ev.Detail, maxDetailRunes)
		ev.Reason = api.CleanText(ev.Reason, maxReasonRunes)
		return ev, nil

	case "setup_output":
		ev.Detail = ""
		ev.Reason = ""
		ev.Lines = cleanSetupLines(ev.Lines)
		if len(ev.Lines) == 0 {
			return guest.Event{}, errors.New("empty setup_output lines")
		}
		return ev, nil

	case "heartbeat", "activity", "debug":
		return ev, nil

	default:
		return guest.Event{}, fmt.Errorf("unknown ctl event type %q", api.CleanText(ev.Type, 32))
	}
}

func cleanSetupLines(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	if len(in) > maxSetupEventLines {
		in = in[:maxSetupEventLines]
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if cleaned := api.CleanText(raw, maxDetailRunes); cleaned != "" {
			out = append(out, cleaned)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cleanPorts(in []api.Port) []api.Port {
	if len(in) == 0 {
		return nil
	}
	if len(in) > MaxClaimPorts {
		in = in[:MaxClaimPorts]
	}
	out := make([]api.Port, 0, len(in))
	for _, p := range in {
		if p.Port <= 0 || p.Port > 65535 {
			continue
		}
		out = append(out, api.Port{
			Port:    p.Port,
			Address: api.CleanText(p.Address, 64),
			PID:     max(p.PID, 0),
			Process: api.CleanText(p.Process, 64),
		})
	}
	return out
}

func cleanRefs(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make(map[string]string, min(len(keys), MaxClaimRefs))
	for _, k := range keys {
		if len(out) >= MaxClaimRefs {
			break
		}
		ck := api.CleanText(k, maxRefNameRunes)
		cv := api.CleanText(in[k], 64)
		if ck == "" || !api.IsValidGitOID(cv) {
			continue
		}
		out[ck] = cv
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// eventLimiter is a simple token bucket capping guest ctl events at rate/s.
type eventLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newEventLimiter(perSec int) *eventLimiter {
	f := float64(perSec)
	return &eventLimiter{rate: f, burst: f, tokens: f, last: time.Now()}
}

func (l *eventLimiter) Allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
		l.tokens = min(l.burst, l.tokens+elapsed*l.rate)
		l.last = now
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// handleHoldState folds trusted held-request transitions from the egress
// process into the session's trusted status, Held list and egress_blocked
// alert stream (isolation spec 7.2, 9.4 and 10.8).
func (s *Supervisor) handleHoldState(ev egress.HoldStateEvent) {
	nowUTC := time.Now().UTC()
	var alertEv *alerts.Event
	var d *alerts.Dispatcher

	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	if ev.Revision > 0 {
		if ev.Revision <= s.holdRev {
			s.mu.Unlock()
			return
		}
		s.holdRev = ev.Revision
	}
	s.held = slices.Clone(ev.Held)
	s.askPaused = ev.AskPaused
	if len(ev.Held) > 0 {
		heldTargets := make([]string, 0, len(ev.Held))
		for _, h := range ev.Held {
			heldTargets = append(heldTargets, net.JoinHostPort(h.Host, strconv.Itoa(h.Port)))
		}
		s.m.Held = heldTargets
		first := heldTargets[0]
		s.m.Status = host.Status{
			State:      host.StateNeedsInput,
			Since:      nowUTC,
			Source:     api.NetworkSource,
			Reason:     "wants " + first,
			FullScreen: s.m.Status.FullScreen,
			OOM:        s.m.Status.OOM,
			Claimed:    false,
		}
	} else {
		s.m.Held = nil
		if s.m.Status.Source == api.NetworkSource {
			if s.m.Guest != nil && s.m.Guest.State != "" {
				s.m.Status = host.Status{
					State:      s.m.Guest.State,
					Since:      s.m.Guest.Since,
					Source:     s.m.Guest.Source,
					Reason:     s.m.Guest.Reason,
					FullScreen: s.m.Guest.FullScreen,
					OOM:        s.m.Status.OOM,
					Claimed:    !s.isWallNoneLocked(),
				}
			} else {
				s.m.Status = host.Status{
					State:      host.StateWorking,
					Since:      nowUTC,
					Source:     "start",
					FullScreen: s.m.Status.FullScreen,
					OOM:        s.m.Status.OOM,
					Claimed:    false,
				}
			}
		}
	}
	s.dirty = false
	if ev.Opened && ev.OpenedHold != nil && s.alerts != nil {
		d = s.alerts
		ae := s.makeAlert(alerts.EgressBlocked)
		ae.Usage = net.JoinHostPort(ev.OpenedHold.Host, strconv.Itoa(ev.OpenedHold.Port))
		alertEv = &ae
	}
	s.mu.Unlock()

	if err := s.save(false); err != nil && s.log != nil {
		s.log.Warn("manifest hold state not saved", "err", err)
	}
	if d != nil && alertEv != nil {
		d.Notify(*alertEv)
	}
}

func isEarlyLifecycleEvent(evType string) bool {
	return evType == "setup" || evType == "setup_skipped" || evType == "ended"
}

// enqueueEarlyEventLocked queues guest ctl events received before finishStart
// with a hard upper bound and deduplication for one-shot lifecycle events.
// Caller holds s.mu.
func (s *Supervisor) enqueueEarlyEventLocked(ev guest.Event) {
	if !isEarlyLifecycleEvent(ev.Type) {
		if len(s.earlyEvents) < maxEarlyEvents {
			s.earlyEvents = append(s.earlyEvents, ev)
		}
		return
	}
	for i := range s.earlyEvents {
		if s.earlyEvents[i].Type == ev.Type && s.earlyEvents[i].Session == ev.Session {
			s.earlyEvents[i] = ev
			return
		}
	}
	if len(s.earlyEvents) < maxEarlyEvents {
		s.earlyEvents = append(s.earlyEvents, ev)
		return
	}
	// Evict the oldest non-lifecycle event so a genuine one-shot lifecycle
	// outcome is never dropped behind an early setup_output burst.
	for i := range s.earlyEvents {
		if !isEarlyLifecycleEvent(s.earlyEvents[i].Type) {
			copy(s.earlyEvents[i:], s.earlyEvents[i+1:])
			s.earlyEvents[len(s.earlyEvents)-1] = ev
			return
		}
	}
	if len(s.earlyEvents) < maxEarlyEvents+maxEarlyLifecycleEvents {
		s.earlyEvents = append(s.earlyEvents, ev)
	}
}

// applyGuestPorts records claimed listening ports. Caller holds s.mu.
func (s *Supervisor) applyGuestPorts(ev guest.Event, nowUTC time.Time) {
	if s.m.Guest == nil {
		s.m.Guest = &host.GuestClaims{}
	}
	s.m.Guest.Ports = ev.Ports
	s.m.Guest.UpdatedAt = nowUTC
	s.dirty = true
}

// applyGuestMem records the guest's untrusted memory claim. Trusted host
// cgroup memory limits and warnings remain authoritative. Caller holds s.mu.
func (s *Supervisor) applyGuestMem(ev guest.Event, nowUTC time.Time) {
	if s.ended {
		return
	}
	if s.m.Guest == nil {
		s.m.Guest = &host.GuestClaims{}
	}
	s.m.Guest.Mem = &host.GuestMemClaim{
		Used:      ev.MemUsed,
		Total:     ev.MemTotal,
		Available: ev.MemAvailable,
		AgentRSS:  ev.MemAgentRSS,
		Overhead:  ev.MemOverhead,
		OOMKills:  ev.OOMKills,
	}
	s.m.Guest.UpdatedAt = nowUTC
	s.dirty = true
}
