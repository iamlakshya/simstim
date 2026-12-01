package supervisor

import (
	"context"
	"encoding/json"
	"net"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/wall/none"
)

// noneSandbox adapts *none.Sandbox (which returns wall.Exit) to the
// supervisor's Sandbox contract (isolation spec 21.6).
type noneSandbox struct {
	inner *none.Sandbox
}

func (n *noneSandbox) Start(ctx context.Context) (net.Conn, error) { return n.inner.Start(ctx) }
func (n *noneSandbox) Stop(ctx context.Context, g time.Duration) error {
	return n.inner.Stop(ctx, g)
}
func (n *noneSandbox) Kill() error                      { return n.inner.Kill() }
func (n *noneSandbox) Destroy() error                   { return n.inner.Destroy() }
func (n *noneSandbox) Stderr() string                   { return n.inner.Stderr() }
func (n *noneSandbox) ChildPID() int                    { return n.inner.ChildPID() }
func (n *noneSandbox) Freeze(ctx context.Context) error { return n.inner.Freeze(ctx) }
func (n *noneSandbox) Thaw() error                      { return n.inner.Thaw() }
func (n *noneSandbox) Wait() Exit                       { return n.inner.Wait() }

// NewNoneSandbox builds an unwalled "none"-driver Sandbox for session id.
// It opens the persisted spec from Prepare when present and falls back to
// direct construction for manifests upgraded from the pre-P6.3 path.
func NewNoneSandbox(id, helperExe string) Sandbox {
	if sb, err := (none.Driver{}).Open(context.Background(), paths.SessionDir(id)); err == nil {
		if ns, ok := sb.(*none.Sandbox); ok {
			return &noneSandbox{inner: ns}
		}
	}
	return &noneSandbox{
		inner: none.NewSandbox(none.Spec{
			SessionID: id,
			HelperExe: helperExe,
			RunDir:    paths.GuestRuntimeDir(id),
		}),
	}
}

// isWallNoneLocked reports whether the supervisor runs the unwalled "none"
// driver. It uses the immutable wallNone cache when set, and otherwise reads
// s.m.Wall. Caller holds s.mu.
func (s *Supervisor) isWallNoneLocked() bool {
	if s.wallNoneSet {
		return s.wallNone
	}
	return s.m != nil && s.m.Wall != nil && s.m.Wall.Driver == none.DriverName
}

// isWallNone reports whether the supervisor runs the unwalled "none" driver.
// It uses the immutable wallNone cache when set, and otherwise acquires s.mu
// to inspect s.m.Wall. Callers holding s.mu must call isWallNoneLocked.
func (s *Supervisor) isWallNone() bool {
	if s.wallNoneSet {
		return s.wallNone
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.isWallNoneLocked()
}

func (s *Supervisor) forwardDebugRequest(sessionID string, w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	timeout := 10 * time.Second
	if req.Op == api.OpDebugProfile {
		var a api.DebugProfileArgs
		if json.Unmarshal(req.Args, &a) == nil && a.Seconds > 0 {
			d := min(time.Duration(a.Seconds)*time.Second, diag.ProfileMax)
			timeout = max(timeout, d+15*time.Second)
		} else {
			timeout = diag.ProfileDefault + 15*time.Second
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	st, hr, hw, err := s.openHolderStream(ctx, sessionID)
	if err != nil {
		fail("session_gone", "the session's guest holder did not answer", "Check the session status with ls.")
		return
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(timeout))
	if err := hw.WriteJSON(proto.TRequest, req); err != nil {
		fail("session_gone", err.Error(), "Try again.")
		return
	}
	f, err := proto.Read(hr)
	if err != nil {
		fail("session_gone", "the guest holder closed before replying", "Try again.")
		return
	}
	if f.Type != proto.TResponse || len(f.Payload) > maxGuestControlFrame {
		s.refuseFrame("guest", f.Type)
		fail("protocol", "unexpected frame from guest holder", "Stop and resume the session.")
		return
	}
	var resp proto.Response
	if json.Unmarshal(f.Payload, &resp) != nil {
		fail("protocol", "invalid reply from guest holder", "Try again.")
		return
	}
	resp.ID = req.ID
	if !resp.OK {
		resp.Result = nil
		resp.Error = cleanGuestError(resp.Error, "holder", "the guest request failed", "Try again.")
		_ = w.WriteJSON(proto.TResponse, resp)
		return
	}
	cleanResult, until, hasUntil, ok := cleanDebugResult(req.Op, resp.Result)
	if !ok {
		fail("protocol", "invalid debug reply from guest holder", "Try again.")
		return
	}
	if hasUntil {
		s.setDebugUntil(sessionID, until)
	}
	resp.Result = cleanResult
	_ = w.WriteJSON(proto.TResponse, resp)
}

func cleanDebugResult(op string, raw json.RawMessage) (clean json.RawMessage, until *time.Time, hasUntil, ok bool) {
	switch op {
	case api.OpDebugStart, api.OpDebugStop:
		var ds api.DebugState
		if json.Unmarshal(raw, &ds) != nil {
			return nil, nil, false, false
		}
		ds.File = api.CleanText(ds.File, 512)
		if len(ds.Categories) > 0 {
			cats := make([]string, 0, min(len(ds.Categories), 16))
			for _, c := range ds.Categories {
				if len(cats) >= 16 {
					break
				}
				if cleaned := api.CleanText(c, 64); cleaned != "" {
					cats = append(cats, cleaned)
				}
			}
			ds.Categories = cats
		}
		if op == api.OpDebugStop {
			ds.Until = nil
		}
		b, err := json.Marshal(ds)
		if err != nil {
			return nil, nil, false, false
		}
		return b, ds.Until, true, true
	case api.OpDebugProfile, api.OpDebugSave:
		var df api.DebugFile
		if json.Unmarshal(raw, &df) != nil || df.Size < 0 {
			return nil, nil, false, false
		}
		df.Path = api.CleanText(df.Path, 512)
		b, err := json.Marshal(df)
		if err != nil {
			return nil, nil, false, false
		}
		return b, nil, false, true
	default:
		return nil, nil, false, false
	}
}

func (s *Supervisor) setDebugUntil(sessionID string, until *time.Time) {
	hasChild := false
	s.mu.Lock()
	sess := s.sessions[sessionID]
	if sess != nil {
		sess.m.DebugUntil = until
		hasChild = sessionID != s.id
	}
	s.mu.Unlock()
	if sessionID == s.id {
		_ = s.save(false)
	} else if hasChild {
		_ = s.saveChild(sessionID)
	}
}

func (s *Supervisor) applyGuestDebug(sess *sandboxSession, ev guest.Event) bool {
	if !s.isWallNoneLocked() || s.ended || sess.ended {
		return false
	}
	sess.m.DebugUntil = ev.DebugUntil
	if sess.id == s.id {
		s.dirty = false
	} else {
		sess.dirty = false
	}
	return true
}

// applyNoneEndedLocked handles the trusted process exit of an unwalled (--wall
// none) session, reaping any final cgroup OOM kills and firing end alerts once
// (matching host.Holder.waitLoop). Caller holds s.mu.
func (s *Supervisor) applyNoneEndedLocked(sess *sandboxSession, code int, sig string, nowUTC time.Time) (state string, oom bool) {
	state = host.StateExited
	if code != 0 || sig != "" {
		state = host.StateErrored
	}
	var childOOM bool
	if sess.id == s.id {
		newKills := s.mem.Reap(s.id)
		killed := sig == syscall.SIGKILL.String()
		oom = newKills && killed
		childOOM = newKills && !killed
	}
	reason := ""
	if oom {
		state = host.StateErrored
		reason = "oom"
	} else if childOOM {
		reason = api.ReasonChildOOM
	}
	sess.m.Status = host.Status{
		State:    state,
		Since:    nowUTC,
		ExitCode: &code,
		Signal:   sig,
		OOM:      oom,
		Source:   "process",
		Reason:   reason,
		Claimed:  false,
	}
	if sess.id == s.id {
		s.dirty = false
		if !s.alertedEnd {
			s.alertedEnd = true
			if childOOM {
				s.alertEvent(alerts.OOM)
			}
			s.alertEnded(code, sig, oom)
		}
	} else {
		sess.dirty = false
	}
	return state, oom
}
