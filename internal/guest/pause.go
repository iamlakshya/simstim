package guest

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func (r *runner) currentSess() *link.Session {
	r.sessMu.RLock()
	s := r.sess
	r.sessMu.RUnlock()
	return s
}

func (r *runner) setSess(s *link.Session) {
	r.sessMu.Lock()
	r.sess = s
	r.sessMu.Unlock()
}

func (r *runner) isManaged(pid int) bool {
	r.mu.Lock()
	_, ok := r.managed[pid]
	r.mu.Unlock()
	return ok
}

func (r *runner) handlePauseCtl(ctx context.Context, reply func(any, *proto.Error), req proto.Request) {
	switch req.Op {
	case "prepare_pause":
		var a PauseReq
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				reply(nil, &proto.Error{Code: "bad_request", Message: "invalid prepare_pause request", Hint: "Update the host helper."})
				return
			}
		}
		res, perr := r.preparePause(a)
		reply(res, perr)
	case "cancel_pause":
		if perr := r.cancelPause(); perr != nil {
			reply(nil, perr)
			return
		}
		reply(map[string]bool{"cancelled": true}, nil)
	case "resume":
		var a ResumeReq
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				reply(nil, &proto.Error{Code: "bad_request", Message: "invalid resume request", Hint: "Update the host helper."})
				return
			}
		}
		res, perr := r.handleResume(ctx, a)
		reply(res, perr)
	}
}

func (r *runner) handleStream(runCtx, connCtx context.Context, swapped *atomic.Bool, st *link.Stream) {
	switch st.Kind() {
	case link.KindCtl:
		r.serveCtl(runCtx, connCtx, swapped, st)
	case link.KindHolder:
		r.serveHolder(connCtx, st)
	case link.KindPut:
		r.servePut(connCtx, st)
	case link.KindPort:
		r.servePort(connCtx, st)
	case link.KindExec:
		r.serveExec(connCtx, st)
	case link.KindSFTP:
		r.serveSFTP(connCtx, st)
	case link.KindBundle:
		r.serveBundle(connCtx, st)
	case link.KindLayer:
		r.serveLayer(connCtx, st)
	default:
		_ = st.Close()
	}
}

func (r *runner) sendEvent(ev Event) {
	r.mu.Lock()
	w := r.ctlW
	r.mu.Unlock()
	if w == nil {
		return
	}
	_ = w.WriteJSON(proto.TEvent, ev)
}

// runLinkLoop serves one supervisor link session and, when paused via
// prepare_pause, transparently swaps to replacement supervisor connections
// accepted on opts.AcceptNext without terminating guest holders or processes.
func (r *runner) runLinkLoop(runCtx context.Context, firstSess *link.Session, wg *sync.WaitGroup) {
	sess := firstSess
	for {
		r.setSess(sess)
		connCtx, connCancel := context.WithCancel(runCtx)
		swapped := &atomic.Bool{}

		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			for {
				select {
				case <-sess.Done():
					if r.paused.Load() {
						swapped.Store(true)
					}
					connCancel()
					return
				case <-r.nextConnNotify:
					if r.paused.Load() {
						swapped.Store(true)
						connCancel()
						_ = sess.Close()
						return
					}
				case <-connCtx.Done():
					return
				}
			}
		}()

		for {
			st, err := sess.Accept(connCtx)
			if err != nil {
				break
			}
			wg.Add(1)
			go func(st *link.Stream) {
				defer wg.Done()
				r.handleStream(runCtx, connCtx, swapped, st)
			}(st)
		}
		if r.paused.Load() {
			swapped.Store(true)
		}
		connCancel()
		_ = sess.Close()
		<-watchDone

		if !r.paused.Load() || r.opts.AcceptNext == nil || runCtx.Err() != nil {
			return
		}
		nextConn, ok := r.waitNextConn(runCtx)
		if !ok {
			return
		}
		sess = link.New(nextConn, link.Guest, link.Options{})
	}
}

func (r *runner) runCtlHeartbeats(connCtx context.Context, hbStop <-chan struct{}, hbDone chan<- struct{}) {
	defer close(hbDone)
	if r.opts.MicroVM || r.opts.ReportMem {
		r.emitMemClaim()
	}
	interval := HeartbeatInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if r.paused.Load() {
				continue
			}
			r.sendEvent(Event{Type: "heartbeat"})
			if r.opts.MicroVM || r.opts.ReportMem {
				r.emitMemClaim()
			}
		case <-hbStop:
			return
		case <-connCtx.Done():
			return
		case <-r.stopCh:
			return
		}
	}
}

// preparePause flushes and freezes the session filesystem and places wall-init
// into paused-link mode so the VMM can snapshot guest RAM without wall-init
// shutting down when the old supervisor's link closes (decision 0067, DX 17).
func (r *runner) preparePause(req PauseReq) (*PauseResp, *proto.Error) {
	r.mu.Lock()
	stopping := r.stopping
	r.mu.Unlock()
	if stopping {
		return nil, &proto.Error{Code: "pause_failed", Message: "the sandbox is shutting down", Hint: "Start a new session."}
	}
	syncGuestFS()
	frozen := false
	if r.opts.SessionMount != "" {
		maxMS := req.FreezeMaxMS
		if maxMS <= 0 {
			maxMS = maxFreezeMaxMS
		}
		resp, perr := r.freezer.freeze(maxMS, false)
		if perr != nil {
			return nil, perr
		}
		if resp == nil || !resp.Frozen {
			return nil, &proto.Error{Code: "freeze_failed", Message: "session disk did not freeze", Hint: "Retry pausing once disk I/O settles."}
		}
		frozen = true
	}
	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		_ = r.freezer.thawNow()
		return nil, &proto.Error{Code: "pause_failed", Message: "the sandbox is shutting down", Hint: "Start a new session."}
	}
	r.paused.Store(true)
	r.mu.Unlock()
	r.ensurePauseAcceptor()
	return &PauseResp{Frozen: frozen}, nil
}

// cancelPause rolls back preparePause if the host failed to snapshot the VM,
// thawing the session filesystem and leaving the running session untouched.
func (r *runner) cancelPause() *proto.Error {
	r.paused.Store(false)
	return r.freezer.thaw()
}

// handleResume reattaches wall-init to a fresh supervisor after a memory
// snapshot restore: thaws the session filesystem, updates guest wall time and
// the session CA bundle on disk, and returns all live holders.
func (r *runner) handleResume(ctx context.Context, req ResumeReq) (*ResumeResp, *proto.Error) {
	r.paused.Store(false)
	if err := r.freezer.thawNow(); err != nil {
		return nil, &proto.Error{
			Code:    "resume_failed",
			Message: "thaw session filesystem: " + err.Error(),
			Hint:    "Stop and resume the session cold.",
		}
	}
	if req.HostTimeUnixNano > 0 && r.opts.MicroVM && os.Geteuid() == 0 {
		setGuestWallTime(req.HostTimeUnixNano)
	}
	if strings.TrimSpace(req.CACertPEM) != "" {
		caPath, bundlePath, err := writeSessionCA(r.runDir, req.CACertPEM, r.opts.MicroVM)
		if err != nil {
			return nil, &proto.Error{Code: "resume_failed", Message: err.Error(), Hint: "Stop and resume the session cold."}
		}
		r.mu.Lock()
		r.caPath = caPath
		r.caBundlePath = bundlePath
		r.mu.Unlock()
	}
	if req.SSHAgent {
		if _, err := r.ensureSSHAgent(ctx); err != nil {
			return nil, &proto.Error{Code: "resume_failed", Message: err.Error(), Hint: "Stop and resume the session cold."}
		}
	}

	r.mu.Lock()
	ids := make([]string, 0, len(r.holders))
	for id := range r.holders {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	holders := make([]ResumedHolder, 0, len(ids))
	for _, id := range ids {
		mh := r.holders[id]
		alive := true
		select {
		case <-mh.done:
			alive = false
		default:
		}
		holders = append(holders, ResumedHolder{
			Session:    mh.id,
			HolderPID:  mh.holderPID,
			AgentPID:   mh.agentPID,
			Cols:       mh.cols,
			Rows:       mh.rows,
			Alive:      alive,
			State:      mh.state,
			Source:     mh.source,
			Reason:     mh.reason,
			FullScreen: mh.fullScreen,
		})
	}
	r.mu.Unlock()
	return &ResumeResp{Holders: holders}, nil
}

// ensurePauseAcceptor starts a single goroutine listening on opts.AcceptNext
// so a restored supervisor can reconnect on the vsock listener even if the VMM
// did not immediately close the pre-snapshot vsock stream.
func (r *runner) ensurePauseAcceptor() {
	if r.opts.AcceptNext == nil {
		return
	}
	r.acceptMu.Lock()
	if r.acceptStarted || r.acceptClosed {
		r.acceptMu.Unlock()
		return
	}
	r.acceptStarted = true
	r.acceptDone = make(chan struct{})
	r.acceptMu.Unlock()

	go func() {
		defer close(r.acceptDone)
		for {
			conn, err := r.opts.AcceptNext()
			if err != nil {
				return
			}
			r.acceptMu.Lock()
			if r.acceptClosed {
				r.acceptMu.Unlock()
				_ = conn.Close()
				return
			}
			// Replace any unread connection if a stale one sat queued.
			if r.nextConn != nil {
				_ = r.nextConn.Close()
			}
			r.nextConn = conn
			select {
			case r.nextConnNotify <- struct{}{}:
			default:
			}
			r.acceptMu.Unlock()
		}
	}()
}

func (r *runner) stopPauseAcceptor() {
	r.acceptMu.Lock()
	r.acceptClosed = true
	if r.nextConn != nil {
		_ = r.nextConn.Close()
		r.nextConn = nil
	}
	started := r.acceptStarted
	done := r.acceptDone
	r.acceptMu.Unlock()

	if r.opts.CloseAccept != nil {
		_ = r.opts.CloseAccept()
	}
	if started && done != nil {
		<-done
	}
}

func (r *runner) takeNextConn() (net.Conn, bool) {
	r.acceptMu.Lock()
	defer r.acceptMu.Unlock()
	if r.nextConn == nil {
		return nil, false
	}
	c := r.nextConn
	r.nextConn = nil
	return c, true
}

func (r *runner) waitNextConn(ctx context.Context) (net.Conn, bool) {
	if c, ok := r.takeNextConn(); ok {
		return c, true
	}
	r.ensurePauseAcceptor()
	r.acceptMu.Lock()
	closed := r.acceptClosed
	done := r.acceptDone
	r.acceptMu.Unlock()
	if closed && done == nil {
		return nil, false
	}
	for {
		select {
		case <-r.nextConnNotify:
			if c, ok := r.takeNextConn(); ok {
				return c, true
			}
		case <-done:
			if c, ok := r.takeNextConn(); ok {
				return c, true
			}
			return nil, false
		case <-ctx.Done():
			return nil, false
		case <-r.stopCh:
			return nil, false
		}
	}
}
