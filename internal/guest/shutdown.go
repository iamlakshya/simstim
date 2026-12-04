package guest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
)

type startingHolder struct {
	cancel context.CancelFunc
	mh     *managedHolder
}

func (r *runner) beginHolderStart(ctx context.Context, sessionID string) (startCtx context.Context, first bool, cleanup func(), perr *proto.Error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return nil, false, nil, &proto.Error{Code: "start_failed", Message: "the sandbox is shutting down", Hint: "Start a new session."}
	}
	if r.holders[sessionID] != nil || r.starting[sessionID] != nil {
		return nil, false, nil, &proto.Error{
			Code:    "already_exists",
			Message: fmt.Sprintf("session %q is already running", sessionID),
			Hint:    "Attach to the running session or use a different session id.",
		}
	}
	if r.starting == nil {
		r.starting = map[string]*startingHolder{}
	}
	startCtx, startCancel := context.WithCancel(ctx)
	r.starting[sessionID] = &startingHolder{cancel: startCancel}
	r.startWG.Add(1)
	first = !r.initialized && len(r.holders) == 0

	var once sync.Once
	cleanup = func() {
		once.Do(func() {
			startCancel()
			r.mu.Lock()
			delete(r.starting, sessionID)
			r.mu.Unlock()
			r.startWG.Done()
		})
	}
	return startCtx, first, cleanup, nil
}

func (r *runner) launchTrackedHolder(sessionID string, cmd *exec.Cmd, sockPath, cwd, workspaceGuest string, agentEnv []string) (*managedHolder, error) {
	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		return nil, errors.New("the sandbox is shutting down")
	}
	if err := cmd.Start(); err != nil {
		r.mu.Unlock()
		return nil, fmt.Errorf("start holder command: %w", err)
	}
	pid := cmd.Process.Pid
	r.trackManagedPIDLocked(pid, false, false)
	mh := &managedHolder{
		id:             sessionID,
		sock:           sockPath,
		cwd:            cwd,
		workspaceGuest: workspaceGuest,
		env:            append([]string(nil), agentEnv...),
		cmd:            cmd,
		done:           make(chan struct{}),
	}
	if sh := r.starting[sessionID]; sh != nil {
		sh.mh = mh
	}
	r.mu.Unlock()

	go func() {
		_ = cmd.Wait()
		r.untrackManagedPID(pid, false)
		close(mh.done)
	}()
	return mh, nil
}

func (r *runner) registerStartedHolder(sessionID string, mh *managedHolder, ev host.GuestEvent) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return false
	}
	mh.holderPID = ev.HolderPID
	mh.agentPID = ev.AgentPID
	mh.cols = ev.Cols
	mh.rows = ev.Rows
	if r.holders == nil {
		r.holders = map[string]*managedHolder{}
	}
	r.holders[sessionID] = mh
	if r.primarySession == "" {
		r.primarySession = sessionID
	}
	r.initialized = true
	delete(r.starting, sessionID)
	return true
}

func terminateManagedHolder(mh *managedHolder) {
	if mh == nil {
		return
	}
	if mh.cmd != nil && mh.cmd.Process != nil {
		_ = mh.cmd.Process.Kill()
	}
	if mh.agentPID > 1 {
		killAgentGroup(mh.agentPID)
	}
	<-mh.done
}

func (r *runner) signalStop() {
	r.stopOnce.Do(func() { close(r.stopCh) })
}

func (r *runner) beginExec(ctx context.Context) (context.Context, func(), bool) {
	r.mu.Lock()
	if r.stopping {
		r.mu.Unlock()
		return nil, nil, false
	}
	execCtx, cancel := context.WithCancel(ctx)
	r.activeExecSeq++
	id := r.activeExecSeq
	if r.activeExecs == nil {
		r.activeExecs = map[uint64]context.CancelFunc{}
	}
	r.activeExecs[id] = cancel
	r.execWG.Add(1)
	r.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			cancel()
			r.mu.Lock()
			delete(r.activeExecs, id)
			r.mu.Unlock()
			r.execWG.Done()
		})
	}
	return execCtx, release, true
}

func (r *runner) stopActiveExecs() {
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.activeExecs))
	for _, cancel := range r.activeExecs {
		cancels = append(cancels, cancel)
	}
	r.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	r.execWG.Wait()
}

// beginShutdown claims shutdownOnce synchronously with grace and runs holder
// termination asynchronously so callers can reply before holders finish exiting
// without racing a later SIGTERM handler.
func (r *runner) beginShutdown(grace time.Duration) {
	r.shutdownOnce.Do(func() {
		r.mu.Lock()
		r.stopping = true
		clear(r.execs)
		cancels := make([]context.CancelFunc, 0, len(r.activeExecs))
		for _, cancel := range r.activeExecs {
			cancels = append(cancels, cancel)
		}
		r.mu.Unlock()
		r.freezer.close()
		for _, cancel := range cancels {
			cancel()
		}
		go func() {
			defer close(r.shutdownDone)
			_ = r.freezer.thawNow()
			r.stopHolders(grace)
			r.stopActiveExecs()
			if err := r.saveKeepFiles(); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "wall-init: save keep files: %v\n", err)
			}
			r.signalStop()
		}()
	})
}

func (r *runner) shutdown(grace time.Duration) {
	r.beginShutdown(grace)
	<-r.shutdownDone
}

func (r *runner) stopHolders(grace time.Duration) {
	r.mu.Lock()
	r.stopping = true
	list := make([]*managedHolder, 0, len(r.holders)+len(r.stoppingHolders)+len(r.starting))
	for _, mh := range r.holders {
		list = append(list, mh)
	}
	for mh := range r.stoppingHolders {
		list = append(list, mh)
	}
	for _, sh := range r.starting {
		if sh.cancel != nil {
			sh.cancel()
		}
		if sh.mh != nil {
			list = append(list, sh.mh)
		}
	}
	r.mu.Unlock()

	for _, mh := range list {
		if mh.cmd != nil && mh.cmd.Process != nil {
			_ = mh.cmd.Process.Signal(syscall.SIGTERM)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	for _, mh := range list {
		select {
		case <-mh.done:
		case <-ctx.Done():
			terminateManagedHolder(mh)
		}
	}
	// Wait for any in-flight startHolder calls to unwind and clean up before
	// declaring shutdown complete.
	r.startWG.Wait()
}
