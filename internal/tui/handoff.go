package tui

import (
	"context"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
)

// runScope owns the launcher's root and per-program background contexts without
// storing context.Context values in struct fields.
type runScope struct {
	rootFn func() context.Context

	mu     sync.Mutex
	bgFn   func() context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newRunScope(root context.Context) runScope {
	return runScope{rootFn: func() context.Context { return root }}
}

func (s *runScope) root() context.Context {
	if s.rootFn != nil {
		if ctx := s.rootFn(); ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

func (m *Model) rootContext() context.Context {
	return m.scope.root()
}

// openBg starts a fresh background command context for one tea.Program run.
func (m *Model) openBg(parent context.Context) {
	bgCtx, cancel := context.WithCancel(parent)
	m.scope.mu.Lock()
	if m.scope.cancel != nil {
		m.scope.cancel()
	}
	m.scope.bgFn, m.scope.cancel = func() context.Context { return bgCtx }, cancel
	m.scope.mu.Unlock()
}

// pauseBg cancels and joins all active background commands for the current
// tea.Program run and closes any dialled connection that Update never adopted.
func (m *Model) pauseBg() {
	m.scope.mu.Lock()
	if m.scope.cancel != nil {
		m.scope.cancel()
		m.scope.cancel = nil
	}
	m.scope.mu.Unlock()
	m.scope.wg.Wait()
	m.conns.dropUnadopted()
}

// pauseBgWait cancels active background commands and waits up to wait for them
// to exit before dropping unadopted connections. Close uses a bounded wait so
// a hung provider cleanup cannot freeze launcher shutdown.
func (m *Model) pauseBgWait(wait time.Duration) {
	m.scope.mu.Lock()
	if m.scope.cancel != nil {
		m.scope.cancel()
		m.scope.cancel = nil
	}
	m.scope.mu.Unlock()
	done := make(chan struct{})
	go func() {
		m.scope.wg.Wait()
		close(done)
	}()
	if wait <= 0 {
		select {
		case <-done:
		default:
		}
	} else {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
		}
	}
	m.conns.dropUnadopted()
}

// bgCmd runs fn against the current program's background context so an attach
// handoff or Close can cancel and join it cleanly.
func (m *Model) bgCmd(fn func(context.Context) tea.Msg) tea.Cmd {
	return m.bgCmdFrom(m.backgroundContext(), fn)
}

// bgCmdFrom tracks a request whose context also belongs to a modal operation.
func (m *Model) bgCmdFrom(bgCtx context.Context, fn func(context.Context) tea.Msg) tea.Cmd {
	return func() tea.Msg {
		m.scope.mu.Lock()
		if bgCtx.Err() != nil {
			m.scope.mu.Unlock()
			return nil
		}
		m.scope.wg.Add(1)
		m.scope.mu.Unlock()
		defer m.scope.wg.Done()
		return fn(bgCtx)
	}
}

func (m *Model) backgroundContext() context.Context {
	m.scope.mu.Lock()
	fn := m.scope.bgFn
	m.scope.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return m.rootContext()
}

func (m *Model) loadSSHHosts() tea.Cmd {
	be := m.be
	return m.bgCmd(func(bgCtx context.Context) tea.Msg {
		hosts := be.SSHConfigHosts()
		if bgCtx.Err() != nil {
			return nil
		}
		return sshHostsMsg{hosts: hosts}
	})
}

func (m *Model) resumeAfterAttach(msg attachDoneMsg) tea.Cmd {
	return m.resumeAfterHandoffWith(false, func() tea.Cmd { return m.onAttachEnded(msg) })
}

func (m *Model) resumeAfterExec(msg tea.Msg) tea.Cmd {
	_, keepRootExec := msg.(sandboxRootDoneMsg)
	return m.resumeAfterHandoffWith(keepRootExec, func() tea.Cmd { _, cmd := m.Update(msg); return cmd })
}

func (m *Model) resumeAfterHandoff(after func() tea.Cmd) tea.Cmd {
	return m.resumeAfterHandoffWith(false, after)
}

func (m *Model) resumeAfterHandoffWith(keepRootExec bool, after func() tea.Cmd) tea.Cmd {
	m.clearHandoff()
	m.ticking = false
	m.preview.inflight = false
	m.rename = nil
	if run := m.dbg.bundling; run != nil {
		run.cancel()
		m.dbg.bundling = nil
	}
	clear(m.resuming)
	for _, h := range m.hosts {
		h.listing, h.pinging, h.doctoring, h.factsing = false, false, false, false
	}
	completed := m.drainHostSaves(false)
	cmds := []tea.Cmd{
		completed,
		m.resumeWizardWith(keepRootExec),
		m.resumeGuide(),
		after(),
		m.onDebugTick(),
		m.loadSavedImages(),
		m.after(refreshEvery, refreshTickMsg{}),
		m.after(latencyEvery, latencyTickMsg{}),
		m.after(factsEvery, factsTickMsg{}),
		m.after(activityEvery, activityTickMsg{}),
	}
	if m.sshHosts == nil {
		cmds = append(cmds, m.loadSSHHosts())
	}
	for _, h := range m.hosts {
		if h.online() {
			cmds = append(cmds, m.waitDone(h.name(), h.gen, h.conn), m.listSessions(h), m.ping(h), m.fetchFacts(h))
			if h.info == nil {
				cmds = append(cmds, m.doctor(h))
			}
		} else {
			cmds = append(cmds, m.dial(h))
		}
	}
	if s := m.selected(); s != nil && !ended(*s) && m.previewOpen() {
		cmds = append(cmds, m.peek())
	}
	if d, ok := m.toasts.next(m.now()); ok {
		cmds = append(cmds, m.after(d, toastTickMsg{}))
	}
	return tea.Batch(append(cmds, m.startTimers())...)
}
