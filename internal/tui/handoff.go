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
	active int
	idle   chan struct{} // closed when active drops to 0; nil while active == 0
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

func (s *runScope) cancelAndIdle() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	return s.idle
}

func (s *runScope) enter(bgCtx context.Context) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if bgCtx.Err() != nil {
		return false
	}
	if s.active == 0 {
		s.idle = make(chan struct{})
	}
	s.active++
	return true
}

func (s *runScope) leave() {
	s.mu.Lock()
	s.active--
	if s.active == 0 && s.idle != nil {
		close(s.idle)
		s.idle = nil
	}
	s.mu.Unlock()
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
	for {
		idle := m.scope.cancelAndIdle()
		if idle == nil {
			break
		}
		<-idle
	}
	m.conns.dropUnadopted()
}

// pauseBgWait cancels active background commands and waits up to wait for them
// to exit before dropping unadopted connections. It reports whether all tracked
// commands retired within wait. Close and runNamed use a bounded wait so a hung
// operation cannot freeze launcher shutdown or handoff.
func (m *Model) pauseBgWait(wait time.Duration) bool {
	idle := m.scope.cancelAndIdle()
	joined := true
	if idle != nil {
		if wait <= 0 {
			select {
			case <-idle:
				joined = m.scope.cancelAndIdle() == nil
			default:
				joined = false
			}
		} else {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			for idle != nil {
				select {
				case <-idle:
					idle = m.scope.cancelAndIdle()
				case <-timer.C:
					joined = false
					idle = nil
				}
			}
		}
	}
	m.conns.dropUnadopted()
	return joined
}

// bgCmd runs fn against the current program's background context so an attach
// handoff or Close can cancel and join it cleanly.
func (m *Model) bgCmd(fn func(context.Context) tea.Msg) tea.Cmd {
	return m.bgCmdFrom(m.backgroundContext(), fn)
}

// bgCmdFrom tracks a request whose context also belongs to a modal operation.
func (m *Model) bgCmdFrom(bgCtx context.Context, fn func(context.Context) tea.Msg) tea.Cmd {
	return func() tea.Msg {
		if !m.scope.enter(bgCtx) {
			return nil
		}
		defer m.scope.leave()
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

// onSSHHosts keeps the hosts from the SSH config, for the add-host wizard.
func (m *Model) onSSHHosts(msg sshHostsMsg) tea.Cmd {
	m.sshHosts = msg.hosts
	if w, ok := m.modal.(*wizard); ok {
		w.known = msg.hosts
	}
	return nil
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
	if m.repoOrigin == "" && (m.repoOriginPending || m.repoOriginErr != nil) {
		m.repoOriginPending = false
		cmds = append(cmds, m.loadRepoOrigin())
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
