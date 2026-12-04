package tui

import (
	"context"
	"slices"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
)

// guideHaltWait bounds how long guide teardown waits for a cancelled provider
// create to clean up (matching stopBundle's 5-second cap). Tests shorten it.
var guideHaltWait = 5 * time.Second

// guideRetiredMsg arrives when an asynchronously disposed guide's provider
// create finishes cleanup (or hits guideHaltWait).
type guideRetiredMsg struct{ run *guideCreate }

// guideCreate owns one invocation, including a command that has not started.
// Its result survives a program dropping the ordinary createdMsg delivery.
type guideCreate struct {
	mu        sync.Mutex
	started   bool
	stopped   bool
	completed bool
	ended     bool
	msg       createdMsg
	done      chan struct{}
	once      sync.Once
}

func (r *guideCreate) start() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return false
	}
	r.started = true
	return true
}

func (r *guideCreate) end() {
	r.mu.Lock()
	r.ended = true
	r.mu.Unlock()
	r.once.Do(func() { close(r.done) })
}

func (r *guideCreate) complete(msg createdMsg) {
	r.mu.Lock()
	r.msg, r.completed = msg, true
	r.mu.Unlock()
}

func (r *guideCreate) result() (createdMsg, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.msg, r.completed
}

func (r *guideCreate) snapshot() (msg createdMsg, completed, ended bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.msg, r.completed, r.ended
}

func (r *guideCreate) requestStop() bool {
	r.mu.Lock()
	r.stopped = true
	started := r.started
	if !started {
		r.ended = true
	}
	r.mu.Unlock()
	if !started {
		r.once.Do(func() { close(r.done) })
	}
	return started
}

func waitDone(done <-chan struct{}, wait time.Duration) {
	if wait <= 0 {
		select {
		case <-done:
		default:
		}
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (r *guideCreate) stopAndWait(wait time.Duration) {
	r.requestStop()
	waitDone(r.done, wait)
}

// stopGuide joins its provider work up to guideHaltWait before another step or
// Close takes over. A successful provider already saved its host, so no
// successful machine is deleted and no new preparation is started just to
// dispose the old modal.
func (m *Model) stopGuide(g *guide) {
	m.stopGuideWait(g, guideHaltWait)
}

func (m *Model) stopGuideWait(g *guide, wait time.Duration) {
	g.haltWait(wait)
	if r := g.creation; r != nil {
		msg, ok, ended := r.snapshot()
		if ok {
			if msg.err == nil {
				m.rememberCreatedHost(msg.host)
			}
		} else if !ended && !slices.Contains(m.retiringGuides, r) {
			m.retiringGuides = append(m.retiringGuides, r)
		}
		g.creation = nil
	}
}

// retireGuide cancels g immediately without blocking Bubble Tea Update,
// retains ownership of any in-flight provider create so Close and handoff
// resume still observe its completion, and returns a command that joins it
// within guideHaltWait.
func (m *Model) retireGuide(g *guide) tea.Cmd {
	g.seq++
	g.finishOp()
	g.stopping = false
	r, done := g.creation, g.done
	g.creation, g.done = nil, nil
	if r == nil {
		if done == nil {
			return nil
		}
		return m.bgCmd(func(ctx context.Context) tea.Msg {
			timer := time.NewTimer(guideHaltWait)
			defer timer.Stop()
			select {
			case <-done:
			case <-ctx.Done():
			case <-timer.C:
			}
			return nil
		})
	}
	started := r.requestStop()
	if msg, ok := r.result(); ok {
		if msg.err == nil {
			m.rememberCreatedHost(msg.host)
		}
		return nil
	}
	if !started {
		return nil
	}
	m.retiringGuides = append(m.retiringGuides, r)
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		timer := time.NewTimer(guideHaltWait)
		defer timer.Stop()
		select {
		case <-r.done:
			return guideRetiredMsg{run: r}
		case <-ctx.Done():
			return nil
		case <-timer.C:
			return guideRetiredMsg{run: r}
		}
	})
}

func (m *Model) finishRetiringGuide(r *guideCreate) bool {
	if r == nil || !slices.Contains(m.retiringGuides, r) {
		return false
	}
	msg, ok, ended := r.snapshot()
	if !ok && !ended {
		return false
	}
	if ok && msg.err == nil {
		m.rememberCreatedHost(msg.host)
	}
	m.retiringGuides = slices.DeleteFunc(m.retiringGuides, func(x *guideCreate) bool { return x == r })
	return true
}

func (m *Model) drainRetiringGuides(wait bool, deadline time.Time) {
	var pending []*guideCreate
	for _, r := range m.retiringGuides {
		if wait {
			r.stopAndWait(max(time.Until(deadline), 0))
		}
		msg, ok, ended := r.snapshot()
		if !ok && !ended {
			pending = append(pending, r)
			continue
		}
		if ok && msg.err == nil {
			m.rememberCreatedHost(msg.host)
		}
	}
	m.retiringGuides = pending
}

// closeGuides joins the active guide and any asynchronously retired guides
// within a single shared shutdown deadline.
func (m *Model) closeGuides(deadline time.Time) {
	if g, ok := m.modal.(*guide); ok {
		m.stopGuideWait(g, max(time.Until(deadline), 0))
	}
	m.drainRetiringGuides(true, deadline)
}

func (g *guide) interrupted() {
	g.halt()
	g.creation, g.note = nil, ""
	for i := range g.checks {
		if g.checks[i].state == ckRunning {
			g.checks[i].state = ckFailed
		}
	}
	g.err = &client.UserError{Msg: "the host operation stopped before it finished", Hint: "Press Enter to try again.", Code: "cancelled", Kind: client.KindCancelled}
}

// resumeGuide runs only after pauseBg joined the old program's commands.
// Existing result handling retains its owner, request and phase guards.
func (m *Model) resumeGuide() tea.Cmd {
	m.drainRetiringGuides(false, time.Time{})
	g, ok := m.modal.(*guide)
	if !ok {
		return nil
	}
	if r := g.creation; r != nil {
		if msg, complete := r.result(); complete {
			return g.onCreated(m, msg)
		}
	}
	if g.run {
		g.interrupted()
	}
	return nil
}

// disposeModal stops its ownership before a late start installs a question.
// Prepared wizard connections remain tracked until their cleanup command or
// the next pauseBg closes them; running guides are retired asynchronously
// without blocking Update while keeping result ownership in m.retiringGuides.
func (m *Model) disposeModal() tea.Cmd {
	switch d := m.modal.(type) {
	case *wizard:
		d.stop()
		return m.dropConn(d.takeConn())
	case *guide:
		return m.retireGuide(d)
	}
	return nil
}
