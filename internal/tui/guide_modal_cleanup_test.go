package tui

import (
	"context"
	"encoding/json"
	"io"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func lifecycleQuestion(t *testing.T, m *Model, h *hostConn, kind string) startedMsg {
	t.Helper()
	var question any = client.FolderQuestion{Folder: "/work/new"}
	code := api.CodeNoFolder
	if kind == "setup-question" {
		question, code = client.SetupQuestion{Repo: "/work/app", Script: "/work/app/.setup"}, api.CodeSetupTrust
	}
	if kind == "grant-question" {
		question, code = client.GrantQuestion{Repo: "/work/app", File: ".x/sandbox.toml", Hash: "abcdef0123456789", Allow: []string{"api.stripe.com"}}, api.CodeGrantQuestion
	}
	if kind == "setup-skip" {
		question, code = nil, api.CodeSetupOutside
	}
	data, err := json.Marshal(question)
	if err != nil {
		t.Fatal(err)
	}
	p := &promptState{mode: promptNew, host: h.name(), starting: true}
	m.prompt = p
	return startedMsg{startReq: startReq{host: h.name(), line: p}, err: &client.UserError{Msg: "the start needs an answer", Hint: "Answer the question.", Code: code, Data: data}}
}

func lifecycleIsQuestion(t *testing.T, m *Model, kind string) {
	t.Helper()
	if kind == "setup-skip" {
		if _, ok := m.modal.(*setupSkipAsk); !ok {
			t.Fatalf("the setup skip question was lost: %T", m.modal)
		}
		return
	}
	if kind == "setup-question" {
		if _, ok := m.modal.(*setupAsk); !ok {
			t.Fatalf("the setup question was lost: %T", m.modal)
		}
		return
	}
	if kind == "grant-question" {
		if _, ok := m.modal.(*grantAsk); !ok {
			t.Fatalf("the grant question was lost: %T", m.modal)
		}
		return
	}
	if _, ok := m.modal.(*makeFolderAsk); !ok {
		t.Fatalf("the folder question was lost: %T", m.modal)
	}
}

func TestStartQuestionJoinsAndDisposesTheActiveGuide(t *testing.T) {
	for _, kind := range []string{"folder-question", "setup-question", "grant-question", "setup-skip"} {
		t.Run(kind, func(t *testing.T) {
			m, h, _, be, _ := newHandoffCommandModel(t)
			entered, cleanupGate, exited := make(chan context.Context, 1), make(chan struct{}), make(chan struct{})
			var release sync.Once
			letGo := func() { release.Do(func() { close(cleanupGate) }) }
			t.Cleanup(letGo)
			m.be = ownerCreateBackend{Backend: be, local: lifecycleLocal{Local: be.Local(), create: func(ctx context.Context, _, _ string, _ io.Writer) (client.Host, error) {
				entered <- ctx
				<-ctx.Done()
				<-cleanupGate
				close(exited)
				return client.Host{}, ctx.Err()
			}}}
			g, cmd := lifecycleCreate(t, m)
			reply := make(chan tea.Msg, 1)
			go func() { reply <- cmd() }()
			ctx := lifecycleWait(t, entered)
			question := lifecycleQuestion(t, m, h, kind)

			// disposeModal must cancel the guide and install the question without
			// blocking Update synchronously while provider cleanup runs.
			disposeCmd := m.onStarted(question)
			lifecycleWait(t, ctx.Done())
			if g.run || g.cancel != nil || g.done != nil {
				t.Fatal("the old guide kept a live operation after modal replacement")
			}
			lifecycleIsQuestion(t, m, kind)

			// The returned cleanup command joins provider cleanup asynchronously.
			joined := make(chan tea.Msg, 1)
			go func() { joined <- executeHandoffCommandResult(disposeCmd) }()
			select {
			case <-joined:
				t.Fatal("async guide cleanup finished before provider cleanup exited")
			case <-time.After(20 * time.Millisecond):
			}
			letGo()
			retired := lifecycleWait(t, joined)
			lifecycleWait(t, exited)
			if retired != nil {
				_ = m.update(retired)
			}
			if len(m.retiringGuides) != 0 {
				t.Fatalf("retiringGuides not cleared after retirement: %d", len(m.retiringGuides))
			}

			stale := lifecycleWait(t, reply)
			lifecycleIsQuestion(t, m, kind)
			_ = m.update(stale)
			lifecycleIsQuestion(t, m, kind)
		})
	}
}

func executeHandoffCommandResult(cmd tea.Cmd) tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		var out tea.Msg
		for _, sub := range batch {
			if m := executeHandoffCommandResult(sub); m != nil {
				out = m
			}
		}
		return out
	}
	return msg
}

func TestGuideHaltAndCloseAreBounded(t *testing.T) {
	oldWait := guideHaltWait
	guideHaltWait = 40 * time.Millisecond
	t.Cleanup(func() { guideHaltWait = oldWait })

	m, _, _, be, _ := newHandoffCommandModel(t)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	m.be = ownerCreateBackend{Backend: be, local: lifecycleLocal{Local: be.Local(), create: func(ctx context.Context, _, _ string, _ io.Writer) (client.Host, error) {
		entered <- struct{}{}
		<-release // intentionally ignores ctx.Done() to simulate a wedged provider
		return client.Host{}, ctx.Err()
	}}}
	g, cmd := lifecycleCreate(t, m)
	doneCmd := make(chan struct{})
	go func() {
		defer close(doneCmd)
		_ = cmd()
	}()
	lifecycleWait(t, entered)

	start := time.Now()
	m.Close()
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Close hung for %v on a wedged provider (limit %v)", elapsed, guideHaltWait)
	}
	if g.run || g.done != nil {
		t.Fatalf("guide still marked running after bounded Close")
	}
	// Verify pauseBgWait did not leak a WaitGroup waiter goroutine while the
	// wedged background worker is still blocked.
	buf := make([]byte, 1<<20)
	stacks := string(buf[:runtime.Stack(buf, true)])
	if strings.Contains(stacks, "pauseBgWait.func") {
		t.Fatalf("Close leaked a pauseBgWait waiter goroutine after timeout")
	}
	unblock()
	lifecycleWait(t, doneCmd)
	if m.scope.cancelAndIdle() != nil {
		t.Fatalf("runScope remained active after wedged worker exited")
	}
}

func TestRetiredGuideRetainsSavedHostOnClose(t *testing.T) {
	m, h, _, be, _ := newHandoffCommandModel(t)
	entered, gate := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	letGo := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(letGo)
	local := be.Local()
	m.be = ownerCreateBackend{Backend: be, local: lifecycleLocal{Local: local, create: func(ctx context.Context, kind, name string, out io.Writer) (client.Host, error) {
		entered <- struct{}{}
		<-ctx.Done()
		<-gate
		return local.Create(ctx, kind, name, out)
	}}}
	_, cmd := lifecycleCreate(t, m)
	doneCmd := make(chan struct{})
	go func() {
		defer close(doneCmd)
		_ = cmd()
	}()
	lifecycleWait(t, entered)

	// Drop the returned dispose command (simulating a program exit before it runs);
	// Model.Close must still retain ownership of the retiring guide and remember its saved host.
	_ = m.onStarted(lifecycleQuestion(t, m, h, "folder-question"))
	if len(m.retiringGuides) != 1 {
		t.Fatalf("expected 1 retiring guide, got %d", len(m.retiringGuides))
	}
	letGo()
	m.Close()
	lifecycleWait(t, doneCmd)
	if made := m.hostByName("made"); made == nil {
		t.Fatal("Close lost a host saved by an asynchronously retired guide")
	}
}

func TestRetiredGuideSurvivesTimerUntilCompletion(t *testing.T) {
	for _, via := range []string{"late-created-msg", "resume-guide"} {
		t.Run(via, func(t *testing.T) {
			oldWait := guideHaltWait
			guideHaltWait = 15 * time.Millisecond
			t.Cleanup(func() { guideHaltWait = oldWait })

			m, h, _, be, _ := newHandoffCommandModel(t)
			entered, gate := make(chan struct{}, 1), make(chan struct{})
			var once sync.Once
			letGo := func() { once.Do(func() { close(gate) }) }
			t.Cleanup(letGo)
			local := be.Local()
			m.be = ownerCreateBackend{Backend: be, local: lifecycleLocal{Local: local, create: func(ctx context.Context, kind, name string, out io.Writer) (client.Host, error) {
				entered <- struct{}{}
				<-ctx.Done()
				<-gate
				return local.Create(ctx, kind, name, out)
			}}}
			_, cmd := lifecycleCreate(t, m)
			reply := make(chan tea.Msg, 1)
			go func() { reply <- cmd() }()
			lifecycleWait(t, entered)

			disposeCmd := m.onStarted(lifecycleQuestion(t, m, h, "folder-question"))
			lifecycleIsQuestion(t, m, "folder-question")

			// Let the retirement timer expire while the provider is still running.
			retired := executeHandoffCommandResult(disposeCmd)
			if retired != nil {
				_ = m.update(retired)
			}
			if len(m.retiringGuides) != 1 {
				t.Fatalf("unfinished retiring guide dropped on timeout: got %d", len(m.retiringGuides))
			}

			letGo()
			if via == "late-created-msg" {
				late := lifecycleWait(t, reply)
				_ = m.update(late)
				lifecycleIsQuestion(t, m, "folder-question")
			} else {
				m.pauseBg()
				_ = lifecycleWait(t, reply) // dropped by exiting program
				m.openBg(m.rootContext())
				_ = m.resumeGuide()
			}
			if m.hostByName("made") == nil {
				t.Fatalf("%s: saved host lost after retirement timer expired", via)
			}
			if len(m.retiringGuides) != 0 {
				t.Fatalf("%s: retiringGuides not cleared after completion: %d", via, len(m.retiringGuides))
			}
		})
	}
}

func TestStartQuestionRetiresPreparedWizardConnection(t *testing.T) {
	for _, kind := range []string{"folder-question", "setup-question", "setup-skip"} {
		for _, deliver := range []bool{false, true} {
			name := kind + "/dropped-setup"
			if deliver {
				name = kind + "/prepared-connection"
			}
			t.Run(name, func(t *testing.T) {
				m, h, w, _, _ := newHandoffCommandModel(t)
				w.host = client.Host{Name: "new", SSH: "new"}
				msg := ownerResult(t, w.setup(m)).(setupMsg)
				if msg.err != nil || msg.conn == nil {
					t.Fatalf("setup fixture failed: %+v", msg)
				}
				var save tea.Cmd
				if deliver {
					save = m.onSetup(msg)
				}
				cancelled := false
				origCancel := w.cancel
				w.cancel = func() { cancelled = true; origCancel() }
				seq := w.seq
				cleanup := m.onStarted(lifecycleQuestion(t, m, h, kind))
				if !cancelled || w.seq == seq || w.run || w.checking || w.starting || w.conn != nil {
					t.Fatal("the old wizard kept operation or connection ownership")
				}
				executeHandoffCommand(cleanup)
				if !deliver {
					m.pauseBg() // the old program drops setupMsg entirely
				}
				if !unclean(msg.conn).(*handoffConn).isClosed() {
					t.Fatal("the replaced wizard's unadopted connection leaked")
				}
				executeHandoffCommand(save)
				executeHandoffCommand(m.onSetup(msg))
				lifecycleIsQuestion(t, m, kind)
			})
		}
	}
}

func TestGuideSuccessDuringCancellationStillPreparesSavedHost(t *testing.T) {
	m, _, _, be, _ := newHandoffCommandModel(t)
	entered := make(chan context.Context, 1)
	local := be.Local()
	m.be = ownerCreateBackend{Backend: be, local: lifecycleLocal{Local: local, create: func(ctx context.Context, kind, name string, out io.Writer) (client.Host, error) {
		entered <- ctx
		<-ctx.Done()
		// The provider committed its saved host before noticing cancellation.
		// Its successful result must survive losing the program's delivery.
		return local.Create(ctx, kind, name, out)
	}}}
	g, cmd := lifecycleCreate(t, m)
	reply := make(chan tea.Msg, 1)
	go func() { reply <- cmd() }()
	_ = lifecycleWait(t, entered)
	m.pauseBg()
	msg := lifecycleWait(t, reply).(createdMsg)
	if msg.err != nil {
		t.Fatal(msg.err)
	}
	m.openBg(m.rootContext())
	_ = m.resumeAfterExec(nil)
	w, ok := m.modal.(*wizard)
	if !ok || w.host.Name != "made" || !w.run || g.run || len(be.hosts) != 2 {
		t.Fatal("cancellation hid a completed successful provider result")
	}
	_ = m.update(msg)
	if m.modal != w || len(be.hosts) != 2 {
		t.Fatal("a late duplicate success replaced the current wizard")
	}
}

func TestRetiringGuideNeverDropsCompletedHostOnConcurrentEnd(t *testing.T) {
	for _, op := range []string{"finish", "drain", "stop"} {
		t.Run(op, func(t *testing.T) {
			for range 2000 {
				be := newFakeBackend()
				m := New(context.Background(), be, Options{Now: func() time.Time { return now }})
				r := &guideCreate{done: make(chan struct{})}
				r.start()
				saved := client.Host{Name: "made", SSH: "made"}
				msg := createdMsg{run: r, host: saved}
				var g *guide
				if op == "stop" {
					g = &guide{creation: r, done: r.done}
				} else {
					m.retiringGuides = []*guideCreate{r}
				}

				goStart := make(chan struct{})
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-goStart
					r.complete(msg)
					r.end()
				}()

				close(goStart)
				switch op {
				case "finish":
					m.finishRetiringGuide(r)
				case "drain":
					m.drainRetiringGuides(false, time.Time{})
				case "stop":
					m.stopGuideWait(g, 0)
				}
				wg.Wait()

				if m.hostByName("made") == nil && len(m.retiringGuides) == 0 {
					m.Close()
					t.Fatalf("%s dropped retiring guide without remembering completed host", op)
				}
				m.drainRetiringGuides(false, time.Time{})
				if m.hostByName("made") == nil || len(m.retiringGuides) != 0 {
					m.Close()
					t.Fatalf("%s left host=%v retiring=%d after final drain", op, m.hostByName("made"), len(m.retiringGuides))
				}
				m.Close()
			}
		})
	}
}
