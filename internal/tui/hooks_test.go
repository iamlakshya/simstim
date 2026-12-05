package tui

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/schema"
)

type hookTestBackend struct {
	*fakeBackend
	settings client.Settings
	mu       sync.Mutex
	events   []schema.AlertEvent
	fails    []client.HookFailure
}

func (b *hookTestBackend) Settings() client.Settings { return b.settings }

func (b *hookTestBackend) RunLaptopHooks(_ context.Context, _ client.Settings, ev schema.AlertEvent) []client.HookFailure {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, ev)
	return append([]client.HookFailure(nil), b.fails...)
}

func collectCmdMsgs(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if msg == nil {
		return nil
	}
	if batch, ok := msg.(tea.BatchMsg); ok {
		var out []tea.Msg
		for _, sub := range batch {
			out = append(out, collectCmdMsgs(sub)...)
		}
		return out
	}
	return []tea.Msg{msg}
}

func TestLauncherFiresLaptopHooksAndToastsFailures(t *testing.T) {
	fb := &fakeBackend{
		hosts: []client.Host{{Name: "box", SSH: "box"}},
		state: map[string]*fakeHost{
			"box": {
				sessions: []client.Session{
					{ID: "s1", Name: "alpha", Agent: "claude", Cwd: "/repo", Alive: true},
				},
			},
		},
	}
	hb := &hookTestBackend{
		fakeBackend: fb,
		settings: client.Settings{
			Hooks: []client.HookConfig{{Run: "echo hook"}},
		},
		fails: []client.HookFailure{{Index: 0, Command: "echo hook", Err: errors.New("exit status 2")}},
	}
	m := New(context.Background(), hb, Options{})
	defer m.Close()
	m.after = func(time.Duration, tea.Msg) tea.Cmd { return nil }
	m.openBg(context.Background())
	m.hosts = []*hostConn{{
		host:     client.Host{Name: "box", SSH: "box"},
		status:   stOnline,
		sessions: []client.Session{{ID: "s1", Name: "alpha", Agent: "claude", Cwd: "/repo", Alive: true}},
	}}

	// Attach detach fires "detach" hook asynchronously and returns a toast warning on failure.
	cmd := m.onAttachDone(attachDoneMsg{
		host: "box",
		id:   "s1",
		name: "alpha",
		res:  client.AttachResult{Detached: true},
	})
	var warnMsg hookWarnMsg
	for _, msg := range collectCmdMsgs(cmd) {
		if hw, ok := msg.(hookWarnMsg); ok {
			warnMsg = hw
		}
	}
	if len(warnMsg.failures) != 1 {
		t.Fatalf("expected 1 hook failure from detach hook, got %+v", warnMsg.failures)
	}
	m.onHookWarn(warnMsg)
	if len(m.toasts.shown) == 0 || !strings.Contains(m.toasts.shown[len(m.toasts.shown)-1].text, "laptop hook #1") {
		t.Fatalf("expected hook warning toast, got %+v", m.toasts.shown)
	}

	// Non-zero exit fires "failed" hook.
	cmd2 := m.onAttachDone(attachDoneMsg{
		host: "box",
		id:   "s1",
		name: "alpha",
		res:  client.AttachResult{Ended: &proto.Ended{ExitCode: 9}},
	})
	_ = collectCmdMsgs(cmd2)

	hb.mu.Lock()
	defer hb.mu.Unlock()
	if len(hb.events) != 2 {
		t.Fatalf("got %d hook events, want 2: %+v", len(hb.events), hb.events)
	}
	if hb.events[0].Event != client.LaptopHookDetach || hb.events[0].Session.Agent != "claude" {
		t.Errorf("first event = %+v, want detach with agent=claude", hb.events[0])
	}
	if hb.events[1].Event != client.LaptopHookFailed || hb.events[1].ExitCode == nil || *hb.events[1].ExitCode != 9 {
		t.Errorf("second event = %+v, want failed exit 9", hb.events[1])
	}
}
