package tui

import (
	"context"
	"os"
	"os/exec"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

// laptopHookRunner is optionally implemented by Backend (realBackend) so
// fakeBackend and demoBackend stay side-effect free unless a test installs one.
type laptopHookRunner interface {
	RunLaptopHooks(ctx context.Context, settings client.Settings, ev schema.AlertEvent) []client.HookFailure
}

func (realBackend) RunLaptopHooks(ctx context.Context, settings client.Settings, ev schema.AlertEvent) []client.HookFailure {
	if len(settings.Hooks) == 0 {
		return nil
	}
	return client.RunLaptopHooks(ctx, settings.Hooks, ev, client.HookRunOptions{
		Env:     os.Environ(),
		BinPath: tuiSelfBin(),
		InHook:  tuiInHookEnv(),
	})
}

func tuiSelfBin() string {
	if exe, err := os.Executable(); err == nil && exe != "" {
		return exe
	}
	if len(os.Args) > 0 && os.Args[0] != "" {
		if p, err := exec.LookPath(os.Args[0]); err == nil {
			return p
		}
		return os.Args[0]
	}
	return ""
}

func tuiInHookEnv() bool {
	v := strings.TrimSpace(os.Getenv(brand.Env("IN_HOOK")))
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

type hookWarnMsg struct {
	failures []client.HookFailure
}

func (m *Model) hookWarningCmds(failures []client.HookFailure) []tea.Cmd {
	if len(failures) == 0 {
		return nil
	}
	cmds := make([]tea.Cmd, 0, len(failures))
	for _, f := range failures {
		cmds = append(cmds, m.toast(toastWarning, f.Message()))
	}
	return cmds
}

func (m *Model) onHookWarn(msg hookWarnMsg) tea.Cmd {
	return tea.Batch(m.hookWarningCmds(msg.failures)...)
}

// withTUIHookSink intercepts Engine laptop hook events so hooks run through be
// and report warnings as toasts rather than writing to stderr while alt-screen
// is active.
func withTUIHookSink(ctx context.Context, be Backend, out *[]client.HookFailure) context.Context {
	return engine.WithLaptopEventSink(ctx, func(hctx context.Context, settings client.Settings, ev schema.AlertEvent) {
		runner, ok := be.(laptopHookRunner)
		if !ok || len(settings.Hooks) == 0 {
			return
		}
		if fails := runner.RunLaptopHooks(hctx, settings, ev); len(fails) > 0 && out != nil {
			*out = append(*out, fails...)
		}
	})
}

func (m *Model) fireLaptopHook(in client.HookInput) tea.Cmd {
	runner, ok := m.be.(laptopHookRunner)
	if !ok {
		return nil
	}
	settings := m.settings
	if len(settings.Hooks) == 0 {
		return nil
	}
	if in.Time.IsZero() {
		in.Time = m.now()
	}
	ev := client.BuildHookEvent(in)
	return m.bgCmd(func(ctx context.Context) tea.Msg {
		fails := runner.RunLaptopHooks(ctx, settings, ev)
		if len(fails) == 0 {
			return nil
		}
		return hookWarnMsg{failures: fails}
	})
}

func (m *Model) sessionMeta(host, id, fallbackName string) schema.AlertEventSession {
	sess := schema.AlertEventSession{ID: id, Name: fallbackName}
	if h := m.hostByName(host); h != nil {
		for _, s := range h.sessions {
			if s.ID == id {
				return client.HookSession(s)
			}
		}
	}
	return sess
}
