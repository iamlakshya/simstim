package engine_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestStartUnwalledInstallAndLogin(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	eng := engine.New(engine.Deps{Store: store})
	h := client.Host{Name: "box", WallFloor: api.LevelProcess}
	cl, _ := agents.Find("claude")

	t.Run("StartUnwalledSession applies downgrade metadata and checks session ID", func(t *testing.T) {
		fc := &fakeSessionConn{}
		res, err := eng.StartUnwalledSession(context.Background(), engine.UnwalledSessionRequest{
			Host:     h,
			Conn:     fc,
			Args:     client.NewArgs{Agent: "shell", Name: "install-claude"},
			Terminal: engine.Terminal{Cols: 90, Rows: 25, Term: "xterm"},
		}, nil)
		if err != nil {
			t.Fatalf("StartUnwalledSession: %v", err)
		}
		if res.ResolvedArgs.Wall != api.LevelNone || !res.ResolvedArgs.Downgrade || res.ResolvedArgs.WallFloor != api.LevelProcess || res.ResolvedArgs.DowngradedFrom != api.LevelProcess {
			t.Fatalf("unwalled downgrade metadata wrong: %+v", res.ResolvedArgs)
		}

		badFC := &fakeSessionConn{
			onNew: func(_ int, _ client.NewArgs) (*client.Session, error) {
				return &client.Session{ID: "not valid id!"}, nil
			},
		}
		_, err = eng.StartUnwalledSession(context.Background(), engine.UnwalledSessionRequest{
			Host:              h,
			Conn:              badFC,
			Args:              client.NewArgs{Agent: "shell"},
			ValidateSessionID: true,
		}, nil)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "protocol" {
			t.Fatalf("invalid session id err = %v, want protocol", err)
		}
	})

	t.Run("StartAgentInstall skips when installed and starts when reinstalling", func(t *testing.T) {
		fc := &fakeSessionConn{
			checks: []api.AgentCheck{{Kind: "claude", Installed: true, OnPath: true, Path: "/usr/bin/claude"}},
		}
		res, err := eng.StartAgentInstall(context.Background(), engine.AgentInstallRequest{
			Host:  h,
			Conn:  fc,
			Agent: cl,
		}, nil)
		if err != nil || !res.AlreadyInstalled || len(fc.calls) != 0 {
			t.Fatalf("already installed: res=%+v err=%v calls=%d", res, err, len(fc.calls))
		}

		var sawStarting bool
		obs := engine.FuncObserver{
			OnStep: func(s engine.Step) {
				if s.ID == "agent.install.starting" {
					sawStarting = true
				}
			},
		}
		res, err = eng.StartAgentInstall(context.Background(), engine.AgentInstallRequest{
			Host:      h,
			Conn:      fc,
			Agent:     cl,
			Reinstall: true,
			Terminal:  engine.Terminal{Cols: 80, Rows: 24},
		}, obs)
		if err != nil || res.AlreadyInstalled || res.Session == nil || !sawStarting {
			t.Fatalf("reinstall: res=%+v err=%v sawStarting=%v", res, err, sawStarting)
		}
	})

	t.Run("StartAgentLogin checks installed, reuses running, or starts new", func(t *testing.T) {
		fc := &fakeSessionConn{}
		_, err := eng.StartAgentLogin(context.Background(), engine.AgentLoginRequest{
			Host:  h,
			Conn:  fc,
			Agent: cl,
		}, nil)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "agent_missing" {
			t.Fatalf("missing agent err = %v, want agent_missing", err)
		}

		validID := api.NewSessionID()
		fc.checks = []api.AgentCheck{{Kind: "claude", Installed: true, OnPath: true}}
		fc.sessions = []client.Session{{ID: validID, Name: "login-claude", Alive: true}}
		res, err := eng.StartAgentLogin(context.Background(), engine.AgentLoginRequest{
			Host:  h,
			Conn:  fc,
			Agent: cl,
		}, nil)
		if err != nil || !res.Reused || res.Session.ID != validID || len(fc.calls) != 0 {
			t.Fatalf("reuse login: res=%+v err=%v calls=%d", res, err, len(fc.calls))
		}

		fc.sessions = nil
		res, err = eng.StartAgentLogin(context.Background(), engine.AgentLoginRequest{
			Host:     h,
			Conn:     fc,
			Agent:    cl,
			Terminal: engine.Terminal{Cols: 80, Rows: 24},
		}, nil)
		if err != nil || res.Reused || len(fc.calls) != 1 || fc.calls[0].Wall != api.LevelNone {
			t.Fatalf("new login: res=%+v err=%v calls=%+v", res, err, fc.calls)
		}
	})
}
