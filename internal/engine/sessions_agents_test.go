package engine_test

import (
	"context"
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestStartAgentFolderSession(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	fc := &fakeSessionConn{}
	cleaned := false
	var gotArgs client.NewArgs
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return fc, nil
		},
		LocalHooks: engine.LocalHooks{
			PrepareMirror: func(_ context.Context, _ engine.Observer, _ client.Host, _ client.Settings, _ agents.Agent, _ string) (*engine.MirrorPlan, error) {
				return &engine.MirrorPlan{
					Cwd:         "/mirrored/proj",
					DefaultName: "proj",
					PrepareArgs: func(a *client.NewArgs) { a.GuestCwd = "/mirrored/proj" },
					StartSession: func(_ context.Context, _ *client.Conn, _ client.Host, a client.NewArgs) (*client.Session, error) {
						gotArgs = a
						return &client.Session{ID: "ef123456", Name: a.Name, Agent: a.Agent}, nil
					},
					Cleanup: func() { cleaned = true },
				}, nil
			},
		},
	})
	cl, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude agent missing from table")
	}
	res, err := eng.StartAgentFolderSession(context.Background(), engine.AgentFolderSessionRequest{
		Host:      client.Host{Name: "box", WallFloor: api.LevelProcess},
		Settings:  client.Settings{},
		Agent:     cl,
		LaptopDir: "/tmp/proj",
		AgentArgs: []string{"-p", "hi"},
		Terminal:  engine.Terminal{Cols: 100, Rows: 30, Term: "xterm"},
	}, nil)
	if err != nil {
		t.Fatalf("StartAgentFolderSession: %v", err)
	}
	if !cleaned {
		t.Fatal("expected MirrorPlan.Cleanup to run")
	}
	if res.Session == nil || res.Session.ID != "ef123456" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotArgs.GuestCwd != "/mirrored/proj" || gotArgs.Cols != 100 || gotArgs.Rows != 30 || !slices.Equal(gotArgs.AgentArgs, []string{"-p", "hi"}) {
		t.Fatalf("unexpected agent folder args: %+v", gotArgs)
	}
	cache := store.LoadSessionCache()
	if len(cache.Sessions["box"]) != 1 || cache.Sessions["box"][0].ID != "ef123456" {
		t.Fatalf("agent folder session not remembered: %+v", cache.Sessions)
	}
}
