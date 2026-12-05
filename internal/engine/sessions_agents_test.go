package engine_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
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

func TestStartAgentFolderSessionResolvesRepoClassifier(t *testing.T) {
	store := newTestStore(t, "")
	raw := client.Settings{
		Secrets: map[string]any{
			"ORG_JUDGE_KEY": "printf org-dummy",
			"API_JUDGE_KEY": "printf api-dummy",
		},
		Repos: map[string]client.PolicyLayer{
			"github.com/acme/*": {
				Network: client.PolicyNetwork{Unknown: "classify"},
				Classifier: &client.ClassifierSettings{
					Judge:    "model",
					Endpoint: "http://127.0.0.1:11434/v1",
					Model:    "qwen2.5:7b",
					Key:      "ORG_JUDGE_KEY",
				},
			},
			"github.com/acme/api": {
				Classifier: &client.ClassifierSettings{
					Key: "API_JUDGE_KEY",
				},
			},
		},
	}
	cl, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude agent missing from table")
	}

	for _, tc := range []struct {
		name    string
		seeds   []client.PreparedSeed
		wantKey string
	}{
		{name: "ssh_exact", seeds: []client.PreparedSeed{{Origin: "git@github.com:acme/api.git"}}, wantKey: "API_JUDGE_KEY"},
		{name: "https_exact", seeds: []client.PreparedSeed{{Origin: "https://github.com/acme/api.git"}}, wantKey: "API_JUDGE_KEY"},
		{name: "wildcard_multi_seed", seeds: []client.PreparedSeed{{Origin: "git@github.com:acme/web.git"}, {Origin: "git@github.com:other/extra.git"}}, wantKey: "ORG_JUDGE_KEY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := &fakeSessionConn{}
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
							Resources: &engine.StartSessionResources{
								Seeds: &client.PreparedSeeds{Items: tc.seeds},
							},
							StartSession: func(_ context.Context, _ *client.Conn, _ client.Host, a client.NewArgs) (*client.Session, error) {
								gotArgs = a
								return &client.Session{ID: "ab123456", Name: a.Name, Agent: a.Agent}, nil
							},
						}, nil
					},
				},
			})
			_, err := eng.StartAgentFolderSession(context.Background(), engine.AgentFolderSessionRequest{
				Host:        client.Host{Name: "box", Trusted: true, WallFloor: api.LevelProcess},
				Settings:    raw,
				RawSettings: &raw,
				Agent:       cl,
				LaptopDir:   "/tmp/proj",
				Terminal:    engine.Terminal{Cols: 80, Rows: 24, Term: "xterm"},
			}, nil)
			if err != nil {
				t.Fatalf("StartAgentFolderSession: %v", err)
			}
			if gotArgs.NetworkUnknown != "classify" || gotArgs.Classifier == nil || gotArgs.Classifier.Judge != "model" || gotArgs.Classifier.Key != tc.wantKey {
				t.Fatalf("got (unknown=%q, cls=%+v), want classify key=%q", gotArgs.NetworkUnknown, gotArgs.Classifier, tc.wantKey)
			}
		})
	}
}

func TestStartAgentFolderSessionSurfacesRepoOriginErrorWhenRepoRulesSet(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	fc := &fakeSessionConn{}
	raw := client.Settings{
		Repos: map[string]client.PolicyLayer{
			"github.com/acme/api": {
				Network: client.PolicyNetwork{Allow: []string{"api.example.com"}},
			},
		},
	}
	cl, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude agent missing from table")
	}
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
					StartSession: func(_ context.Context, _ *client.Conn, _ client.Host, a client.NewArgs) (*client.Session, error) {
						return &client.Session{ID: "ab123456", Name: a.Name, Agent: a.Agent}, nil
					},
				}, nil
			},
		},
	})
	missingDir := filepath.Join(t.TempDir(), "missing-repo")
	_, err := eng.StartAgentFolderSession(context.Background(), engine.AgentFolderSessionRequest{
		Host:        client.Host{Name: "box", Trusted: true, WallFloor: api.LevelProcess},
		Settings:    raw,
		RawSettings: &raw,
		Agent:       cl,
		LaptopDir:   missingDir,
		Terminal:    engine.Terminal{Cols: 80, Rows: 24, Term: "xterm"},
	}, nil)
	if err == nil {
		t.Fatal("expected repo origin inspection error when [repos.*] rules are configured")
	}
	if !strings.Contains(err.Error(), "could not inspect git origin") {
		t.Fatalf("unexpected error: %v", err)
	}
}
