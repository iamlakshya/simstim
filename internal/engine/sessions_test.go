package engine_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestStartSessionPlainAndTerminalArgs(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	fc := &fakeSessionConn{hasSandbox: true, probeLevel: api.LevelProcess}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return fc, nil
		},
	})

	h := client.Host{Name: "box", WallFloor: api.LevelProcess}
	res, err := eng.StartSession(context.Background(), engine.StartSessionRequest{
		Host:     h,
		Agent:    "shell",
		Dir:      "~/work",
		Name:     "dev",
		EnvFlags: []string{"FROM_STORE_ENV"},
		Terminal: engine.Terminal{
			Cols:               132,
			Rows:               42,
			Term:               "xterm-256color",
			ColorTerm:          "truecolor",
			TermProgram:        "test-term",
			TermProgramVersion: "1.0",
		},
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, nil)
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}
	if !fc.closed {
		t.Fatal("expected StartSession to close owned connection")
	}
	if res.Session == nil || !api.ValidSessionID(res.Session.ID) {
		t.Fatalf("unexpected session: %+v", res.Session)
	}
	if len(fc.calls) != 1 {
		t.Fatalf("NewSession calls = %d, want 1", len(fc.calls))
	}
	got := fc.calls[0]
	if got.Cols != 132 || got.Rows != 42 || got.Term != "xterm-256color" || got.ColorTerm != "truecolor" || got.TermProgram != "test-term" {
		t.Fatalf("terminal args not applied: %+v", got)
	}
	if got.Wall != api.LevelProcess || got.WallFloor != api.LevelProcess {
		t.Fatalf("wall = %q floor = %q, want process/process", got.Wall, got.WallFloor)
	}
	if got.Env["FROM_STORE_ENV"] != "store-val" {
		t.Fatalf("env FROM_STORE_ENV = %q, want store-val", got.Env["FROM_STORE_ENV"])
	}
	cache := store.LoadSessionCache()
	if len(cache.Sessions["box"]) != 1 || cache.Sessions["box"][0].ID != res.Session.ID {
		t.Fatalf("session not remembered in engine Store: %+v", cache.Sessions)
	}
}

func TestStartSessionWallFloorRefusalAndReturnQuestions(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	fc := &fakeSessionConn{hasSandbox: true, probeLevel: api.LevelGVisor}
	eng := engine.New(engine.Deps{Store: store})

	h := client.Host{Name: "unpinned"}
	// Without ReturnQuestions, asking for process below probed gvisor fails with wall_floor.
	_, err := eng.StartSession(context.Background(), engine.StartSessionRequest{
		Host:             h,
		Conn:             fc,
		Agent:            "shell",
		Wall:             api.LevelProcess,
		SkipPolicyLayers: true,
		SkipResources:    true,
		SkipRemember:     true,
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "wall_floor" {
		t.Fatalf("err = %v, want wall_floor", err)
	}

	// With ReturnQuestions: true, returns DowngradePrompt and memoizes probe to 1 call.
	fc.probeCalls = 0
	res, err := eng.StartSession(context.Background(), engine.StartSessionRequest{
		Host:             h,
		Conn:             fc,
		Agent:            "shell",
		Wall:             api.LevelProcess,
		SkipPolicyLayers: true,
		SkipResources:    true,
		SkipRemember:     true,
		ReturnQuestions:  true,
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, nil)
	if err != nil {
		t.Fatalf("ReturnQuestions StartSession returned error: %v", err)
	}
	if res.DowngradePrompt == nil {
		t.Fatal("expected DowngradePrompt, got nil")
	}
	if res.DowngradePrompt.Floor != api.LevelGVisor || res.DowngradePrompt.Want != api.LevelProcess {
		t.Fatalf("DowngradePrompt = %+v, want floor=gvisor want=process", res.DowngradePrompt)
	}
	if fc.probeCalls != 1 {
		t.Fatalf("CapProbe calls = %d, want 1 (memoized)", fc.probeCalls)
	}
	if len(fc.calls) != 0 {
		t.Fatalf("NewSession should not have been called; got %d", len(fc.calls))
	}
}

func TestStartSessionFolderGrantSetupQuestions(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	eng := engine.New(engine.Deps{Store: store})
	h := client.Host{Name: "box", WallFloor: api.LevelProcess}

	t.Run("folder question fails with NeedsAnswer when non-interactive", func(t *testing.T) {
		fc := &fakeSessionConn{
			onNew: func(_ int, _ client.NewArgs) (*client.Session, error) {
				return nil, questionUserError(api.CodeNoFolder, client.FolderQuestion{Folder: "/home/u/new"})
			},
		}
		_, err := eng.CreateSession(context.Background(), engine.CreateSessionRequest{
			Host:             h,
			Conn:             fc,
			Args:             client.NewArgs{Agent: "shell", Cwd: "/home/u/new"},
			LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
			LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
		}, engine.NopObserver{})
		var na *engine.NeedsAnswer
		if !errors.As(err, &na) {
			t.Fatalf("err = %v, want *engine.NeedsAnswer", err)
		}
		if na.Flag != "--mkdir" || na.Field != "mkdir" {
			t.Fatalf("NeedsAnswer = %+v, want flag=--mkdir field=mkdir", na)
		}
	})

	t.Run("folder question interactive confirm retries with MakeFolder", func(t *testing.T) {
		fc := &fakeSessionConn{
			onNew: func(call int, a client.NewArgs) (*client.Session, error) {
				if call == 1 {
					return nil, questionUserError(api.CodeNoFolder, client.FolderQuestion{Folder: "/home/u/new"})
				}
				if !a.MakeFolder {
					t.Fatal("expected MakeFolder=true on retry")
				}
				return &client.Session{ID: api.NewSessionID(), Name: "ok", Alive: true}, nil
			},
		}
		obs := engine.FuncObserver{
			OnAsk: func(_ context.Context, q engine.Question) (engine.Answer, error) {
				if q.Prompt.ID != engine.PromptMakeFolder.ID {
					t.Fatalf("unexpected prompt %q", q.Prompt.ID)
				}
				return engine.Answer{Confirmed: true}, nil
			},
		}
		res, err := eng.CreateSession(context.Background(), engine.CreateSessionRequest{
			Host:             h,
			Conn:             fc,
			Args:             client.NewArgs{Agent: "shell", Cwd: "/home/u/new"},
			LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
			LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
		}, obs)
		if err != nil || res.Session == nil || !api.ValidSessionID(res.Session.ID) {
			t.Fatalf("CreateSession = %+v, %v", res, err)
		}
	})

	t.Run("grant and setup questions default-skip non-interactively and emit notes", func(t *testing.T) {
		fc := &fakeSessionConn{
			onNew: func(call int, a client.NewArgs) (*client.Session, error) {
				switch call {
				case 1:
					return nil, questionUserError(api.CodeGrantQuestion, client.GrantQuestion{
						Repo:  "/repo",
						File:  "." + brand.Name + "/sandbox.toml",
						Hash:  "abcdef0123456789",
						Allow: []string{"api.example.com"},
					})
				case 2:
					if a.GrantAnswers["api.example.com"] {
						t.Fatal("expected denied grant on non-interactive retry")
					}
					return nil, questionUserError(api.CodeSetupTrust, client.SetupQuestion{
						Repo:   "/repo",
						Script: "." + brand.Name + "/setup",
						Hash:   "1234567890abcdef",
					})
				default:
					if a.Setup != api.SetupSkip {
						t.Fatalf("Setup = %q, want %q", a.Setup, api.SetupSkip)
					}
					return &client.Session{ID: api.NewSessionID(), Name: "ok", Notes: []string{"applied repo sandbox.toml"}}, nil
				}
			},
		}
		var steps []engine.Step
		obs := engine.FuncObserver{
			OnStep: func(s engine.Step) { steps = append(steps, s) },
		}
		res, err := eng.CreateSession(context.Background(), engine.CreateSessionRequest{
			Host:             h,
			Conn:             fc,
			Args:             client.NewArgs{Agent: "shell", Cwd: "/repo"},
			LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
			LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
		}, obs)
		if err != nil || res.Session == nil {
			t.Fatalf("CreateSession = %+v, %v", res, err)
		}
		var noteCodes []string
		for _, st := range steps {
			if code, ok := st.Detail["note_code"].(string); ok {
				noteCodes = append(noteCodes, code)
			}
		}
		for _, want := range []string{"grants_skipped", "setup_skipped", "sandbox_file"} {
			if !slices.Contains(noteCodes, want) {
				t.Fatalf("note codes = %v, missing %q", noteCodes, want)
			}
		}
	})

	t.Run("interactive grant approval remembers subset and retries", func(t *testing.T) {
		var saved map[string]bool
		fc := &fakeSessionConn{
			onNew: func(call int, a client.NewArgs) (*client.Session, error) {
				if call == 1 {
					return nil, questionUserError(api.CodeGrantQuestion, client.GrantQuestion{
						Repo:  "/repo",
						File:  "." + brand.Name + "/sandbox.toml",
						Hash:  "abcdef0123456789",
						Allow: []string{"a.example.com", "b.example.com"},
					})
				}
				if !a.GrantAnswers["a.example.com"] || a.GrantAnswers["b.example.com"] {
					t.Fatalf("unexpected GrantAnswers on retry: %+v", a.GrantAnswers)
				}
				return &client.Session{ID: api.NewSessionID(), Name: "ok"}, nil
			},
		}
		obs := engine.FuncObserver{
			OnAsk: func(_ context.Context, q engine.Question) (engine.Answer, error) {
				return engine.Answer{Values: []string{"a.example.com"}}, nil
			},
		}
		_, err := eng.CreateSession(context.Background(), engine.CreateSessionRequest{
			Host:             h,
			Conn:             fc,
			Args:             client.NewArgs{Agent: "shell", Cwd: "/repo"},
			LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
			LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
			RememberGrants: func(_ context.Context, _, _, _ string, ans map[string]bool) (*client.UserError, error) {
				saved = ans
				return nil, nil
			},
		}, obs)
		if err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		if !saved["a.example.com"] || saved["b.example.com"] {
			t.Fatalf("saved grant answers = %+v", saved)
		}
	})

	t.Run("ReturnQuestions returns raw FolderQuestion with preserved state", func(t *testing.T) {
		fc := &fakeSessionConn{
			onNew: func(_ int, _ client.NewArgs) (*client.Session, error) {
				return nil, questionUserError(api.CodeNoFolder, client.FolderQuestion{Folder: "/home/u/new"})
			},
		}
		res, err := eng.CreateSession(context.Background(), engine.CreateSessionRequest{
			Host:             h,
			Conn:             fc,
			Args:             client.NewArgs{Agent: "shell", Cwd: "/home/u/new"},
			ReturnQuestions:  true,
			LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
			LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
		}, engine.NopObserver{})
		if _, ok := client.FolderQuestionOf(err); !ok {
			t.Fatalf("err = %v, want FolderQuestion", err)
		}
		if res == nil || !res.SetupAnswered || !res.GrantAnswered {
			t.Fatalf("expected trust state preserved on result: %+v", res)
		}
	})
}

func TestStartPreparedSessionCountReuse(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	fc := &fakeSessionConn{}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, _ client.Host, _ bool) (engine.SessionConn, error) {
			return fc, nil
		},
	})
	h := client.Host{Name: "box", WallFloor: api.LevelProcess}
	prep, err := eng.PrepareSessionStart(context.Background(), engine.StartSessionRequest{
		Host:             h,
		Agent:            "shell",
		Dir:              "~",
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, nil)
	if err != nil {
		t.Fatalf("PrepareSessionStart: %v", err)
	}
	for _, n := range []string{"run-1", "run-2"} {
		_, err := eng.StartPreparedSession(context.Background(), prep, func(a *client.NewArgs) {
			a.Name = n
		}, nil)
		if err != nil {
			t.Fatalf("StartPreparedSession(%s): %v", n, err)
		}
	}
	if fc.closed {
		t.Fatal("connection closed before prep.Close")
	}
	prep.Close()
	if !fc.closed {
		t.Fatal("connection not closed after prep.Close")
	}
	if len(fc.calls) != 2 || fc.calls[0].Name != "run-1" || fc.calls[1].Name != "run-2" {
		t.Fatalf("unexpected count calls: %+v", fc.calls)
	}
}
