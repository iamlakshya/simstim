package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

type fakeSessionConn struct {
	calls       []client.NewArgs
	sessions    []client.Session
	checks      []api.AgentCheck
	probeCalls  int
	probeLevel  string
	onNew       func(call int, a client.NewArgs) (*client.Session, error)
	closed      bool
	hasSandbox  bool
	capProbeErr error
}

func (f *fakeSessionConn) NewSession(_ context.Context, a client.NewArgs) (*client.Session, error) {
	f.calls = append(f.calls, a)
	if f.onNew != nil {
		return f.onNew(len(f.calls), a)
	}
	id := "abcdefgh"
	if !api.ValidSessionID(id) {
		id = api.NewSessionID()
	}
	name := a.Name
	if name == "" {
		name = "sess"
	}
	return &client.Session{
		ID:    id,
		Name:  name,
		Agent: a.Agent,
		Cwd:   a.Cwd,
		Alive: true,
	}, nil
}

func (f *fakeSessionConn) Sessions(context.Context) ([]client.Session, error) {
	return slices.Clone(f.sessions), nil
}

func (f *fakeSessionConn) AgentChecks(context.Context) ([]api.AgentCheck, error) {
	return slices.Clone(f.checks), nil
}

func (f *fakeSessionConn) HasFeature(feat string) bool {
	return feat == "sandbox" && f.hasSandbox
}

func (f *fakeSessionConn) CapProbe(context.Context, string) (api.CapProbe, error) {
	f.probeCalls++
	if f.capProbeErr != nil {
		return api.CapProbe{}, f.capProbeErr
	}
	lvl := f.probeLevel
	if lvl == "" {
		lvl = api.LevelProcess
	}
	return api.CapProbe{
		Walls: []api.WallProbe{
			{Driver: lvl, Level: lvl, OK: true},
		},
	}, nil
}

func (f *fakeSessionConn) Close() { f.closed = true }

func newTestStore(t *testing.T, configTOML string) *client.Store {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if configTOML != "" {
		if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(configTOML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return client.NewStore(client.Roots{
		ConfigDir:  cfgDir,
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "state"),
		HomeDir:    filepath.Join(root, "home"),
		RuntimeDir: filepath.Join(root, "run"),
		LookupEnv: func(k string) (string, bool) {
			if k == "FROM_STORE_ENV" {
				return "store-val", true
			}
			return "", false
		},
	})
}

func questionUserError(code string, payload any) error {
	b, _ := json.Marshal(payload)
	return &client.UserError{
		Msg:  code,
		Code: code,
		Data: b,
	}
}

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

func TestStartSessionPolicyLayersAndLocks(t *testing.T) {
	t.Parallel()
	cfg := `
[profiles.strict]
network.unknown = "deny"

[lock]
sandbox.wall = "gvisor"
`
	store := newTestStore(t, cfg)
	fc := &fakeSessionConn{hasSandbox: true, probeLevel: api.LevelGVisor}
	eng := engine.New(engine.Deps{
		Store: store,
		Clock: func() time.Time { return time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) },
	})
	h := client.Host{Name: "box", WallFloor: api.LevelGVisor}

	res, err := eng.StartSession(context.Background(), engine.StartSessionRequest{
		Host:             h,
		Conn:             fc,
		Agent:            "shell",
		Profile:          "strict",
		SkipRemember:     true,
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, nil)
	if err != nil {
		t.Fatalf("StartSession with profile: %v", err)
	}
	if res.ResolvedArgs.NetworkUnknown != "deny" || res.ResolvedArgs.Profile != "strict" {
		t.Fatalf("policy layer not applied: %+v", res.ResolvedArgs)
	}

	// Weakening a locked setting fails fast before dialing.
	_, err = eng.StartSession(context.Background(), engine.StartSessionRequest{
		Host:         client.Host{Name: "box", WallFloor: api.LevelProcess},
		Conn:         fc,
		Agent:        "shell",
		Wall:         api.LevelProcess,
		SkipRemember: true,
	}, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "policy_locked" {
		t.Fatalf("locked wall override err = %v, want policy_locked", err)
	}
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

func TestStartUnwalledInstallLoginAndOpenShell(t *testing.T) {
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

	t.Run("OpenShellSession reuses walled shell, spawns new, and handles unwalled", func(t *testing.T) {
		walledTarget := client.Session{
			ID:   "aaaa1111",
			Wall: &api.WallInfo{Level: api.LevelProcess},
		}
		existingShell := client.Session{
			ID:        "bbbb2222",
			Agent:     "shell",
			Alive:     true,
			SandboxOf: "aaaa1111",
		}
		fc := &fakeSessionConn{sessions: []client.Session{walledTarget, existingShell}}
		res, err := eng.OpenShellSession(context.Background(), engine.OpenShellRequest{
			Host:         h,
			Conn:         fc,
			Target:       walledTarget,
			Terminal:     engine.Terminal{Cols: 100, Rows: 40},
			SkipRemember: true,
		}, nil)
		if err != nil || res.Created || res.Session.ID != "bbbb2222" {
			t.Fatalf("reuse shell: res=%+v err=%v", res, err)
		}

		res, err = eng.OpenShellSession(context.Background(), engine.OpenShellRequest{
			Host:         h,
			Conn:         fc,
			Target:       walledTarget,
			New:          true,
			Name:         "tests",
			Terminal:     engine.Terminal{Cols: 100, Rows: 40, Term: "xterm"},
			SkipRemember: true,
		}, nil)
		if err != nil || !res.Created || len(fc.calls) != 1 || fc.calls[0].In != "aaaa1111" || fc.calls[0].Name != "tests" {
			t.Fatalf("new walled shell: res=%+v err=%v calls=%+v", res, err, fc.calls)
		}

		unwalledTarget := client.Session{ID: "cccc3333", Cwd: "/srv/app"}
		res, err = eng.OpenShellSession(context.Background(), engine.OpenShellRequest{
			Host:         h,
			Conn:         fc,
			Target:       unwalledTarget,
			Terminal:     engine.Terminal{Cols: 80, Rows: 24, Term: "dumb"},
			SkipRemember: true,
		}, nil)
		if err != nil || !res.Created || len(fc.calls) != 2 || fc.calls[1].Wall != api.LevelNone || !strings.HasPrefix(fc.calls[1].Cwd, "/srv/app") {
			t.Fatalf("unwalled shell: res=%+v err=%v calls=%+v", res, err, fc.calls)
		}
	})
}

func TestPrepareStartResourcesEmitsSeedProgress(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repoDir := filepath.Join(t.TempDir(), "sample-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(repoDir, "notes.txt"), []byte("untracked\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng := engine.New(engine.Deps{Store: newTestStore(t, "")})
	var seen []client.SeedProgress
	obs := engine.FuncObserver{
		OnStep: func(s engine.Step) {
			if ev, ok := s.Detail["seed_progress"].(client.SeedProgress); ok {
				seen = append(seen, ev)
			}
		},
	}
	res, err := eng.PrepareStartResources(context.Background(), client.Host{Name: "vps"}, client.Settings{}, engine.StartResourceOptions{
		SeedDirs:  []string{repoDir},
		SeedDirty: true,
	}, obs)
	if err != nil {
		t.Fatalf("PrepareStartResources: %v", err)
	}
	defer res.Cleanup()
	if len(seen) != 1 || seen[0].Kind != client.SeedProgressUntracked || seen[0].Repo != "sample-repo" || !slices.Equal(seen[0].Files, []string{"notes.txt"}) {
		t.Fatalf("seed progress events = %+v, want 1 untracked event for notes.txt", seen)
	}
	if !res.SeedWorkspace || res.DefaultName != "sample-repo" {
		t.Fatalf("seed defaults: workspace=%v name=%q", res.SeedWorkspace, res.DefaultName)
	}
}
