package engine_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestStartSessionOnCandidatesFailoverAndAttribution(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	mac1 := client.Host{Name: "mac1", SSH: "mac1", WallFloor: api.LevelProcess, Trusted: true}
	mac2 := client.Host{Name: "mac2", SSH: "mac2", WallFloor: api.LevelProcess, Trusted: true}
	nuc := client.Host{Name: "nuc", SSH: "nuc", WallFloor: api.LevelProcess, Trusted: true}
	if err := store.SaveHosts(context.Background(), []client.Host{mac1, mac2, nuc}); err != nil {
		t.Fatal(err)
	}
	fcMac1 := &fakeSessionConn{
		hasSandbox: true,
		probeLevel: api.LevelProcess,
		onNew: func(_ int, _ client.NewArgs) (*client.Session, error) {
			return nil, &client.UserError{Code: api.CodeNoRoom, Msg: "mac1 has no room", Kind: client.KindFailed}
		},
	}
	fcMac2 := &fakeSessionConn{hasSandbox: true, probeLevel: api.LevelProcess}

	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, h client.Host, _ bool) (engine.SessionConn, error) {
			switch h.Name {
			case "mac1":
				return fcMac1, nil
			case "mac2":
				return fcMac2, nil
			default:
				return nil, &client.UserError{Code: "unreachable", Msg: h.Name + " away", Kind: client.KindFailed}
			}
		},
	})

	meta := engine.CandidateRuleMeta{
		Candidates: []client.Host{mac1, mac2},
		Source:     "rule",
		Reason:     "from the rule for github.com/acme/*",
		RuleLabel:  "github.com/acme/*",
	}

	var steps []string
	obs := engine.FuncObserver{
		OnStep: func(s engine.Step) {
			steps = append(steps, s.Message)
		},
	}

	res, err := eng.StartSessionOnCandidates(context.Background(), engine.StartSessionRequest{
		Host:             mac1,
		Agent:            "shell",
		Dir:              "~/work",
		Name:             "api",
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, meta, nil, obs)
	if err != nil {
		t.Fatalf("StartSessionOnCandidates failover: %v", err)
	}
	if res.Host.Name != "mac2" {
		t.Fatalf("chosen host = %q, want mac2", res.Host.Name)
	}
	if len(fcMac2.calls) != 1 || fcMac2.calls[0].PlacedBy != "rule" || fcMac2.calls[0].PlaceReason != meta.Reason {
		t.Fatalf("mac2 calls = %+v", fcMac2.calls)
	}
	if !slices.Contains(steps, "mac1 has no room, so mac2.") || !slices.Contains(steps, "mac2, from the rule for github.com/acme/*.") {
		t.Fatalf("observer steps = %v", steps)
	}

	// All candidates failing returns no_host naming both reasons and suggesting nuc.
	fcMac2.onNew = func(_ int, _ client.NewArgs) (*client.Session, error) {
		return nil, &client.UserError{Code: api.CodeDraining, Msg: "mac2 draining", Kind: client.KindFailed}
	}
	_, err = eng.StartSessionOnCandidates(context.Background(), engine.StartSessionRequest{
		Host:             mac1,
		Agent:            "shell",
		Dir:              "~/work",
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, meta, nil, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "no_host" {
		t.Fatalf("all fail err = %v, want no_host", err)
	}
	if !strings.Contains(ue.Msg, "mac1 has no room and mac2 is draining") || !strings.Contains(ue.Hint, "new nuc") {
		t.Fatalf("no_host = (%q, %q)", ue.Msg, ue.Hint)
	}
}

func TestStartSessionOnCandidatesStopsOnSecretNotHereAndHonoursSetDrop(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	fcNuc := &fakeSessionConn{hasSandbox: true, probeLevel: api.LevelProcess}
	fcMac2 := &fakeSessionConn{hasSandbox: true, probeLevel: api.LevelProcess}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, h client.Host, _ bool) (engine.SessionConn, error) {
			if h.Name == "nuc" {
				return fcNuc, nil
			}
			return fcMac2, nil
		},
	})

	settings := client.DefaultSettings()
	settings.Secrets = map[string]any{
		"ACME_TOK": map[string]any{
			"run":      "printf secret-val",
			"hosts":    []any{"api.github.com"},
			"on_hosts": []any{"mac1", "mac2"},
		},
	}
	rawSettings := settings

	nuc := client.Host{Name: "nuc", WallFloor: api.LevelProcess, Trusted: true, Secrets: []string{"ACME_TOK"}}
	mac2 := client.Host{Name: "mac2", WallFloor: api.LevelProcess, Trusted: true}
	meta := engine.CandidateRuleMeta{
		Candidates: []client.Host{nuc, mac2},
		Source:     "rule",
		Reason:     "from the rule for github.com/acme/*",
		RuleLabel:  "github.com/acme/*",
	}

	// secret_not_here must stop immediately without falling through to mac2.
	_, err := eng.StartSessionOnCandidates(context.Background(), engine.StartSessionRequest{
		Host:             nuc,
		Settings:         &settings,
		RawSettings:      &rawSettings,
		Agent:            "shell",
		Dir:              "~/work",
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, meta, nil, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "secret_not_here" {
		t.Fatalf("secret_not_here err = %v, want secret_not_here", err)
	}
	if len(fcMac2.calls) != 0 {
		t.Fatalf("mac2 should not have been called after secret_not_here: %d", len(fcMac2.calls))
	}

	// --set sandbox.secrets=!ACME_TOK drops the host secret and starts on nuc cleanly.
	res, err := eng.StartSessionOnCandidates(context.Background(), engine.StartSessionRequest{
		Host:             nuc,
		Settings:         &settings,
		RawSettings:      &rawSettings,
		Agent:            "shell",
		Dir:              "~/work",
		Sets:             []string{"sandbox.secrets=!ACME_TOK"},
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, engine.CandidateRuleMeta{Candidates: []client.Host{nuc}}, nil, nil)
	if err != nil {
		t.Fatalf("with !ACME_TOK: %v", err)
	}
	if res.Host.Name != "nuc" || len(fcNuc.calls) != 1 || len(fcNuc.calls[0].Secrets) != 0 {
		t.Fatalf("unexpected nuc result: host=%q calls=%+v", res.Host.Name, fcNuc.calls)
	}
}

func TestStartAgentFolderSessionCandidatesFailover(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	fcMac2 := &fakeSessionConn{hasSandbox: true, probeLevel: api.LevelProcess}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, h client.Host, _ bool) (engine.SessionConn, error) {
			if h.Name == "mac1" {
				return nil, &client.UserError{Code: "unreachable", Msg: "mac1 away", Kind: client.KindFailed}
			}
			return fcMac2, nil
		},
	})
	mac1 := client.Host{Name: "mac1", WallFloor: api.LevelProcess, Trusted: true}
	mac2 := client.Host{Name: "mac2", WallFloor: api.LevelProcess, Trusted: true}

	var steps []string
	res, err := eng.StartAgentFolderSessionCandidates(context.Background(), engine.AgentFolderSessionRequest{
		Host:        mac1,
		Settings:    client.DefaultSettings(),
		Agent:       agents.Agent{Kind: "shell"},
		LaptopDir:   "/tmp/repo",
		DefaultName: "repo",
	}, engine.CandidateRuleMeta{
		Candidates: []client.Host{mac1, mac2},
		Source:     "rule",
		Reason:     "from the rule for github.com/acme/*",
		RuleLabel:  "github.com/acme/*",
	}, engine.FuncObserver{
		OnStep: func(s engine.Step) { steps = append(steps, s.Message) },
	})
	if err != nil {
		t.Fatalf("StartAgentFolderSessionCandidates: %v", err)
	}
	if res.Host.Name != "mac2" {
		t.Fatalf("host = %q, want mac2", res.Host.Name)
	}
	if !slices.Contains(steps, "mac1 is away, so mac2.") || !slices.Contains(steps, "mac2, from the rule for github.com/acme/*.") {
		t.Fatalf("steps = %v", steps)
	}
}

func TestStartSessionOnCandidatesPreparedFailoverAndCount(t *testing.T) {
	t.Parallel()
	store := newTestStore(t, "")
	mac1 := client.Host{Name: "mac1", SSH: "mac1", WallFloor: api.LevelProcess, Trusted: true}
	mac2 := client.Host{Name: "mac2", SSH: "mac2", WallFloor: api.LevelProcess, Trusted: true}
	if err := store.SaveHosts(context.Background(), []client.Host{mac1, mac2}); err != nil {
		t.Fatal(err)
	}
	meta := engine.CandidateRuleMeta{
		Candidates: []client.Host{mac1, mac2},
		Source:     "rule",
		Reason:     "from the rule for github.com/acme/*",
		RuleLabel:  "github.com/acme/*",
	}
	baseReq := engine.StartSessionRequest{
		Host:             mac1,
		Agent:            "shell",
		Dir:              "~/work",
		Name:             "api",
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}

	// 1. Non-TTY exec failover: PrepareSessionStart succeeds on mac1, then
	//    StartPreparedSession returns no_room -> passes over mac1, succeeds on
	//    mac2, and emits attribution only for mac2.
	fcMac1 := &fakeSessionConn{
		hasSandbox: true,
		probeLevel: api.LevelProcess,
		onNew: func(_ int, _ client.NewArgs) (*client.Session, error) {
			return nil, &client.UserError{Code: api.CodeNoRoom, Msg: "mac1 has no room", Kind: client.KindFailed}
		},
	}
	fcMac2 := &fakeSessionConn{hasSandbox: true, probeLevel: api.LevelProcess}
	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, h client.Host, _ bool) (engine.SessionConn, error) {
			if h.Name == "mac1" {
				return fcMac1, nil
			}
			return fcMac2, nil
		},
	})
	var execSteps []string
	var execHost string
	res, err := eng.StartSessionOnCandidates(context.Background(), baseReq, meta, func(prep *engine.PreparedSessionStart, onAdmitted func()) (bool, error) {
		started, serr := eng.StartPreparedSession(context.Background(), prep, func(a *client.NewArgs) {
			a.Argv = []string{"/bin/sh", "-c", "exec sleep 86400"}
			a.RemoveOnExit = false
			a.RemoveWaitAttach = false
		}, nil)
		if serr != nil {
			return false, serr
		}
		onAdmitted()
		execHost = started.Host.Name
		return true, nil
	}, engine.FuncObserver{OnStep: func(s engine.Step) { execSteps = append(execSteps, s.Message) }})
	if err != nil {
		t.Fatalf("non-TTY exec failover: %v", err)
	}
	if res.Host.Name != "mac2" || execHost != "mac2" {
		t.Fatalf("chosen = (%q, %q), want mac2", res.Host.Name, execHost)
	}
	if !slices.Contains(execSteps, "mac1 has no room, so mac2.") || !slices.Contains(execSteps, "mac2, from the rule for github.com/acme/*.") {
		t.Fatalf("exec steps = %v", execSteps)
	}
	for _, st := range execSteps {
		if strings.HasPrefix(st, "mac1, from the rule") {
			t.Fatalf("premature attribution for mac1: %v", execSteps)
		}
	}

	// 2. --count failover when 0 sessions are admitted on mac1: tries mac2 and
	//    admits both sessions there.
	var countSteps []string
	var countStarted []string
	res, err = eng.StartSessionOnCandidates(context.Background(), baseReq, meta, func(prep *engine.PreparedSessionStart, onAdmitted func()) (bool, error) {
		admitted := 0
		var firstErr error
		for i := 1; i <= 2; i++ {
			started, serr := eng.StartPreparedSession(context.Background(), prep, nil, nil)
			if serr != nil {
				if firstErr == nil {
					firstErr = serr
				}
				continue
			}
			if admitted == 0 {
				onAdmitted()
			}
			admitted++
			countStarted = append(countStarted, started.Host.Name)
		}
		if admitted == 0 {
			return false, firstErr
		}
		return true, nil
	}, engine.FuncObserver{OnStep: func(s engine.Step) { countSteps = append(countSteps, s.Message) }})
	if err != nil {
		t.Fatalf("count failover: %v", err)
	}
	if res.Host.Name != "mac2" || len(countStarted) != 2 || countStarted[0] != "mac2" || countStarted[1] != "mac2" {
		t.Fatalf("count failover result = (%q, %v)", res.Host.Name, countStarted)
	}
	if !slices.Contains(countSteps, "mac1 has no room, so mac2.") || !slices.Contains(countSteps, "mac2, from the rule for github.com/acme/*.") {
		t.Fatalf("count steps = %v", countSteps)
	}

	// 3. --count partial admission (1 admitted, 2nd fails with no_room on mac1):
	//    stops on mac1 without failing over to mac2.
	mac2CallsBefore := len(fcMac2.calls)
	fcMac1.onNew = func(n int, _ client.NewArgs) (*client.Session, error) {
		if n == 1 {
			return &client.Session{ID: "part1234", Name: "api-1", Alive: true}, nil
		}
		return nil, &client.UserError{Code: api.CodeNoRoom, Msg: "mac1 full after 1", Kind: client.KindFailed}
	}
	fcMac1.calls = nil
	var partialSteps []string
	_, err = eng.StartSessionOnCandidates(context.Background(), baseReq, meta, func(prep *engine.PreparedSessionStart, onAdmitted func()) (bool, error) {
		admitted := 0
		var firstErr error
		for i := 1; i <= 2; i++ {
			_, serr := eng.StartPreparedSession(context.Background(), prep, nil, nil)
			if serr != nil {
				if firstErr == nil {
					firstErr = serr
				}
				continue
			}
			if admitted == 0 {
				onAdmitted()
			}
			admitted++
		}
		return admitted > 0, firstErr
	}, engine.FuncObserver{OnStep: func(s engine.Step) { partialSteps = append(partialSteps, s.Message) }})
	if err == nil {
		t.Fatal("expected partial error on mac1")
	}
	if len(fcMac2.calls) != mac2CallsBefore {
		t.Fatalf("mac2 should not be tried after partial admission on mac1: before=%d after=%d", mac2CallsBefore, len(fcMac2.calls))
	}
	if !slices.Contains(partialSteps, "mac1, from the rule for github.com/acme/*.") {
		t.Fatalf("partial steps missing mac1 attribution: %v", partialSteps)
	}
}

func TestStartSessionResolvedProfileHostRuleAndDefaultShell(t *testing.T) {
	t.Parallel()
	cfg := "[profiles.gpu.sandbox]\nhost = [\"mac1\", \"mac2\"]\n"
	store := newTestStore(t, cfg)
	mac1 := client.Host{Name: "mac1", SSH: "mac1", WallFloor: api.LevelProcess, Trusted: true}
	mac2 := client.Host{Name: "mac2", SSH: "mac2", WallFloor: api.LevelProcess, Trusted: true}
	if err := store.SaveHosts(context.Background(), []client.Host{mac1, mac2}); err != nil {
		t.Fatal(err)
	}
	fcMac1 := &fakeSessionConn{
		hasSandbox: true,
		probeLevel: api.LevelProcess,
		onNew: func(_ int, _ client.NewArgs) (*client.Session, error) {
			return nil, &client.UserError{Code: api.CodeNoRoom, Msg: "mac1 full", Kind: client.KindFailed}
		},
	}
	fcMac2 := &fakeSessionConn{hasSandbox: true, probeLevel: api.LevelProcess}

	eng := engine.New(engine.Deps{
		Store: store,
		Dial: func(_ context.Context, h client.Host, _ bool) (engine.SessionConn, error) {
			if h.Name == "mac1" {
				return fcMac1, nil
			}
			return fcMac2, nil
		},
	})

	// 1. Omitted host resolves profile sandbox.host candidates, fails over to mac2,
	//    and defaults empty agent from the agent table.
	res, err := eng.StartSessionResolved(context.Background(), "", engine.StartSessionRequest{
		Profile:          "gpu",
		Dir:              "~/work",
		Name:             "api",
		LoadSetupAnswers: func(string) client.SetupAnswers { return client.SetupAnswers{} },
		LoadGrantAnswers: func(string) client.GrantAnswers { return client.GrantAnswers{} },
	}, nil)
	if err != nil {
		t.Fatalf("StartSessionResolved: %v", err)
	}
	if res.Host.Name != "mac2" {
		t.Fatalf("chosen host = %q, want mac2", res.Host.Name)
	}
	if len(fcMac2.calls) != 1 || fcMac2.calls[0].Agent != agents.DefaultShell() {
		t.Fatalf("mac2 calls = %+v, want default agent %q", fcMac2.calls, agents.DefaultShell())
	}

	// 2. Explicit "auto" returns structured auto_host_unsupported usage error.
	_, err = eng.StartSessionResolved(context.Background(), "auto", engine.StartSessionRequest{}, nil)
	var engErr *engine.Error
	if !errors.As(err, &engErr) || engErr.Code != "auto_host_unsupported" || engErr.Kind != client.KindUsage {
		t.Fatalf("auto error = %v, want *engine.Error code=auto_host_unsupported KindUsage", err)
	}
}

func TestAskNonInteractive(t *testing.T) {
	t.Parallel()
	var steps []engine.Step
	obs := engine.FuncObserver{
		OnStep: func(s engine.Step) { steps = append(steps, s) },
	}
	keepQ := engine.Question{
		Prompt: engine.Prompt{ID: "setup.keep", Field: "setup", Keep: true, Default: true},
	}
	ans, err := engine.AskNonInteractive(obs, keepQ)
	if err != nil || !ans.Confirmed || !ans.UsedDefault {
		t.Fatalf("AskNonInteractive(keep) = (%+v, %v), want confirmed default", ans, err)
	}
	if len(steps) != 1 || steps[0].State != engine.StepSkipped || steps[0].ID != "setup.keep" {
		t.Fatalf("steps = %+v, want one skipped step for setup.keep", steps)
	}

	needQ := engine.Question{
		Prompt: engine.Prompt{ID: "host.confirm", Field: "confirm", Keep: false},
		Need:   "confirmation",
	}
	if _, err := engine.AskNonInteractive(obs, needQ); err == nil {
		t.Fatal("AskNonInteractive(non-keep) succeeded, want *NeedsAnswer")
	} else {
		var na *engine.NeedsAnswer
		if !errors.As(err, &na) {
			t.Fatalf("err = %T (%v), want *engine.NeedsAnswer", err, err)
		}
	}
}
