package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
)

type fakeEngineProvider struct {
	name string
	lc   client.Lifecycle
}

func (p fakeEngineProvider) Name() string { return p.name }

func (p fakeEngineProvider) Create(context.Context, provider.Request) (client.Host, error) {
	return client.Host{}, nil
}

func (p fakeEngineProvider) Open(client.Host) (client.Lifecycle, error) {
	return p.lc, nil
}

func newIsolatedEngine(t *testing.T, provs ...provider.Provider) (*Engine, *client.Store) {
	t.Helper()
	root := t.TempDir()
	st := client.NewStore(client.Roots{
		ConfigDir:  filepath.Join(root, "config"),
		CacheDir:   filepath.Join(root, "cache"),
		StateDir:   filepath.Join(root, "state"),
		HomeDir:    filepath.Join(root, "home"),
		RuntimeDir: filepath.Join(root, "run"),
	})
	eng := New(Deps{
		Store:     st,
		Providers: provs,
		Clock:     func() time.Time { return time.Date(2026, 11, 30, 11, 0, 0, 0, time.UTC) },
	})
	return eng, st
}

func assertHostRmSchema(t *testing.T, res RemoveHostResult) {
	t.Helper()
	raw, err := json.Marshal(res.ToSchema())
	if err != nil {
		t.Fatalf("marshal HostRmResult: %v", err)
	}
	if err := schema.ValidateCLIOutput("host_rm", raw); err != nil {
		t.Fatalf("host_rm schema validation failed: %v\n%s", err, raw)
	}
}

func TestEngineForgetHostLockedRotateAndCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	eng, st := newIsolatedEngine(t)

	// Configure a host with secrets and local state files.
	hosts := []client.Host{
		{Name: "alpha", SSH: "me@alpha", Secrets: []string{"ALPHA_TOKEN"}},
		{
			Name:    "beta",
			SSH:     "me@beta",
			Secrets: []string{"BETA_TOKEN"},
			Machine: &client.Machine{Provider: "fake", ID: "m-beta"},
		},
	}
	if err := st.SaveHosts(ctx, hosts); err != nil {
		t.Fatalf("SaveHosts: %v", err)
	}
	for _, p := range []string{
		st.RemovalRecordPath("alpha"),
		st.BaselinePath("alpha"),
		st.RootStepsPath("alpha"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pinPath, err := st.PinPath("alpha")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(pinPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinPath, []byte("pin\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// While alpha is locked by another op, ForgetHost refuses with host_busy.
	unlock, err := st.LockHost(ctx, "alpha", "host set")
	if err != nil {
		t.Fatalf("LockHost: %v", err)
	}
	_, err = eng.ForgetHost(ctx, ForgetHostRequest{Host: "alpha", Op: "launcher"}, nil)
	unlock()
	var ee *Error
	var ue *client.UserError
	if !errors.As(err, &ee) || ee.Code != "host_busy" || ee.Try.FormatCLI() == "" {
		t.Fatalf("locked ForgetHost err = %v, want *Error host_busy with Try", err)
	}
	if !errors.As(err, &ue) || ue.Code != "host_busy" {
		t.Fatalf("locked ForgetHost did not match *client.UserError: %v", err)
	}

	// Cancelled context removes nothing.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := eng.ForgetHost(cctx, ForgetHostRequest{Host: "alpha", Op: "launcher"}, nil); !IsCancelled(err) || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ForgetHost err = %v, want cancelled", err)
	}

	// Concurrent SaveHost adds gamma while ForgetHost removes alpha.
	if err := st.SaveHost(ctx, client.Host{Name: "gamma", SSH: "me@gamma"}); err != nil {
		t.Fatalf("SaveHost(gamma): %v", err)
	}
	var steps []Step
	obs := FuncObserver{OnStep: func(s Step) { steps = append(steps, s) }}
	res, err := eng.ForgetHost(ctx, ForgetHostRequest{
		Host:         "alpha",
		Op:           "launcher",
		LiveSessions: []client.Session{{ID: "abcd2345", Secrets: []string{"LIVE_KEY"}}},
	}, obs)
	if err != nil {
		t.Fatalf("ForgetHost(alpha): %v", err)
	}
	if !res.Forgot || res.Action != "forgot" || res.Host != "alpha" || res.MachineKept {
		t.Fatalf("ForgetHost result = %+v", res)
	}
	if !slices.Contains(res.RotateSecrets, "ALPHA_TOKEN") || !slices.Contains(res.RotateSecrets, "LIVE_KEY") {
		t.Fatalf("RotateSecrets = %v, want ALPHA_TOKEN and LIVE_KEY", res.RotateSecrets)
	}
	if len(steps) == 0 || steps[0].ID != "host.rm.forgot" {
		t.Fatalf("steps = %+v, want host.rm.forgot", steps)
	}
	assertHostRmSchema(t, res)

	remaining, err := st.LoadHosts()
	if err != nil {
		t.Fatalf("LoadHosts: %v", err)
	}
	var names []string
	for _, h := range remaining {
		names = append(names, h.Name)
	}
	if strings.Join(names, ",") != "beta,gamma" {
		t.Fatalf("remaining hosts = %v, want [beta gamma]", names)
	}
	for _, p := range []string{st.RemovalRecordPath("alpha"), st.BaselinePath("alpha"), st.RootStepsPath("alpha"), pinPath} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("leftover file %s remained (err=%v)", p, err)
		}
	}

	// Cleanup errors after hosts.toml update are never dropped.
	blocker := st.BaselinePath("beta")
	if err := os.MkdirAll(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocker, "x"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	resCleanup, err := eng.ForgetHost(ctx, ForgetHostRequest{
		Host:         "beta",
		Op:           "launcher",
		LiveSessions: []client.Session{{ID: "s2", Secrets: []string{"BETA_LIVE"}}},
	}, nil)
	if !client.IsCleanupError(err) {
		t.Fatalf("ForgetHost cleanup failure err = %v, want CleanupError", err)
	}
	if !resCleanup.Forgot || resCleanup.Action != "forgot" {
		t.Fatalf("cleanup failure result = %+v, want Forgot=true", resCleanup)
	}
	if !resCleanup.MachineKept || resCleanup.Provider != "fake" || resCleanup.MachineID != "m-beta" {
		t.Fatalf("cleanup failure lost machine metadata: %+v", resCleanup)
	}
	if strings.Join(resCleanup.RotateSecrets, ",") != "BETA_LIVE,BETA_TOKEN" {
		t.Fatalf("cleanup failure RotateSecrets = %v, want [BETA_LIVE BETA_TOKEN]", resCleanup.RotateSecrets)
	}
	if _, err := st.FindHost("beta"); err == nil {
		t.Fatal("beta remained in hosts.toml after cleanup error")
	}
}

func TestEngineRemoveHostValidationAndCreatedFlows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tr := &clienttest.Transport{}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	eng, st := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})

	plain := client.Host{Name: "plain", SSH: "dev@plain"}
	created := client.Host{
		Name:    "box",
		Machine: &client.Machine{Provider: "fake", ID: "fake-box", Created: "2026-11-30T10:00:00Z"},
		Secrets: []string{"BOX_KEY"},
	}
	if err := st.SaveHosts(ctx, []client.Host{plain, created}); err != nil {
		t.Fatal(err)
	}

	// Flag validation errors.
	badCases := []struct {
		name string
		req  RemoveHostRequest
		code string
	}{
		{"confirm without mode", RemoveHostRequest{Host: "box", Confirm: "box"}, "bad_value"},
		{"force without mode", RemoveHostRequest{Host: "box", Force: true}, "bad_value"},
		{"delete-logins without purge", RemoveHostRequest{Host: "box", DeleteLogins: true}, "bad_value"},
		{"root-step without purge", RemoveHostRequest{Host: "box", RootStep: "print"}, "bad_value"},
		{"invalid root-step", RemoveHostRequest{Host: "box", Purge: true, RootStep: "bogus"}, "bad_value"},
		{"wrong confirm", RemoveHostRequest{Host: "box", Destroy: true, Confirm: "other"}, "bad_value"},
		{"destroy plain host", RemoveHostRequest{Host: "plain", Destroy: true, Confirm: "plain"}, "not_created"},
	}
	for _, tc := range badCases {
		_, err := eng.RemoveHost(ctx, tc.req, nil)
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != tc.code || ee.ExitCode() != 2 {
			t.Errorf("%s: err = %v, want code=%s exit=2", tc.name, err, tc.code)
		}
	}

	// Non-interactive forget of created host keeps machine.
	res, err := eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Interactive: false}, nil)
	if err != nil {
		t.Fatalf("non-interactive forget created: %v", err)
	}
	if !res.Forgot || !res.MachineKept || res.Destroyed || res.Provider != "fake" || !slices.Equal(res.RotateSecrets, []string{"BOX_KEY"}) {
		t.Fatalf("non-interactive forget result = %+v", res)
	}
	if slices.Contains(m.Calls(), "destroy") {
		t.Fatal("non-interactive forget unexpectedly destroyed machine")
	}
	assertHostRmSchema(t, res)

	// Re-save box and test --destroy with NopObserver (NeedsAnswer) and ViaDestroy.
	if err := st.SaveHost(ctx, created); err != nil {
		t.Fatal(err)
	}
	_, err = eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Destroy: true}, nil)
	var na *NeedsAnswer
	if !errors.As(err, &na) || na.Flag != "--confirm" || na.Field != "confirm" || na.Question.Target != "box" {
		t.Fatalf("--destroy NopObserver err = %v, want NeedsAnswer --confirm box", err)
	}
	if want := brand.Name + " host rm box --destroy --confirm box"; na.Try.FormatCLI() != want {
		t.Fatalf("--destroy NopObserver Try = %q, want %q", na.Try.FormatCLI(), want)
	}
	_, err = eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Destroy: true, ViaDestroy: true}, nil)
	if !errors.As(err, &na) || na.Flag != "-y" || na.Question.Prompt.ID != PromptIDDestroy {
		t.Fatalf("host destroy NopObserver err = %v, want NeedsAnswer -y", err)
	}
	if want := brand.Name + " host destroy box -y"; na.Try.FormatCLI() != want {
		t.Fatalf("host destroy NopObserver Try = %q, want %q", na.Try.FormatCLI(), want)
	}
	_, err = eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Purge: true}, nil)
	if !errors.As(err, &na) || na.Question.Prompt.ID != PromptIDHostRmPurge {
		t.Fatalf("--purge NopObserver err = %v, want NeedsAnswer host.rm.purge", err)
	}
	if want := brand.Name + " host rm box --purge --confirm box"; na.Try.FormatCLI() != want {
		t.Fatalf("--purge NopObserver Try = %q, want %q", na.Try.FormatCLI(), want)
	}
	// Invalid --root-step without --purge must not echo raw user text in Try.
	_, err = eng.RemoveHost(ctx, RemoveHostRequest{Host: "-bad; id", RootStep: "bogus; id"}, nil)
	var badErr *Error
	if !errors.As(err, &badErr) || badErr.Code != "bad_value" {
		t.Fatalf("invalid --root-step without --purge err = %v, want bad_value", err)
	}
	if want := brand.Name + " host rm <host> --purge --root-step print"; badErr.Try.FormatCLI() != want {
		t.Fatalf("invalid --root-step Try = %q, want %q", badErr.Try.FormatCLI(), want)
	}

	// Working session refuses --destroy unless Force.
	tr.SetSessions([]client.Session{{ID: "abcd2345", Name: "busy", State: api.StateWorking, Alive: true}})
	_, err = eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Destroy: true, Confirm: "box"}, nil)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "sessions_working" || !strings.Contains(ee.Message, "busy") {
		t.Fatalf("working session err = %v, want sessions_working", err)
	}

	// Interactive created host: Enter keeps machine, typed name destroys machine.
	tr.SetSessions(nil)
	keepObs := FuncObserver{OnAsk: func(context.Context, Question) (Answer, error) {
		return Answer{Confirmed: false}, nil
	}}
	res, err = eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Interactive: true}, keepObs)
	if err != nil || !res.Forgot || !res.MachineKept || slices.Contains(m.Calls(), "destroy") {
		t.Fatalf("interactive keep = (%+v, %v), calls=%v", res, err, m.Calls())
	}

	if err := st.SaveHost(ctx, created); err != nil {
		t.Fatal(err)
	}
	destroyObs := FuncObserver{OnAsk: func(context.Context, Question) (Answer, error) {
		return Answer{Confirmed: true, Text: "box"}, nil
	}}
	res, err = eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Interactive: true}, destroyObs)
	if err != nil || !res.Forgot || !res.Destroyed || res.Action != "destroyed" || !slices.Contains(m.Calls(), "destroy") {
		t.Fatalf("interactive destroy = (%+v, %v), calls=%v", res, err, m.Calls())
	}
	assertHostRmSchema(t, res)

	// Retry when earlier run recorded Destroyed and provider reports MachineMissing.
	if err := st.SaveHost(ctx, created); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRemovalRecord(client.RemovalRecord{
		Host:           "box",
		Provider:       "fake",
		MachineID:      "fake-box",
		MachineCreated: "2026-11-30T10:00:00Z",
		Destroyed:      true,
	}); err != nil {
		t.Fatal(err)
	}
	m.SetState(client.MachineMissing)
	var sawNotice bool
	obs := FuncObserver{OnStep: func(s Step) {
		if s.ID == "host.rm.already_destroyed" {
			sawNotice = true
		}
	}}
	res, err = eng.RemoveHost(ctx, RemoveHostRequest{Host: "box", Destroy: true, Confirm: "box"}, obs)
	if err != nil || !res.AlreadyGone || res.Destroyed || !sawNotice {
		t.Fatalf("already-gone destroy = (%+v, %v), sawNotice=%v", res, err, sawNotice)
	}
	assertHostRmSchema(t, res)
}

func TestEngineRemoveHostPurgeAndPurgeDestroy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tr := &clienttest.Transport{
		Features: []string{api.FeaturePurge},
		Answers: map[string]any{
			api.OpHostPurge: api.PurgeResult{
				RemovedSessions: []string{"s1"},
				Removed:         []string{"~/.local/share/" + brand.Name},
				LoginFiles:      []string{"~/.claude/.credentials.json"},
			},
		},
	}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	eng, st := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})

	h := client.Host{
		Name:    "lab",
		Trusted: false,
		Secrets: []string{"LAB_KEY"},
		Machine: &client.Machine{Provider: "fake", ID: "fake-lab"},
	}
	if err := st.SaveHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRootSteps(client.RootStepRecord{
		Host:       "lab",
		User:       "dev",
		Steps:      []string{"kvm-group"},
		UndoScript: "#!/bin/sh\necho undo\n",
	}); err != nil {
		t.Fatal(err)
	}

	// Untrusted --root-step run with input off fails with KindRefused (exit 5) and keeps host.
	_, err := eng.RemoveHost(ctx, RemoveHostRequest{
		Host:     "lab",
		Purge:    true,
		Confirm:  "lab",
		RootStep: "run",
	}, nil)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != "root_step_refused" || ee.ExitCode() != 5 {
		t.Fatalf("untrusted --root-step run err = %v, want root_step_refused (exit 5)", err)
	}
	if _, err := st.FindHost("lab"); err != nil {
		t.Fatal("failed purge forgot lab")
	}

	// Retry with --root-step print into explicit ScriptDir and --destroy completes purge+destroy.
	scriptDir := t.TempDir()
	res, err := eng.RemoveHost(ctx, RemoveHostRequest{
		Host:      "lab",
		Purge:     true,
		Destroy:   true,
		Confirm:   "lab",
		RootStep:  "print",
		ScriptDir: scriptDir,
	}, nil)
	if err != nil {
		t.Fatalf("purge+destroy retry: %v", err)
	}
	if res.Action != "purged_and_destroyed" || !res.Purged || !res.Destroyed || !res.Forgot {
		t.Fatalf("purge+destroy result = %+v", res)
	}
	if res.RootStep != "print" || filepath.Dir(res.RootStepScript) != scriptDir {
		t.Fatalf("root step script = (%q, %q), want print in %q", res.RootStep, res.RootStepScript, scriptDir)
	}
	if !slices.Equal(res.LoginFiles, []string{"~/.claude/.credentials.json"}) || res.DeletedLogins {
		t.Fatalf("logins = (%v, deleted=%v), want kept with input off", res.LoginFiles, res.DeletedLogins)
	}
	if !slices.Equal(res.RotateSecrets, []string{"LAB_KEY"}) {
		t.Fatalf("RotateSecrets = %v, want [LAB_KEY]", res.RotateSecrets)
	}
	if _, err := st.FindHost("lab"); err == nil {
		t.Fatal("lab still saved after purge+destroy")
	}
	assertHostRmSchema(t, res)
}

func TestPurgeRootStepPromptKindsAndRetryHints(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	rs := client.RootStepRecord{Host: "box", Steps: []string{"kvm-group"}}
	script := "#!/bin/sh\necho undo\n"
	trusted := client.Host{Name: "box", Trusted: true}

	// Non-interactive choice prompt returns runnable NeedsAnswer Try.
	_, err := resolvePurgeRootStepMode(ctx, trusted, rs, script, "", false, false, NopObserver{})
	var na *NeedsAnswer
	if !errors.As(err, &na) || na.Question.Prompt.ID != PromptIDHostRmRootStep || na.Question.Prompt.AnswerKind != AnswerChoice {
		t.Fatalf("non-interactive root-step err = %v, want PromptIDHostRmRootStep (choice)", err)
	}
	if want := brand.Name + " host rm box --purge --root-step run"; na.Try.FormatCLI() != want {
		t.Fatalf("non-interactive root-step Try = %q, want %q", na.Try.FormatCLI(), want)
	}

	// Interactive yes/no prompt uses PromptIDHostRmRootStepRun (AnswerBool).
	var gotBool Question
	mode, err := resolvePurgeRootStepMode(ctx, trusted, rs, script, "", false, true, FuncObserver{
		OnAsk: func(_ context.Context, q Question) (Answer, error) {
			gotBool = q
			return Answer{Confirmed: false}, nil
		},
	})
	if err != nil || mode != "print" {
		t.Fatalf("interactive root-step = (%q, %v), want (print, nil)", mode, err)
	}
	if gotBool.Prompt.ID != PromptIDHostRmRootStepRun || gotBool.Prompt.AnswerKind != AnswerBool {
		t.Fatalf("interactive root-step prompt = %+v, want PromptIDHostRmRootStepRun (bool)", gotBool.Prompt)
	}

	// Untrusted interactive confirmation uses PromptIDHostRmRootStepConfirm (AnswerString).
	var gotConfirm Question
	err = runPurgeRootUndo(ctx, client.Host{Name: "lab"}, script, true, true, nil, FuncObserver{
		OnAsk: func(_ context.Context, q Question) (Answer, error) {
			gotConfirm = q
			return Answer{Confirmed: false}, nil
		},
	})
	if !IsCancelled(err) {
		t.Fatalf("untrusted interactive cancel err = %v, want cancelled", err)
	}
	if gotConfirm.Prompt.ID != PromptIDHostRmRootStepConfirm || gotConfirm.Prompt.AnswerKind != AnswerString || gotConfirm.Target != "lab" {
		t.Fatalf("untrusted confirm prompt = %+v, want PromptIDHostRmRootStepConfirm (string, target=lab)", gotConfirm)
	}
}
