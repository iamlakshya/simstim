package engine

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestApplyMergedPolicyToNewArgsOverwritesPrePopulatedFields(t *testing.T) {
	t.Parallel()
	lanTrue, lanFalse := true, false
	a := client.NewArgs{
		Preset:         "open",
		NetworkUnknown: "allow",
		NetworkLAN:     &lanTrue,
		Image:          "stale/image:old",
		Classifier:     &api.ClassifierConfig{Judge: api.ClassifierJudgeModel, Model: "old"},
	}
	lp := &preparedLayers{
		policy: &api.Policy{
			Sandbox: api.LayerSandbox{
				Preset: "locked",
				Image:  "fresh/image:v2",
			},
			Network: api.LayerNetwork{
				Unknown: "deny",
				LAN:     &lanFalse,
			},
			Classifier: api.LayerClassifier{
				Judge:   api.ClassifierJudgeCommand,
				Command: "echo allow",
			},
		},
	}
	applyMergedPolicyToNewArgs(&a, lp)
	if a.Preset != "locked" || a.NetworkUnknown != "deny" || a.NetworkLAN == nil || *a.NetworkLAN {
		t.Fatalf("merged policy did not overwrite stale NewArgs fields: %+v", a)
	}
	if a.Image != "fresh/image:v2" || a.Classifier == nil || a.Classifier.Judge != api.ClassifierJudgeCommand {
		t.Fatalf("merged image/classifier did not overwrite stale NewArgs: %+v", a)
	}
}

func TestReconcileSessionLayersExcludesProfileSSHKeysAndHonoursPreFetched(t *testing.T) {
	t.Parallel()
	eng, _ := newIsolatedEngine(t)
	h := client.Host{Name: "box", Trusted: true, WallFloor: api.LevelProcess}
	settings := client.Settings{
		Secrets: map[string]any{
			"KEY": map[string]any{"run": "echo key", "kind": "ssh-key"},
			"API": "echo api",
			"CLS": "echo cls",
		},
		Profiles: map[string]client.PolicyLayer{
			"nosh": {
				Sandbox: client.PolicySandbox{
					SSHKeys: []string{"!KEY"},
					Secrets: []string{"API"},
				},
			},
			"cls": {
				Network: client.PolicyNetwork{Unknown: "classify"},
				Classifier: &client.ClassifierSettings{
					Judge:    api.ClassifierJudgeModel,
					Endpoint: "https://api.example.com/v1/chat/completions",
					Model:    "judge-1",
					Key:      "CLS",
				},
			},
		},
	}
	settings.Sandbox.SSHKeys = []string{"KEY"}

	// 1. Profile !KEY removes inherited global SSH key without re-fetching.
	fetchCalls := 0
	req := StartSessionRequest{
		Host:              h,
		Profile:           "nosh",
		PreFetchedSecrets: map[string]api.Secret{"API": api.Secret("ok"), "KEY": api.Secret("ssh-priv")},
	}
	lp, err := eng.prepareSessionLayers(h, settings, req, "", api.LevelProcess, nil)
	if err != nil {
		t.Fatalf("prepareSessionLayers(nosh): %v", err)
	}
	wallPlan := client.WallPlan{Level: api.LevelProcess, Floor: api.LevelProcess}
	if err := eng.reconcileSessionWallAndResources(context.Background(), nil, h, settings, req, &wallPlan, nil, lp); err != nil {
		t.Fatalf("reconcileSessionWallAndResources(nosh): %v", err)
	}
	sshKeys, values, _, err := eng.resolveSessionSecrets(context.Background(), settings, &h, nil, req, wallPlan.Level, lp, "", nil)
	if err != nil {
		t.Fatalf("resolveSessionSecrets(nosh): %v", err)
	}
	if len(sshKeys) != 0 {
		t.Fatalf("sshKeys = %v, want empty after profile !KEY exclusion", sshKeys)
	}
	if _, leaked := values["KEY"]; leaked {
		t.Fatalf("excluded SSH key remained in values map: %+v", values)
	}
	if _, kept := values["API"]; !kept {
		t.Fatalf("pre-fetched API secret lost: %+v", values)
	}

	// 2. When both PreFetchedSecrets and FetchSecrets are supplied and a layer adds
	// a missing classifier key, resolveSessionSecrets must fetch it.
	reqCls := StartSessionRequest{
		Host:              h,
		Profile:           "cls",
		PreFetchedSecrets: map[string]api.Secret{"API": api.Secret("ok")},
		FetchSecrets: func(context.Context, client.Host) (map[string]api.Secret, error) {
			fetchCalls++
			return map[string]api.Secret{"CLS": api.Secret("cls-val")}, nil
		},
	}
	lpCls, err := eng.prepareSessionLayers(h, settings, reqCls, "", api.LevelProcess, nil)
	if err != nil {
		t.Fatalf("prepareSessionLayers(cls): %v", err)
	}
	if err := eng.reconcileSessionWallAndResources(context.Background(), nil, h, settings, reqCls, &wallPlan, nil, lpCls); err != nil {
		t.Fatalf("reconcileSessionWallAndResources(cls): %v", err)
	}
	_, values2, _, err := eng.resolveSessionSecrets(context.Background(), settings, &h, nil, reqCls, wallPlan.Level, lpCls, "", nil)
	if err != nil {
		t.Fatalf("resolveSessionSecrets(cls): %v", err)
	}
	if fetchCalls != 1 || values2["CLS"] != api.Secret("cls-val") {
		t.Fatalf("classifier key not fetched: calls=%d values=%+v", fetchCalls, values2)
	}

	// 3. When lp is nil and inspecting config.toml fails with a non-ENOENT
	// filesystem error, resolveSessionSecretNames must fail closed instead of
	// silently retaining fallback settings, while explicit RawSettings bypasses disk.
	notDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatalf("write not-a-dir: %v", err)
	}
	badStore := client.NewStore(client.Roots{ConfigDir: notDir})
	badEng := New(Deps{Store: badStore})
	if _, _, err := badEng.resolveSessionSecretNames(settings, &h, StartSessionRequest{Host: h, Profile: "cls"}, api.LevelProcess, nil, ""); err == nil {
		t.Fatal("resolveSessionSecretNames silently ignored non-ENOENT config.toml stat error")
	}
	rawCopy := settings
	names, _, err := badEng.resolveSessionSecretNames(client.Settings{}, &h, StartSessionRequest{
		Host:        h,
		Profile:     "cls",
		RawSettings: &rawCopy,
	}, api.LevelProcess, nil, "")
	if err != nil {
		t.Fatalf("resolveSessionSecretNames(RawSettings): %v", err)
	}
	if !slices.Contains(names, "CLS") {
		t.Fatalf("resolveSessionSecretNames(RawSettings) = %v, want CLS", names)
	}
}

func TestPrepareSessionLayersRejectsInvalidAllowAndPropagatesRepoInfoErrors(t *testing.T) {
	t.Parallel()
	eng, _ := newIsolatedEngine(t)
	h := client.Host{Name: "box", Trusted: true, WallFloor: api.LevelProcess}

	// Invalid network.allow entry must fail instead of being ignored.
	var badSettings client.Settings
	badSettings.Network.Allow = []string{"*"}
	if _, err := eng.prepareSessionLayers(h, badSettings, StartSessionRequest{Host: h}, "", api.LevelProcess, nil); err == nil {
		t.Fatal("prepareSessionLayers accepted bare wildcard * in network.allow, want error")
	}

	// Operational repo.info failure propagates; not_a_repo returns empty origin cleanly.
	trFail := &clienttest.Transport{}
	trFail.Fail(api.OpRepoInfo, &proto.Error{Code: "git_op", Message: "git timed out"})
	engFail, _ := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: clienttest.NewMachine(client.MachineRunning, trFail)})
	mh := client.Host{Name: "box", Trusted: true, WallFloor: api.LevelProcess, Machine: &client.Machine{Provider: "fake", ID: "fake-1"}}
	connFail, err := client.Dial(engFail.clientCtx(context.Background()), mh, false)
	if err != nil {
		t.Fatalf("Dial(fail): %v", err)
	}
	defer connFail.Close()

	repoSettings := client.Settings{
		Repos: map[string]client.PolicyLayer{
			"github.com/acme/*": {Network: client.PolicyNetwork{Deny: []string{"evil.example"}}},
		},
	}
	if _, err := engFail.resolveSessionLayers(context.Background(), connFail, mh, repoSettings, StartSessionRequest{Host: mh, Dir: "/work/app"}, nil, api.LevelProcess, nil); err == nil {
		t.Fatal("resolveSessionLayers swallowed git_op repo.info error, want error")
	}

	trNotRepo := &clienttest.Transport{}
	trNotRepo.Fail(api.OpRepoInfo, &proto.Error{Code: "not_a_repo", Message: "not inside a git repository"})
	engNotRepo, _ := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: clienttest.NewMachine(client.MachineRunning, trNotRepo)})
	connNotRepo, err := client.Dial(engNotRepo.clientCtx(context.Background()), mh, false)
	if err != nil {
		t.Fatalf("Dial(not_a_repo): %v", err)
	}
	defer connNotRepo.Close()

	lp, err := engNotRepo.resolveSessionLayers(context.Background(), connNotRepo, mh, repoSettings, StartSessionRequest{Host: mh, Dir: "/tmp/plain"}, nil, api.LevelProcess, nil)
	if err != nil {
		t.Fatalf("resolveSessionLayers(not_a_repo) err = %v, want nil", err)
	}
	if lp.repoOrigin != "" || len(lp.repoSections) != 0 {
		t.Fatalf("not_a_repo matched repo layers: origin=%q sections=%v", lp.repoOrigin, lp.repoSections)
	}
}

func TestStartAgentFolderSessionResolvesLaptopRepoAndSessionMachineSecrets(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repoDir := t.TempDir()
	for _, args := range [][]string{
		{"init"},
		{"remote", "add", "origin", "https://github.com/acme/secret-repo.git"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	tr := &clienttest.Transport{Features: []string{"sandbox", api.FeatureMirror}}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	eng, _ := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m})
	ag, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude agent missing")
	}
	h := client.Host{
		Name:      "sess-box",
		Trusted:   true,
		WallFloor: api.LevelProcess,
		Machine:   &client.Machine{Provider: "fake", ID: "fake-1", Session: "app"},
	}
	settings := client.Settings{
		Repos: map[string]client.PolicyLayer{
			"github.com/acme/secret-repo": {
				Network: client.PolicyNetwork{Unknown: "deny", Deny: []string{"evil.example"}},
			},
		},
	}

	// Bad session name (looks like an immutable session ID) is rejected before dialing.
	if _, err := eng.StartAgentFolderSession(context.Background(), AgentFolderSessionRequest{
		Host:        h,
		Settings:    settings,
		Agent:       ag,
		LaptopDir:   repoDir,
		DefaultName: "abcd2345",
	}, nil); err == nil {
		t.Fatal("StartAgentFolderSession accepted ID-like session name abcd2345")
	}

	var gotArgs client.NewArgs
	res, err := eng.StartAgentFolderSession(context.Background(), AgentFolderSessionRequest{
		Host:        h,
		Settings:    settings,
		Agent:       ag,
		LaptopDir:   repoDir,
		DefaultName: "app",
		Hooks: &LocalHooks{
			PrepareMirror: func(context.Context, Observer, client.Host, client.Settings, agents.Agent, string) (*MirrorPlan, error) {
				return &MirrorPlan{
					Cwd: "~",
					PrepareArgs: func(a *client.NewArgs) {
						a.Secrets = map[string]api.Secret{"API_KEY": api.Secret("val")}
					},
					StartSession: func(_ context.Context, _ *client.Conn, _ client.Host, a client.NewArgs) (*client.Session, error) {
						gotArgs = a
						return &client.Session{ID: "ab123456", Name: a.Name, Agent: a.Agent}, nil
					},
				}, nil
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("StartAgentFolderSession: %v", err)
	}
	if res.ResolvedArgs.Repo != "github.com/acme/secret-repo" {
		t.Fatalf("Repo = %q, want github.com/acme/secret-repo", res.ResolvedArgs.Repo)
	}
	if !slices.Contains(gotArgs.RepoSections, "github.com/acme/secret-repo") || gotArgs.NetworkUnknown != "deny" {
		t.Fatalf("repo policy layer not applied: sections=%v unknown=%q", gotArgs.RepoSections, gotArgs.NetworkUnknown)
	}
	// Verify applySessionMachineSecrets runs for per-session machines when secrets are resolved.
	tr2 := &clienttest.Transport{Features: []string{"sandbox", api.FeatureMirror}}
	m2 := clienttest.NewMachine(client.MachineRunning, tr2)
	eng2, st2 := newIsolatedEngine(t, fakeEngineProvider{name: "fake", lc: m2})
	if err := os.MkdirAll(st2.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(st2.ConfigDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte("[secrets.ANTHROPIC_API_KEY]\nrun = \"printf tok\"\non_hosts = [\"sess-box\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := st2.LoadSettingsStrict()
	if err != nil {
		t.Fatal(err)
	}
	var gotArgs2 client.NewArgs
	_, err = eng2.StartAgentFolderSession(context.Background(), AgentFolderSessionRequest{
		Host:        h,
		Settings:    s2,
		Agent:       ag,
		LaptopDir:   t.TempDir(),
		DefaultName: "app",
		Hooks: &LocalHooks{
			PrepareMirror: func(context.Context, Observer, client.Host, client.Settings, agents.Agent, string) (*MirrorPlan, error) {
				return &MirrorPlan{
					Cwd: "~",
					StartSession: func(_ context.Context, _ *client.Conn, _ client.Host, a client.NewArgs) (*client.Session, error) {
						gotArgs2 = a
						return &client.Session{ID: "ab123457", Name: a.Name, Agent: a.Agent}, nil
					},
				}, nil
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("StartAgentFolderSession(session machine): %v", err)
	}
	if !slices.Contains(gotArgs2.ExposedSecrets, "ANTHROPIC_API_KEY") || len(gotArgs2.SecretBinds) != 0 {
		t.Fatalf("session machine secrets not converted to ExposedSecrets: exposed=%v binds=%+v", gotArgs2.ExposedSecrets, gotArgs2.SecretBinds)
	}
}

func TestStartOnCandidatesStopsOnExpiredDeadlineAndPreservesPartialResult(t *testing.T) {
	t.Parallel()
	eng, _ := newIsolatedEngine(t)
	cands := []client.Host{{Name: "a"}, {Name: "b"}, {Name: "c"}}
	meta := CandidateRuleMeta{Candidates: cands, Source: "rule", RuleLabel: "github.com/acme/*"}

	// Expired deadline must stop after the first candidate instead of passing over to b and c.
	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	var tried []string
	_, err := eng.startOnCandidates(expiredCtx, cands[0], meta, func(cand client.Host, _ []client.HostPassOver) (*StartSessionResult, bool, error) {
		tried = append(tried, cand.Name)
		return nil, false, context.DeadlineExceeded
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired deadline err = %v, want context.DeadlineExceeded", err)
	}
	if !slices.Equal(tried, []string{"a"}) {
		t.Fatalf("tried = %v, want only [a] when ctx already expired", tried)
	}

	// Non-pass-over error must preserve partial *StartSessionResult.
	wantRes := &StartSessionResult{Host: cands[0], SetupAnswered: true}
	nonPassErr := &client.UserError{Msg: "locked", Hint: "fix", Code: "policy_locked", Kind: client.KindRefused}
	gotRes, err := eng.startOnCandidates(context.Background(), cands[0], meta, func(client.Host, []client.HostPassOver) (*StartSessionResult, bool, error) {
		return wantRes, false, nonPassErr
	})
	if !errors.Is(err, nonPassErr) || gotRes != wantRes {
		t.Fatalf("non-pass-over result = (%+v, %v), want (%+v, %v)", gotRes, err, wantRes, nonPassErr)
	}
}
