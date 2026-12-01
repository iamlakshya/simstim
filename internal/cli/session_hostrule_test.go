package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/provider"
)

type multiFakeProvider struct {
	machines map[string]client.Lifecycle
}

func (multiFakeProvider) Name() string { return "multifake" }

func (multiFakeProvider) Create(_ context.Context, _ provider.Request) (client.Host, error) {
	return client.Host{}, nil
}

func (p multiFakeProvider) Open(h client.Host) (client.Lifecycle, error) {
	return p.machines[h.Name], nil
}

type unreachableFakeMachine struct {
	name string
}

func (m unreachableFakeMachine) Status(context.Context) (string, error) {
	return "", &client.UserError{
		Msg:  m.name + ": connection refused",
		Code: "host_unreachable",
		Kind: client.KindFailed,
	}
}

func (m unreachableFakeMachine) Start(context.Context) error   { return nil }
func (m unreachableFakeMachine) Stop(context.Context) error    { return nil }
func (m unreachableFakeMachine) Destroy(context.Context) error { return nil }
func (m unreachableFakeMachine) Transport(context.Context, bool) (client.Transport, error) {
	return nil, &client.UserError{
		Msg:  m.name + ": connection refused",
		Code: "host_unreachable",
		Kind: client.KindFailed,
	}
}

func initTestGitRepo(t *testing.T, dir, origin string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		gctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(gctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
		}
	}
	runGit("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "init")
	if origin != "" {
		runGit("remote", "add", "origin", origin)
	}
}

func setupMultiFakeHosts(t *testing.T, hosts []client.Host, machines map[string]client.Lifecycle) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv(client.DefaultHostEnv(), "")

	p := multiFakeProvider{machines: machines}
	old := providers
	providers = append(slices.Clone(providers), p)
	client.RegisterProvider(p.Name(), p.Open)
	t.Cleanup(func() { providers = old })

	if err := client.SaveHosts(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}
}

func TestNewHostRulesEndToEnd(t *testing.T) {
	feats := []string{"secrets", api.FeaturePolicy}
	trMac1 := &clienttest.Transport{NewID: "mac23456", Features: feats}
	trMac2 := &clienttest.Transport{
		NewID:    "mcb23456",
		Features: feats,
		Answers:  map[string]any{},
	}
	trNuc := &clienttest.Transport{
		NewID:    "nuc23456",
		Features: feats,
		Answers:  map[string]any{},
	}

	var mu sync.Mutex
	var gotMac1, gotMac2, gotNuc api.NewArgs
	trMac1.OnNew = func(a api.NewArgs) { mu.Lock(); gotMac1 = a; mu.Unlock() }
	trMac2.OnNew = func(a api.NewArgs) { mu.Lock(); gotMac2 = a; mu.Unlock() }
	trNuc.OnNew = func(a api.NewArgs) { mu.Lock(); gotNuc = a; mu.Unlock() }

	hosts := []client.Host{
		{
			Name:      "mac1",
			WallFloor: api.LevelNone,
			Trusted:   true,
			Labels:    map[string]string{"location": "annex", "tier": "shared"},
			Machine:   &client.Machine{Provider: "multifake", ID: "id-mac1"},
		},
		{
			Name:      "mac2",
			WallFloor: api.LevelNone,
			Trusted:   true,
			Labels:    map[string]string{"location": "annex", "tier": "shared"},
			Machine:   &client.Machine{Provider: "multifake", ID: "id-mac2"},
		},
		{
			Name:      "nuc",
			WallFloor: api.LevelNone,
			Trusted:   true,
			Labels:    map[string]string{"location": "home"},
			Machine:   &client.Machine{Provider: "multifake", ID: "id-nuc"},
		},
	}
	machines := map[string]client.Lifecycle{
		"mac1": clienttest.NewMachine(client.MachineRunning, trMac1),
		"mac2": clienttest.NewMachine(client.MachineRunning, trMac2),
		"nuc":  clienttest.NewMachine(client.MachineRunning, trNuc),
	}
	setupMultiFakeHosts(t, hosts, machines)

	secretMarker := filepath.Join(t.TempDir(), "secret-ran")
	cfg := `
[repos."github.com/acme/*"]
sandbox.host = ["mac1", "mac2"]
sandbox.secrets = ["ACME_GITHUB_TOKEN"]

[repos."github.com/acme/infra"]
sandbox.host = "mac2"

[repos."github.com/personal/web"]
sandbox.host = "nuc"

[profiles.review]
sandbox.host = "nuc"

[secrets.ACME_GITHUB_TOKEN]
run = "touch '` + secretMarker + `' && printf acme-tok-val"
hosts = ["github.com", "api.github.com"]
on_hosts = ["mac1", "mac2"]
`
	if err := os.WriteFile(filepath.Join(client.ConfigDir(), "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	ws := t.TempDir()
	apiRepo := filepath.Join(ws, "api")
	infraRepo := filepath.Join(ws, "infra")
	webRepo := filepath.Join(ws, "web")
	initTestGitRepo(t, apiRepo, "git@github.com:acme/api.git")
	initTestGitRepo(t, infraRepo, "https://github.com/acme/infra.git")
	initTestGitRepo(t, webRepo, "git@github.com:personal/web.git")

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. In github.com/acme/api, new without a host picks mac1 from the /* rule
	//    and prints "mac1, from the rule for github.com/acme/*."
	if err := os.Chdir(apiRepo); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := runApart(t, "new", "--wall", "none", "--downgrade", "--detach")
	if err != nil || out != "" {
		t.Fatalf("new in acme/api: err=%v out=%q errOut=%q", err, out, errOut)
	}
	if !strings.Contains(errOut, "mac1, from the rule for github.com/acme/*.") {
		t.Errorf("errOut lacks rule attribution:\n%s", errOut)
	}
	if !strings.Contains(errOut, "Started mac1/mac23456") {
		t.Errorf("errOut lacks mac1 start:\n%s", errOut)
	}
	mu.Lock()
	if gotMac1.PlacedBy != "rule" || gotMac1.PlaceReason != "from the rule for github.com/acme/*" {
		t.Errorf("mac1 placement = (%q, %q)", gotMac1.PlacedBy, gotMac1.PlaceReason)
	}
	mu.Unlock()

	// 2. When mac1 has no room, new falls through to mac2 and says why it passed over mac1.
	trMac1.Fail(api.OpNew, &proto.Error{Code: "no_room", Message: "not enough memory"})
	out, errOut, err = runApart(t, "new", "--wall", "none", "--downgrade", "--detach")
	if err != nil || out != "" {
		t.Fatalf("new failover to mac2: err=%v out=%q errOut=%q", err, out, errOut)
	}
	if !strings.Contains(errOut, "mac1 has no room, so mac2.") {
		t.Errorf("errOut lacks pass-over notice:\n%s", errOut)
	}
	if !strings.Contains(errOut, "mac2, from the rule for github.com/acme/*.") {
		t.Errorf("errOut lacks rule attribution on mac2:\n%s", errOut)
	}
	if !strings.Contains(errOut, "Started mac2/mcb23456") {
		t.Errorf("errOut lacks mac2 start:\n%s", errOut)
	}
	// 2b. --count 2 also fails over from mac1 (no_room) to mac2 without emitting
	//     premature mac1 attribution.
	out, errOut, err = runApart(t, "new", "--count", "2", "--name", "batch", "--wall", "none", "--downgrade")
	if err != nil || out != "" {
		t.Fatalf("new --count 2 failover to mac2: err=%v out=%q errOut=%q", err, out, errOut)
	}
	if !strings.Contains(errOut, "mac1 has no room, so mac2.") || !strings.Contains(errOut, "mac2, from the rule for github.com/acme/*.") {
		t.Errorf("count failover attribution mismatch:\n%s", errOut)
	}
	if strings.Contains(errOut, "mac1, from the rule") {
		t.Errorf("premature mac1 attribution on count failover:\n%s", errOut)
	}
	if strings.Count(errOut, "Started mac2/") != 2 {
		t.Errorf("expected 2 started sessions on mac2:\n%s", errOut)
	}
	trMac1.Fail(api.OpNew, nil)

	// 3. Explicit host `new nuc` always wins over the rule in acme/api.
	out, errOut, err = runApart(t, "new", "nuc", "--wall", "none", "--downgrade", "--detach")
	if err != nil || out != "" {
		t.Fatalf("new nuc: err=%v out=%q errOut=%q", err, out, errOut)
	}
	if strings.Contains(errOut, "from the rule") {
		t.Errorf("explicit host must not print rule attribution:\n%s", errOut)
	}
	if !strings.Contains(errOut, "Started nuc/nuc23456") {
		t.Errorf("errOut lacks nuc start:\n%s", errOut)
	}

	// 4. Explicit `new nuc --seed .` in acme/api stops with secret_not_here (exit 5)
	//    BEFORE running ACME_GITHUB_TOKEN's command.
	_ = os.Remove(secretMarker)
	got, code := lineErr(t, "new", "nuc", "--seed", ".", "--wall", "none", "--downgrade", "--detach")
	if code != 5 {
		t.Fatalf("new nuc --seed . exit code = %d, want 5\n%s", code, got)
	}
	if !strings.Contains(got, "ACME_GITHUB_TOKEN may go only to mac1 and mac2") ||
		!strings.Contains(got, brand.Name+" new mac1, or start without it: --set sandbox.secrets=!ACME_GITHUB_TOKEN") {
		t.Errorf("secret_not_here message/hint mismatch:\n%s", got)
	}
	if _, statErr := os.Stat(secretMarker); statErr == nil {
		t.Fatal("secret command ran even though on_hosts refused nuc")
	}

	// 5. Following the Try hint (--set sandbox.secrets=!ACME_GITHUB_TOKEN) starts on nuc
	//    for an acme/api repo without running the secret command.
	trNuc.Answers[api.OpRepoInfo] = api.RepoInfo{Origin: "git@github.com:acme/api.git"}
	out, errOut, err = runApart(t, "new", "nuc", "--set", "sandbox.secrets=!ACME_GITHUB_TOKEN", "--wall", "none", "--downgrade", "--detach")
	if err != nil || out != "" {
		t.Fatalf("new nuc without secret: err=%v out=%q errOut=%q", err, out, errOut)
	}
	if !strings.Contains(errOut, "Started nuc/nuc23456") {
		t.Errorf("expected nuc start:\n%s", errOut)
	}
	if _, statErr := os.Stat(secretMarker); statErr == nil {
		t.Fatal("secret command ran despite --set sandbox.secrets=!ACME_GITHUB_TOKEN")
	}
	delete(trNuc.Answers, api.OpRepoInfo)

	// 6. Exact repo section [repos."github.com/acme/infra"] picks mac2 over /*,
	//    AND still inherits ACME_GITHUB_TOKEN from /* (lists add up).
	if err := os.Chdir(infraRepo); err != nil {
		t.Fatal(err)
	}
	trMac2.Answers[api.OpRepoInfo] = api.RepoInfo{Origin: "https://github.com/acme/infra.git"}
	_ = os.Remove(secretMarker)
	out, errOut, err = runApart(t, "new", "--wall", "none", "--downgrade", "--detach")
	if err != nil || out != "" {
		t.Fatalf("new in acme/infra: err=%v out=%q errOut=%q", err, out, errOut)
	}
	if !strings.Contains(errOut, "mac2, from the rule for github.com/acme/infra.") {
		t.Errorf("infra rule attribution mismatch:\n%s", errOut)
	}
	if _, statErr := os.Stat(secretMarker); statErr != nil {
		t.Fatal("expected ACME_GITHUB_TOKEN from github.com/acme/* to be fetched for acme/infra")
	}
	mu.Lock()
	if string(gotMac2.Secrets["ACME_GITHUB_TOKEN"]) != "acme-tok-val" {
		t.Errorf("mac2 did not receive inherited ACME_GITHUB_TOKEN: %v", gotMac2.Secrets)
	}
	mu.Unlock()
	delete(trMac2.Answers, api.OpRepoInfo)

	// 7. --profile review wins over both repo rules and picks nuc.
	out, errOut, err = runApart(t, "new", "--profile", "review", "--wall", "none", "--downgrade", "--detach")
	if err != nil || out != "" {
		t.Fatalf("new --profile review: err=%v out=%q errOut=%q", err, out, errOut)
	}
	if !strings.Contains(errOut, "nuc, from profile review.") || !strings.Contains(errOut, "Started nuc/nuc23456") {
		t.Errorf("profile review output mismatch:\n%s", errOut)
	}
	mu.Lock()
	if gotNuc.PlacedBy != "rule" || gotNuc.PlaceReason != "from profile review" {
		t.Errorf("nuc placement = (%q, %q)", gotNuc.PlacedBy, gotNuc.PlaceReason)
	}
	mu.Unlock()

	// 8. --seed ../web inside acme/api applies web's rule (nuc), not cwd's rule (mac1).
	if err := os.Chdir(apiRepo); err != nil {
		t.Fatal(err)
	}
	rawSettings, err := client.LoadSettingsRawStrict()
	if err != nil {
		t.Fatal(err)
	}
	resSeed, err := resolveNewHostTarget(Root(), "", newOpts{resources: sessionResourceOpts{seedDirs: []string{"../web"}}}, rawSettings)
	if err != nil {
		t.Fatalf("resolveNewHostTarget(--seed ../web): %v", err)
	}
	if resSeed.Host.Name != "nuc" || resSeed.Source != "rule" || resSeed.Reason != "from the rule for github.com/personal/web" {
		t.Errorf("--seed ../web resolved %+v, want nuc from github.com/personal/web", resSeed)
	}

	// 9. When all hosts in the rule list fail (mac1 away, mac2 no_room), exit 1 (no_host)
	//    listing both reasons and suggesting nuc.
	machines["mac1"] = unreachableFakeMachine{name: "mac1"}
	trMac2.Fail(api.OpNew, &proto.Error{Code: "no_room", Message: "not enough memory"})
	got, code = lineErr(t, "new", "--wall", "none", "--downgrade", "--detach")
	if code != 1 {
		t.Fatalf("all rule hosts failed: exit %d, want 1\n%s", code, got)
	}
	if !strings.Contains(got, "no host in the rule for github.com/acme/* can take this session: mac1 is away and mac2 has no room") ||
		!strings.Contains(got, brand.Name+" new nuc (picks a host yourself)") {
		t.Errorf("no_host error mismatch:\n%s", got)
	}
}

func TestNewHostRuleSeedBeatsCwdOnRealHost(t *testing.T) {
	th := newTestHost(t) // saves real hosttest host "box"
	t.Setenv(client.DefaultHostEnv(), "")
	if err := client.SaveHost(context.Background(), client.Host{Name: "mac1", SSH: "dev@mac1"}); err != nil {
		t.Fatal(err)
	}
	cfg := `
[repos."github.com/acme/*"]
sandbox.host = "mac1"

[repos."github.com/personal/web"]
sandbox.host = "box"
`
	if err := os.WriteFile(filepath.Join(client.ConfigDir(), "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	apiRepo := filepath.Join(ws, "api")
	webRepo := filepath.Join(ws, "web")
	initTestGitRepo(t, apiRepo, "git@github.com:acme/api.git")
	initTestGitRepo(t, webRepo, "git@github.com:personal/web.git")

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(apiRepo); err != nil {
		t.Fatal(err)
	}

	out, errOut, err := runApart(t, "new", "--seed", "../web", "--wall", "none", "--downgrade", "--detach", "--", "sleep", "60")
	if err != nil || out != "" {
		t.Fatalf("new --seed ../web: err=%v out=%q errOut=%q", err, out, errOut)
	}
	if !strings.Contains(errOut, "box, from the rule for github.com/personal/web.") || !strings.Contains(errOut, "Started box/") {
		t.Errorf("unexpected output:\n%s", errOut)
	}
	_ = th
}

func TestRunAgentMultiHostRuleReusesCandidateSession(t *testing.T) {
	feats := []string{"secrets", api.FeaturePolicy}
	trMac1 := &clienttest.Transport{NewID: "m1abcdef", Features: feats}
	trMac2 := &clienttest.Transport{
		NewID:    "m2abcdef",
		Features: feats,
		Sessions: []client.Session{{
			ID: "m2abcdef", Name: "api", Agent: "shell", State: api.StateIdle, Alive: true,
		}},
	}
	hosts := []client.Host{
		{Name: "mac1", WallFloor: api.LevelNone, Trusted: true, Machine: &client.Machine{Provider: "multifake", ID: "id-mac1"}},
		{Name: "mac2", WallFloor: api.LevelNone, Trusted: true, Machine: &client.Machine{Provider: "multifake", ID: "id-mac2"}},
	}
	machines := map[string]client.Lifecycle{
		"mac1": unreachableFakeMachine{name: "mac1"},
		"mac2": clienttest.NewMachine(client.MachineRunning, trMac2),
	}
	setupMultiFakeHosts(t, hosts, machines)

	cfg := `
[repos."github.com/acme/*"]
sandbox.host = ["mac1", "mac2"]
`
	if err := os.WriteFile(filepath.Join(client.ConfigDir(), "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	repoDir := filepath.Join(t.TempDir(), "api")
	initTestGitRepo(t, repoDir, "git@github.com:acme/api.git")
	t.Chdir(repoDir)

	laptopDir := client.CanonicalFolder(repoDir)
	if err := client.RememberFolderSession(client.FolderSession{
		Folder:    laptopDir,
		Agent:     "shell",
		Host:      "mac2",
		SessionID: "m2abcdef",
		Name:      "api",
	}); err != nil {
		t.Fatal(err)
	}

	cmd := Root()
	cmd.SetContext(withApp(context.Background(), defaultApp()))
	res, err := resolveAgentTargetRes(cmd, "shell", "")
	if err != nil {
		t.Fatalf("resolveAgentTargetRes: %v", err)
	}
	if res.Host.Name != "mac1" || len(res.Candidates) != 2 || res.Candidates[1].Name != "mac2" {
		t.Fatalf("resolved = %+v, want [mac1, mac2]", res)
	}

	shellAgent, ok := agents.Find("shell")
	if !ok {
		t.Fatal("shell agent not found")
	}

	// Even when mac1 is unreachable, run reuses the remembered session on mac2.
	target, sess, reused, hasExisting, err := resolveOrReuseAgentSession(
		cmd, shellAgent, agentRunOpts{}, client.DefaultSettings(), client.Settings{}, res.Host, res.Candidates, false, laptopDir, "", "", nil,
	)
	if err != nil {
		t.Fatalf("resolveOrReuseAgentSession (mac1 away): %v", err)
	}
	if !reused || !hasExisting || target.Name != "mac2" || sess == nil || sess.ID != "m2abcdef" {
		t.Fatalf("got (target=%q, sess=%+v, reused=%v, hasExisting=%v), want mac2/m2abcdef reused", target.Name, sess, reused, hasExisting)
	}

	// When mac1 comes back online, run still reuses the live session on mac2
	// instead of abandoning it and creating a duplicate on mac1.
	machines["mac1"] = clienttest.NewMachine(client.MachineRunning, trMac1)
	target, sess, reused, hasExisting, err = resolveOrReuseAgentSession(
		cmd, shellAgent, agentRunOpts{}, client.DefaultSettings(), client.Settings{}, res.Host, res.Candidates, false, laptopDir, "", "", nil,
	)
	if err != nil {
		t.Fatalf("resolveOrReuseAgentSession (mac1 back): %v", err)
	}
	if !reused || !hasExisting || target.Name != "mac2" || sess == nil || sess.ID != "m2abcdef" {
		t.Fatalf("got (target=%q, sess=%+v, reused=%v, hasExisting=%v), want mac2/m2abcdef reused", target.Name, sess, reused, hasExisting)
	}
}
