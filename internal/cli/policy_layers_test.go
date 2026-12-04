package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func initTempGitRepo(t *testing.T, originURL string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q", "-b", "main")
	runGit("config", "user.email", "test@example.invalid")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "init")
	if originURL != "" {
		runGit("remote", "add", "origin", originURL)
	}
	return dir
}

func TestPolicyRepoDotAllowDryRunDeterministicIDAndRm(t *testing.T) {
	hosttest.New(t)
	repo := initTempGitRepo(t, "git@github.com:acme/api.git")
	t.Chdir(repo)

	// --dry-run checks and reports without creating or editing config.toml.
	out, errOut, code := mainRun(t, "policy", "allow", "api.example.com", "--repo", ".", "--dry-run")
	if code != 0 || out != "" || !strings.Contains(errOut, "Would allow api.example.com") || !strings.Contains(errOut, "in repo:github.com/acme/api") || !strings.Contains(errOut, "No files written") {
		t.Fatalf("dry-run: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(client.SettingsPath()); !os.IsNotExist(err) {
		t.Fatalf("dry-run unexpectedly created config.toml: err=%v", err)
	}

	// Real write adds [repos."github.com/acme/api"].network.allow and pushes to matching sandboxes.
	out, errOut, code = mainRun(t, "policy", "allow", "api.example.com", "--repo", ".")
	if code != 0 || out != "" {
		t.Fatalf("allow --repo .: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "Allowed api.example.com") || !strings.Contains(errOut, "repo:github.com/acme/api") {
		t.Errorf("allow --repo . missing confirmation: %q", errOut)
	}
	rawCfg, err := os.ReadFile(client.SettingsPath())
	if err != nil {
		t.Fatalf("read config.toml: %v", err)
	}
	if !strings.Contains(string(rawCfg), "github.com/acme/api") || !strings.Contains(string(rawCfg), "api.example.com") {
		t.Fatalf("config.toml missing expected repo allow:\n%s", rawCfg)
	}

	// Two reads yield the exact same deterministic rule ID.
	readRuleID := func() string {
		jout, jerr, jcode := mainRun(t, "policy", "ls", "--repo", ".", "--json")
		if jcode != 0 || jerr != "" {
			t.Fatalf("policy ls --repo . --json: code=%d stdout=%q stderr=%q", jcode, jout, jerr)
		}
		var snap api.PolicySnapshot
		if err := json.Unmarshal([]byte(jout), &snap); err != nil {
			t.Fatalf("unmarshal policy ls: %v\n%s", err, jout)
		}
		for _, r := range snap.Rules {
			if r.Target == "api.example.com" && r.Layer == "repo:github.com/acme/api" {
				return r.ID
			}
		}
		t.Fatalf("api.example.com not found in policy ls rules: %+v", snap.Rules)
		return ""
	}
	id1 := readRuleID()
	id2 := readRuleID()
	if id1 == "" || id1 != id2 || !strings.HasPrefix(id1, "g") || len(id1) != 7 {
		t.Fatalf("deterministic IDs mismatch: id1=%q id2=%q", id1, id2)
	}

	// Removing by deterministic ID removes it from config.toml.
	out, errOut, code = mainRun(t, "policy", "rm", id1, "--repo", ".")
	if code != 0 || out != "" || !strings.Contains(errOut, "Removed ") {
		t.Fatalf("policy rm %s --repo .: code=%d stdout=%q stderr=%q", id1, code, out, errOut)
	}
	jout, _, jcode := mainRun(t, "policy", "ls", "--repo", ".", "--json")
	if jcode != 0 {
		t.Fatalf("policy ls after rm failed: %d", jcode)
	}
	if strings.Contains(jout, "api.example.com") {
		t.Fatalf("api.example.com still present after policy rm:\n%s", jout)
	}
}

func TestPolicyCheckNamesRuleAndLayerTable(t *testing.T) {
	hosttest.New(t)
	writeConfigFiles(t, `
[sandbox]
preset = "balanced"

[network]
allow = ["all.example.com", "contested.example.com"]
deny = ["blocked-all.example.com"]
unknown = "deny"

[lock]
network.deny = ["locked.example.com"]

[repos."github.com/acme/*".network]
allow = ["org.acme.example"]

[repos."github.com/acme/api".sandbox]
preset = "open"

[repos."github.com/acme/api".network]
allow = ["api.acme.example"]
deny = ["contested.example.com"]

[profiles.strict.sandbox]
preset = "locked"

[profiles.strict.network]
allow = ["profile-only.example.com"]
`, `
[[host]]
name = "box"
ssh = "dev@box"
wall_floor = "process"
trusted = true
[host.network]
allow = ["host-only.example.com"]
`)

	cases := []struct {
		name       string
		args       []string
		wantAction string
		wantLayer  string
		wantRule   string
	}{
		{
			name:       "lock wins",
			args:       []string{"policy", "check", "locked.example.com", "--host", "box", "--repo", "github.com/acme/api", "--profile", "strict"},
			wantAction: "deny",
			wantLayer:  "lock:all",
			wantRule:   "locked.example.com",
		},
		{
			name:       "deny wins over all-layer allow",
			args:       []string{"policy", "check", "contested.example.com", "--host", "box", "--repo", "github.com/acme/api", "--profile", "strict"},
			wantAction: "deny",
			wantLayer:  "repo:github.com/acme/api",
			wantRule:   "contested.example.com",
		},
		{
			name:       "profile overrides repo preset (strict locked beats repo open)",
			args:       []string{"policy", "check", "pypi.org", "--host", "box", "--repo", "github.com/acme/api", "--profile", "strict"},
			wantAction: "deny",
			wantLayer:  "all",
			wantRule:   "unknown:deny",
		},
		{
			name:       "without strict profile repo open allows public host",
			args:       []string{"policy", "check", "random.example.net", "--host", "box", "--repo", "github.com/acme/api"},
			wantAction: "allow",
			wantLayer:  "built-in:preset:open (repo:github.com/acme/api)",
			wantRule:   "preset:open",
		},
		{
			name:       "host allow matches host layer",
			args:       []string{"policy", "check", "host-only.example.com", "--host", "box", "--profile", "strict"},
			wantAction: "allow",
			wantLayer:  "host:box",
			wantRule:   "host-only.example.com",
		},
		{
			name:       "wildcard repo allow matches org layer",
			args:       []string{"policy", "check", "org.acme.example", "--host", "box", "--repo", "github.com/acme/api", "--profile", "strict"},
			wantAction: "allow",
			wantLayer:  "repo:github.com/acme/*",
			wantRule:   "org.acme.example",
		},
		{
			name:       "profile allow matches profile layer",
			args:       []string{"policy", "check", "profile-only.example.com", "--host", "box", "--repo", "github.com/acme/api", "--profile", "strict"},
			wantAction: "allow",
			wantLayer:  "profile:strict",
			wantRule:   "profile-only.example.com",
		},
		{
			name:       "all deny matches all layer",
			args:       []string{"policy", "check", "blocked-all.example.com", "--all"},
			wantAction: "deny",
			wantLayer:  "all",
			wantRule:   "blocked-all.example.com",
		},
		{
			name:       "unknown host under balanced falls through to unknown action",
			args:       []string{"policy", "check", "unknown.example.org", "--all"},
			wantAction: "deny",
			wantLayer:  "all",
			wantRule:   "unknown:deny",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jout, jerr, code := mainRun(t, append(tc.args, "--json")...)
			if code != 0 || jerr != "" {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, jout, jerr)
			}
			var dec grant.Decision
			if err := json.Unmarshal([]byte(jout), &dec); err != nil {
				t.Fatalf("unmarshal: %v\n%s", err, jout)
			}
			if dec.Action != tc.wantAction || dec.Layer != tc.wantLayer || dec.Rule != tc.wantRule {
				t.Fatalf("got {action=%q layer=%q rule=%q}, want {action=%q layer=%q rule=%q}",
					dec.Action, dec.Layer, dec.Rule, tc.wantAction, tc.wantLayer, tc.wantRule)
			}
		})
	}
}

func TestPolicyLayerFlagsOnceForAndHelpPolicy(t *testing.T) {
	hosttest.New(t)

	// --for and --once on file layers are usage errors (exit 2).
	for _, args := range [][]string{
		{"policy", "allow", "api.example.com", "--for", "1h", "--all"},
		{"policy", "allow", "api.example.com", "--once", "--all"},
		{"policy", "allow", "api.example.com", "--once", "--profile", "dev"},
		{"policy", "allow", "api.example.com", "--once", "--for", "1h", "--in", "box/s"},
		{"policy", "allow", "api.example.com", "--all", "--host", "box"},
	} {
		_, errOut, code := mainRun(t, args...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2 (stderr=%q)", args, code, errOut)
		}
	}

	// Missing layer fails with layer_missing (exit 4).
	_, errOut, code := mainRun(t, "policy", "allow", "api.example.com")
	if code != 4 || !strings.Contains(errOut, "say where the rule goes") {
		t.Fatalf("missing layer: code=%d stderr=%q, want 4", code, errOut)
	}

	// help policy prints the six layers and examples.
	out := helpOutput(t, "help", "policy")
	for _, want := range []string{"Layers (broadest first):", "1. built-in", "6. session", "Examples:", "policy allow"} {
		if !strings.Contains(out, want) {
			t.Errorf("help policy missing %q:\n%s", want, out)
		}
	}
}

func TestPolicyRFC1918HostTrustGate(t *testing.T) {
	lanTarget := netip.AddrFrom4([4]byte{192, 168, 1, 10}).String() + ":5432"
	walled := client.Session{
		ID: "abcdefgh", Name: "auth-fix", Agent: "claude", Cwd: "/work/app",
		State: api.StateWorking, Alive: true,
		Wall: &api.WallInfo{Level: "process", Driver: "process"},
	}

	t.Run("untrusted host refuses RFC 1918 grant", func(t *testing.T) {
		_, tr := withFake(t, []client.Session{walled})
		tr.Features = append(tr.Features, "policy")
		if err := saveHost(t.Context(), client.Host{Name: "box", Trusted: false, Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := mainRun(t, "policy", "allow", lanTarget, "--in", "box/auth-fix")
		if code != 5 || !strings.Contains(errOut, "private LAN address") {
			t.Fatalf("untrusted RFC1918 --in: code=%d stderr=%q, want exit 5", code, errOut)
		}
		_, errOut, code = mainRun(t, "policy", "allow", lanTarget, "--host", "box")
		if code != 5 {
			t.Fatalf("untrusted RFC1918 --host: code=%d stderr=%q, want exit 5", code, errOut)
		}
	})

	t.Run("trusted own host allows RFC 1918 grant", func(t *testing.T) {
		_, tr := withFake(t, []client.Session{walled})
		tr.Features = append(tr.Features, "policy")
		tr.Answers = map[string]any{
			"policy.add": api.PolicyRuleResult{
				Rule: api.PolicyRule{
					ID:     api.PolicyRuleID("session", "", "allow", string(api.DoorNet), lanTarget, ""),
					Action: "allow",
					Door:   string(api.DoorNet),
					Target: lanTarget,
					Layer:  "session",
				},
				When: "now",
			},
		}
		if err := saveHost(t.Context(), client.Host{Name: "box", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}); err != nil {
			t.Fatal(err)
		}
		out, errOut, code := mainRun(t, "policy", "allow", lanTarget, "--in", "box/auth-fix")
		if code != 0 || out != "" || !strings.Contains(errOut, lanTarget) {
			t.Fatalf("trusted RFC1918 --in: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
	})
}

func TestBrokenConfigStrictStopVsLsWarn(t *testing.T) {
	_, _ = withFake(t, nil)
	if err := saveHost(t.Context(), client.Host{Name: "box", Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}); err != nil {
		t.Fatal(err)
	}
	writeSettings(t, "[sandbox\nbroken = [toml\n")

	// Strict commands stop with exit code 2 and Try: <brand> config check.
	for _, args := range [][]string{
		{"new", "box", "--detach"},
		{"resume", "box/auth-fix", "--detach"},
		{"policy", "allow", "api.example.com", "--all"},
		{"policy", "ls", "--all"},
	} {
		_, errOut, code := mainRun(t, args...)
		if code != 2 || !strings.Contains(errOut, "Try: "+brand.Name+" config check") {
			t.Errorf("%v with broken config.toml: code=%d stderr=%q, want code 2 with Try: config check", args, code, errOut)
		}
	}

	// ls still runs with exit 0 and prints one warning line on stderr.
	_, errOut, code := mainRun(t, "ls")
	if code != 0 || !strings.Contains(errOut, "config.toml has an error") || strings.Count(strings.TrimSpace(errOut), "\n") != 0 {
		t.Fatalf("ls with broken config.toml: code=%d stderr=%q, want code 0 and 1 warning line", code, errOut)
	}
}

func TestNewRepoOriginLayersAndLockRefusal(t *testing.T) {
	_, tr := withFake(t, nil)
	if err := saveHost(t.Context(), client.Host{Name: "box", WallFloor: "process", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}); err != nil {
		t.Fatal(err)
	}
	writeSettings(t, `
[sandbox]
preset = "balanced"

[lock]
network.deny = ["evil.example"]

[repos."github.com/acme/*".network]
allow = ["org.acme.example"]

[repos."github.com/acme/api".network]
allow = ["api.acme.example"]

[profiles.review.sandbox]
preset = "locked"
`)

	oldResolve := resolveRemoteRepoOrigin
	resolveRemoteRepoOrigin = func(_ context.Context, _ *client.Conn, _ string) string {
		return "github.com/acme/api"
	}
	t.Cleanup(func() { resolveRemoteRepoOrigin = oldResolve })

	var gotNew api.NewArgs
	tr.OnNew = func(a api.NewArgs) { gotNew = a }

	out, errOut, code := mainRun(t, "new", "box", "--dir", "~/src/api", "--profile", "review", "--set", "network.unknown=deny", "--allow", "api.stripe.com", "--detach")
	if code != 0 || out != "" {
		t.Fatalf("new with repo origin + profile: code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if !strings.Contains(errOut, "Using repository policy: github.com/acme/*, github.com/acme/api.") {
		t.Errorf("new did not name matched repo sections: %q", errOut)
	}
	if gotNew.Profile != "review" || gotNew.Repo != "github.com/acme/api" || len(gotNew.RepoSections) != 2 || len(gotNew.Layers) < 4 {
		t.Fatalf("NewArgs layers/metadata incomplete: %+v", gotNew)
	}

	// Allowing a locked host via new --allow fails with policy_locked (exit 5).
	_, errOut, code = mainRun(t, "new", "box", "--dir", "~/src/api", "--allow", "evil.example", "--detach")
	if code != 5 || !strings.Contains(errOut, "a lock") {
		t.Fatalf("new --allow locked host: code=%d stderr=%q, want exit 5 with lock message", code, errOut)
	}
}

func TestConfigCheckPolicyLayerKeyAndFolderLayers(t *testing.T) {
	t.Run("rejects layer_key violations", func(t *testing.T) {
		hosttest.New(t)
		writeConfigFiles(t, `
[sandbox]
host = ["box"]

[profiles.bad.sandbox]
profile = "other"

[profiles.bad.lock.network]
deny = ["evil.example"]
`, "")
		jout, jerr, code := runConfigCheckMain(t, "config", "check", "--json")
		if code != 1 || jerr != "" {
			t.Fatalf("config check layer_key: code=%d stdout=%q stderr=%q", code, jout, jerr)
		}
		var rep configReport
		if err := json.Unmarshal([]byte(jout), &rep); err != nil {
			t.Fatal(err)
		}
		layerKeyCount := 0
		hostRuleLayerCount := 0
		for _, f := range rep.Findings {
			switch f.Code {
			case "layer_key":
				layerKeyCount++
			case "host_rule_layer":
				hostRuleLayerCount++
			}
		}
		if layerKeyCount != 2 || hostRuleLayerCount != 1 {
			t.Fatalf("findings = (layer_key=%d, host_rule_layer=%d), want (2, 1): %+v", layerKeyCount, hostRuleLayerCount, rep.Findings)
		}
	})

	t.Run("prints layers for current repo folder", func(t *testing.T) {
		hosttest.New(t)
		repo := initTempGitRepo(t, "https://github.com/acme/api.git")
		t.Chdir(repo)
		writeConfigFiles(t, `
[repos."github.com/acme/*".network]
allow = ["org.acme.example"]

[repos."github.com/acme/api".sandbox]
profile = "review"

[profiles.review.sandbox]
preset = "locked"
`, "")
		out, errOut, code := runConfigCheckMain(t, "config", "check")
		if code != 0 || errOut != "" {
			t.Fatalf("config check clean: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		want := "Layers for this folder: built-in -> all -> repo:github.com/acme/* -> repo:github.com/acme/api -> profile:review"
		if !strings.Contains(out, want) {
			t.Fatalf("config check output missing %q:\n%s", want, out)
		}
	})
}

func TestGoldenPolicyLs(t *testing.T) {
	hosttest.New(t)
	writeConfigFiles(t, `
[sandbox]
preset = "balanced"

[network]
allow = ["all.example.com"]
deny = ["pastebin.com"]
unknown = "deny"

[lock]
network.deny = ["evil.example"]

[repos."github.com/acme/api".network]
allow = ["api.acme.example"]

[profiles.review.sandbox]
preset = "locked"

[profiles.review.network]
allow = ["docs.acme.example"]
`, `
[[host]]
name = "box"
ssh = "dev@box"
wall_floor = "process"
trusted = true
[host.network]
allow = ["host.example.com"]
`)

	got, errOut, code := mainRun(t, "policy", "ls", "--host", "box", "--repo", "github.com/acme/api", "--profile", "review")
	if code != 0 || errOut != "" {
		t.Fatalf("policy ls: code=%d stdout=%q stderr=%q", code, got, errOut)
	}
	golden := filepath.Join("testdata", "policy_ls.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("policy ls differs from %s (run go test ./internal/cli -run TestGoldenPolicyLs -update):\ngot:\n%s\nwant:\n%s", golden, got, string(want))
	}
}

func TestPolicyConfigLayerRefusesNonNetDoors(t *testing.T) {
	hosttest.New(t)
	writeConfigFiles(t, "[network]\nallow = [\"keep.example.com\"]\n", "")
	cfgPath := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), brand.Name, "config.toml")
	before, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"policy", "allow", "port", "3000", "--all"},
		{"policy", "allow", "secret", "GITHUB_TOKEN", "--profile", "dev"},
		{"policy", "deny", "port", "8080", "--repo", "github.com/acme/api"},
	} {
		_, errOut, code := mainRun(t, args...)
		if code != 2 || !strings.Contains(errOut, "file layers do not store") {
			t.Errorf("%v: code=%d stderr=%q, want exit 2 bad_door", args, code, errOut)
		}
	}

	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("config.toml modified by refused non-net door rule:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestNewWiresMergedProfileRepoAndSetSandboxValues(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = append(tr.Features, "secrets")
	if err := saveHost(t.Context(), client.Host{
		Name:      "box",
		WallFloor: api.LevelProcess,
		Trusted:   true,
		Machine:   &client.Machine{Provider: "fake", ID: "fake-box"},
	}); err != nil {
		t.Fatal(err)
	}
	writeConfigFiles(t, `
[secrets.PROF_SEC]
run = "printf prof-secret-value"

[profiles.heavy.sandbox]
wall = "gvisor"
cpus = 4
memory = "6G"
disk_max = "20G"
idle_stop = "45m"
max_run = "2h"
secrets = ["PROF_SEC"]

[profiles.heavy.sandbox.env]
PROFILE_VAR = "from-profile"
`, "")

	var gotNew api.NewArgs
	tr.OnNew = func(a api.NewArgs) {
		gotNew = a
	}

	_, errOut, code := mainRun(t, "new", "box", "--agent", "shell", "--profile", "heavy", "--set", "sandbox.memory=8G", "--detach")
	if code != 0 {
		t.Fatalf("new --profile heavy failed: code=%d stderr=%q", code, errOut)
	}
	if gotNew.Wall != "gvisor" {
		t.Errorf("Wall = %q, want gvisor", gotNew.Wall)
	}
	if gotNew.CPUs != 4 {
		t.Errorf("CPUs = %d, want 4", gotNew.CPUs)
	}
	if gotNew.MemoryMax != 8<<30 {
		t.Errorf("MemoryMax = %d, want %d (8G from --set)", gotNew.MemoryMax, int64(8<<30))
	}
	if gotNew.DiskMax != 20<<30 {
		t.Errorf("DiskMax = %d, want %d (20G)", gotNew.DiskMax, int64(20<<30))
	}
	if gotNew.IdleStop != "45m" {
		t.Errorf("IdleStop = %q, want 45m", gotNew.IdleStop)
	}
	if gotNew.MaxRunSeconds != 7200 {
		t.Errorf("MaxRunSeconds = %d, want 7200", gotNew.MaxRunSeconds)
	}
	if gotNew.Env["PROFILE_VAR"] != "from-profile" {
		t.Errorf("Env = %v, want PROFILE_VAR=from-profile", gotNew.Env)
	}
	if string(gotNew.Secrets["PROF_SEC"]) != "prof-secret-value" {
		t.Errorf("Secrets = %+v, want PROF_SEC fetched from profile", gotNew.Secrets)
	}

	// [lock] sandbox.wall refuses --wall override with policy_locked (exit 5).
	writeConfigFiles(t, `
[lock]
sandbox.wall = "microvm"
`, "")
	_, errOut, code = mainRun(t, "new", "box", "--agent", "shell", "--wall", "process", "--downgrade", "--detach")
	if code != 5 || !strings.Contains(errOut, "fixes sandbox.wall") {
		t.Fatalf("locked sandbox.wall override: code=%d stderr=%q, want exit 5 policy_locked", code, errOut)
	}
}

func TestPolicyCheckRefusedRangesGatewayAndLiveInSession(t *testing.T) {
	t.Run("offline refused ranges, gateway hosts and host-interface note", func(t *testing.T) {
		hosttest.New(t)
		writeConfigFiles(t, "", `
[[host]]
name = "ha"
ssh = "dev@ha"
`)
		// Cloud metadata refused under default open preset with rule=range, layer=built-in and reason.
		out, errOut, code := mainRun(t, "policy", "check", "169.254.169.254", "--host", "ha")
		if code != 0 || errOut != "" {
			t.Fatalf("policy check metadata: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		for _, want := range []string{"deny", "169.254.169.254", "rule=range", "layer=built-in", "IPv4 link-local and cloud metadata (RFC 3927)"} {
			if !strings.Contains(out, want) {
				t.Errorf("policy check metadata missing %q:\n%s", want, out)
			}
		}

		// Loopback refused with RFC 1122 reason.
		out, errOut, code = mainRun(t, "policy", "check", "127.0.0.1", "--host", "ha")
		if code != 0 || errOut != "" || !strings.Contains(out, "rule=range") || !strings.Contains(out, "IPv4 loopback (RFC 1122)") || !strings.Contains(out, "layer=built-in") {
			t.Fatalf("policy check 127.0.0.1: code=%d stdout=%q stderr=%q", code, out, errOut)
		}

		// Direct model API host refused as gateway-only even with --agent claude under open.
		out, errOut, code = mainRun(t, "policy", "check", "api.anthropic.com", "--host", "ha", "--agent", "claude")
		if code != 0 || errOut != "" || !strings.Contains(out, "deny") || !strings.Contains(out, "rule=gateway:api.anthropic.com") || !strings.Contains(out, "layer=built-in") {
			t.Fatalf("policy check api.anthropic.com: code=%d stdout=%q stderr=%q", code, out, errOut)
		}

		// Allowed IP offline notes that --in <host>/<session> checks the host's own interface addresses.
		lanIP := netip.AddrFrom4([4]byte{10, 128, 0, 5}).String()
		out, errOut, code = mainRun(t, "policy", "check", lanIP, "--host", "ha")
		if code != 0 || errOut != "" || !strings.Contains(out, "allow") || !strings.Contains(out, "--in <host>/<session>") {
			t.Fatalf("policy check offline LAN IP: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
	})

	t.Run("--in asks the session egress process via policy.check", func(t *testing.T) {
		lanIP := netip.AddrFrom4([4]byte{10, 128, 0, 5}).String()
		walled := client.Session{
			ID: "abcdefgh", Name: "auth-fix", Agent: "claude", Cwd: "/work/app",
			State: api.StateWorking, Alive: true,
			Wall: &api.WallInfo{Level: "process", Driver: "process"},
		}
		_, tr := withFake(t, []client.Session{walled})
		tr.Features = append(tr.Features, api.FeaturePolicy, api.FeaturePolicyCheck)
		if err := saveHost(t.Context(), client.Host{Name: "box", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}); err != nil {
			t.Fatal(err)
		}
		tr.Answers = map[string]any{
			"policy.check": api.PolicyDecision{
				Action: "deny",
				Door:   "net",
				Target: lanIP,
				Rule:   "range",
				Layer:  "built-in",
				Reason: "host's own address",
			},
		}
		out, errOut, code := mainRun(t, "policy", "check", lanIP, "--in", "box/auth-fix")
		if code != 0 || errOut != "" {
			t.Fatalf("policy check --in: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
		for _, want := range []string{"deny", lanIP, "rule=range", "layer=built-in", "host's own address"} {
			if !strings.Contains(out, want) {
				t.Errorf("policy check --in missing %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "note:") {
			t.Errorf("live --in check should not print offline note:\n%s", out)
		}
	})

	t.Run("--in falls back cleanly when helper lacks policy.check", func(t *testing.T) {
		walled := client.Session{
			ID: "abcdefgh", Name: "auth-fix", Agent: "claude", Cwd: "/work/app",
			State: api.StateWorking, Alive: true,
			Wall: &api.WallInfo{Level: "process", Driver: "process"},
		}
		_, tr := withFake(t, []client.Session{walled})
		tr.Features = append(tr.Features, api.FeaturePolicy)
		if err := saveHost(t.Context(), client.Host{Name: "box", Trusted: true, Machine: &client.Machine{Provider: "fake", ID: "fake-box"}}); err != nil {
			t.Fatal(err)
		}
		tr.Answers = map[string]any{
			"policy.ls": api.PolicySnapshot{
				Version: api.PolicySnapshotVersion,
				Agent:   "claude",
				Preset:  "open",
				Unknown: "deny",
			},
		}
		out, errOut, code := mainRun(t, "policy", "check", "169.254.169.254", "--in", "box/auth-fix")
		if code != 0 || errOut != "" || !strings.Contains(out, "rule=range") || !strings.Contains(out, "RFC 3927") {
			t.Fatalf("policy check --in fallback: code=%d stdout=%q stderr=%q", code, out, errOut)
		}
	})
}

func TestPolicyAllowMethodPathAndStricterTargets(t *testing.T) {
	hosttest.New(t)

	// Shared public, private, wildcard PSL, and method/path shared suffixes fail with exit 5 (grant_wildcard).
	for _, bad := range []string{"*.vercel.app", "*.run.app", "*.compute.amazonaws.com", "GET *.vercel.app/v1/*"} {
		_, errOut, code := mainRun(t, "policy", "allow", bad, "--all")
		if code != 5 || !strings.Contains(errOut, "Try:") {
			t.Errorf("policy allow %q --all: code=%d stderr=%q, want exit 5 with Try: hint", bad, code, errOut)
		}
	}

	// Specific shared-suffix hosts and method/path rules pass and write to config.toml.
	for _, good := range []string{"app.vercel.app", "my-svc.a.run.app", "GET api.example.com/v1/*"} {
		_, errOut, code := mainRun(t, "policy", "allow", good, "--all")
		if code != 0 {
			t.Fatalf("policy allow %q --all: code=%d stderr=%q", good, code, errOut)
		}
	}

	// --set network.upload_budget validates budget sizes with upload_budget_invalid.
	layer := &api.Layer{Kind: api.LayerSession}
	if err := client.ApplySetOverride(layer, "network.upload_budget=8M"); err != nil {
		t.Fatalf("ApplySetOverride valid upload_budget: %v", err)
	}
	if layer.Network == nil || layer.Network.UploadBudget != "8M" {
		t.Fatalf("ApplySetOverride network = %+v, want UploadBudget=8M", layer.Network)
	}
	if err := client.ApplySetOverride(layer, "network.upload_budget=bogus"); err == nil {
		t.Fatal("ApplySetOverride bogus upload_budget succeeded, want error")
	} else {
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "upload_budget_invalid" || ue.Hint == "" {
			t.Errorf("ApplySetOverride bogus upload_budget = %#v, want UserError code upload_budget_invalid with hint", err)
		}
	}
}

func TestPolicyLayerHintsQuotingValidationAndDryRunLookup(t *testing.T) {
	t.Run("flagHint quotes values and supports host layer", func(t *testing.T) {
		if got := (resolvedLayer{kind: "host", name: "my-vps"}).flagHint(); got != "--host my-vps" {
			t.Fatalf("host flagHint = %q, want --host my-vps", got)
		}
		if got := (resolvedLayer{kind: "repo", name: "github.com/acme/my repo"}).flagHint(); got != "--repo 'github.com/acme/my repo'" {
			t.Fatalf("quoted repo flagHint = %q", got)
		}
	})

	t.Run("push on --host fails with bad_door before push visibility check", func(t *testing.T) {
		hosttest.New(t)
		called := false
		oldCheck := checkPushGrant
		checkPushGrant = func(_ context.Context, _ string, _ client.PushCheckOptions) (client.PushCheckResult, error) {
			called = true
			return client.PushCheckResult{}, errors.New("should not be called")
		}
		t.Cleanup(func() { checkPushGrant = oldCheck })

		_, errOut, code := mainRun(t, "policy", "allow", "push", "github.com/acme/api", "--host", "box")
		if called {
			t.Fatal("verifyPushGrantOnLaptop was called for unsupported --host push door")
		}
		if code != 2 || !strings.Contains(errOut, "file layers do not store push rules directly") {
			t.Fatalf("policy allow push --host: code=%d err=%q", code, errOut)
		}
	})

	t.Run("missing-layer hint includes door and quotes target with spaces and glob", func(t *testing.T) {
		hosttest.New(t)
		_, errOut, code := mainRun(t, "policy", "allow", "GET api.example.com/v1/*")
		if code != 4 || !strings.Contains(errOut, "'GET api.example.com/v1/*'") {
			t.Fatalf("missing layer for method/path: code=%d err=%q", code, errOut)
		}
		_, errOut, code = mainRun(t, "policy", "allow", "push", "github.com/acme/api")
		if code != 4 || !strings.Contains(errOut, "policy allow push github.com/acme/api --in") {
			t.Fatalf("missing layer for push door: code=%d err=%q", code, errOut)
		}
	})

	t.Run("policy ls and check reject mixing --in with offline selectors", func(t *testing.T) {
		hosttest.New(t)
		for _, args := range [][]string{
			{"policy", "ls", "--in", "box/s", "--all"},
			{"policy", "ls", "--in", "box/s", "--host", "box"},
			{"policy", "check", "api.example.com", "--in", "box/s", "--profile", "dev"},
			{"policy", "check", "api.example.com", "--in", "box/s", "--repo", "github.com/acme/api"},
		} {
			_, errOut, code := mainRun(t, args...)
			if code != 2 || !strings.Contains(errOut, "--in cannot be combined") {
				t.Errorf("%v: code=%d err=%q, want exit 2 flags_conflict", args, code, errOut)
			}
		}
	})

	t.Run("policy rm --dry-run validates rule existence on config layers", func(t *testing.T) {
		hosttest.New(t)
		writeConfigFiles(t, "[network]\nallow = [\"present.example.com\"]\n", "")

		_, errOut, code := mainRun(t, "policy", "rm", "missing.example.com", "--all", "--dry-run")
		if code != 3 || !strings.Contains(errOut, "no rule matching") {
			t.Fatalf("policy rm missing --dry-run: code=%d err=%q, want exit 3 rule_not_found", code, errOut)
		}

		id := api.PolicyRuleID("all", "", "allow", api.DefaultPolicyDoor, "present.example.com", "")
		out, errOut, code := mainRun(t, "policy", "rm", id, "--all", "--dry-run", "--json")
		if code != 0 || errOut != "" {
			t.Fatalf("policy rm existing --dry-run --json: code=%d out=%q err=%q", code, out, errOut)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if doc["dry_run"] != true || doc["removed"] != "present.example.com" {
			t.Fatalf("unexpected dry-run rm JSON: %+v", doc)
		}
		raw, _ := os.ReadFile(client.SettingsPath())
		if !strings.Contains(string(raw), "present.example.com") {
			t.Fatalf("dry-run mutated config.toml:\n%s", raw)
		}
	})

	t.Run("PolicyFromSnapshot preserves lock provenance and tools without duplicating locks", func(t *testing.T) {
		snapWithLocks := api.PolicySnapshot{
			Locks: []api.Rule{{ID: "l1", Action: "deny", Door: "net", Target: "evil.example", Layer: api.LayerHost, LayerName: "box", Locked: true}},
			Rules: []api.PolicyRule{
				{ID: "l1", Action: "deny", Door: "net", Target: "evil.example", Layer: "lock:host:box"},
				{ID: "r1", Action: "allow", Door: "net", Target: "api.anthropic.com", Layer: "session", Tools: []string{"web_fetch"}},
			},
		}
		pol := grant.PolicyFromSnapshot(snapWithLocks)
		if len(pol.Locks) != 1 || pol.Locks[0].Layer != api.LayerHost || pol.Locks[0].LayerName != "box" {
			t.Fatalf("PolicyFromSnapshot locks = %+v, want 1 host:box lock", pol.Locks)
		}
		if len(pol.Rules) != 1 || len(pol.Rules[0].Tools) != 1 || pol.Rules[0].Tools[0] != "web_fetch" {
			t.Fatalf("PolicyFromSnapshot rules = %+v, want preserved Tools=[web_fetch]", pol.Rules)
		}

		snapRulesOnly := api.PolicySnapshot{
			Rules: []api.PolicyRule{
				{ID: "l2", Action: "deny", Door: "net", Target: "evil.example", Layer: "lock:host:box"},
			},
		}
		pol2 := grant.PolicyFromSnapshot(snapRulesOnly)
		if len(pol2.Locks) != 1 || pol2.Locks[0].Layer != api.LayerHost || pol2.Locks[0].LayerName != "box" {
			t.Fatalf("PolicyFromSnapshot reconstructed locks = %+v, want host:box", pol2.Locks)
		}
	})

	t.Run("extractLearnedRules brackets IPv6 with non-443 port", func(t *testing.T) {
		b, _ := json.Marshal(map[string]any{
			"kind": "net", "host": "2001:4860:4860::8888", "port": 8443,
			"decision": "allow-unknown", "rule": "unknown:allow",
		})
		got := extractLearnedRules([]api.PolicyLogEntry{{Event: "egress", Detail: string(b)}})
		if len(got) != 1 || got[0].Target != "[2001:4860:4860::8888]:8443" {
			t.Fatalf("extractLearnedRules IPv6 = %+v, want [2001:4860:4860::8888]:8443", got)
		}
	})

	t.Run("findTOMLSectionLine matches exact table header without prefix collision", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "config.toml")
		content := strings.Join([]string{
			"# [profiles.dev]",
			"[profiles.dev-staging.network]",
			"allow = [\"a.example\"]",
			"[profiles.dev.network]",
			"allow = [\"b.example\"]",
		}, "\n") + "\n"
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		line, err := findTOMLSectionLine(p, "[profiles.dev]")
		if err != nil || line != 4 {
			t.Fatalf("findTOMLSectionLine([profiles.dev]) = (%d, %v), want (4, nil)", line, err)
		}
	})

	t.Run("policy edit parses backslash-escaped editor and rejects unclosed quotes", func(t *testing.T) {
		hosttest.New(t)
		t.Setenv("VISUAL", "")
		t.Setenv("EDITOR", `vim "unclosed`)
		_, errOut, code := mainRun(t, "policy", "edit", "--all")
		if code != 2 || !strings.Contains(errOut, "cannot parse editor command") {
			t.Fatalf("unclosed quote EDITOR: code=%d err=%q, want exit 2 bad_editor", code, errOut)
		}

		words, err := client.SplitShellWords(`/opt/my\ editor/bin --arg "hello world" 'a b'`)
		if err != nil {
			t.Fatalf("SplitShellWords: %v", err)
		}
		if len(words) != 4 || words[0] != "/opt/my editor/bin" || words[1] != "--arg" || words[2] != "hello world" || words[3] != "a b" {
			t.Fatalf("SplitShellWords = %#v", words)
		}
	})
}
