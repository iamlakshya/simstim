package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/provider/lima"
)

func TestRunTakesEveryAgentAndNoAgentIsACommand(t *testing.T) {
	root := Root()
	run := subcommand(root, "run")
	if run == nil {
		t.Fatal("run command missing")
	}
	if !run.DisableFlagParsing {
		t.Error("run should disable Cobra flag parsing so the agent's arguments pass through")
	}
	for _, fl := range []string{"host", "new", "wall", "sync"} {
		if run.Flags().Lookup(fl) == nil {
			t.Errorf("run is missing --%s", fl)
		}
	}
	for _, a := range agents.All() {
		if !slices.Contains(runAgentKinds(), a.Kind) {
			t.Errorf("run does not take agent %q", a.Kind)
		}
		// shell stays the sandbox shell command; no other agent is a command.
		if c := subcommand(root, a.Kind); c != nil && a.Kind != "shell" {
			t.Errorf("agent %q is a top-level command; decision 0063 makes it an argument of run", a.Kind)
		}
	}
}

func TestParseAgentPrefixFlagsAndPassThrough(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantHost string
		wantNew  bool
		wantWall string
		wantSync bool
		wantHelp bool
		wantRest []string
		wantErr  string
	}{
		{
			name:     "bare",
			args:     nil,
			wantRest: nil,
		},
		{
			name:     "the agent's flags pass through after its name",
			args:     []string{"claude", "-p", "fix the tests", "--new"},
			wantRest: []string{"claude", "-p", "fix the tests", "--new"},
		},
		{
			name:     "agent resume passes straight through",
			args:     []string{"claude", "--resume"},
			wantRest: []string{"claude", "--resume"},
		},
		{
			name:     "this tool's flags before the agent",
			args:     []string{"--host", "my-vps", "--new", "--wall=process", "--sync", "claude", "-p", "hello", "--model", "opus"},
			wantHost: "my-vps",
			wantNew:  true,
			wantWall: "process",
			wantSync: true,
			wantRest: []string{"claude", "-p", "hello", "--model", "opus"},
		},
		{
			name:     "double dash stops prefix parsing even for this tool's flags",
			args:     []string{"--host", "box", "--", "claude", "--help", "--host", "other"},
			wantHost: "box",
			wantRest: []string{"claude", "--help", "--host", "other"},
		},
		{
			name:     "leading help prints command help",
			args:     []string{"--host", "box", "--help"},
			wantHost: "box",
			wantHelp: true,
		},
		{
			name:     "short -h prints command help",
			args:     []string{"-h"},
			wantHelp: true,
		},
		{
			name:     "words after the agent are the agent's",
			args:     []string{"claude", "explain", "--host", "box"},
			wantRest: []string{"claude", "explain", "--host", "box"},
		},
		{
			name:    "missing --host value fails with usage error",
			args:    []string{"--host"},
			wantErr: "--host needs a value",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := Root()
			cmd := subcommand(root, "run")
			if cmd == nil {
				t.Fatal("run command missing")
			}
			rest, showHelp, err := parseAgentPrefix(cmd, tc.args)
			if tc.wantErr != "" {
				var ue *client.UserError
				if !errors.As(err, &ue) || ue.Kind != client.KindUsage || !strings.Contains(ue.Msg, tc.wantErr) {
					t.Fatalf("err = %v, want KindUsage containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if showHelp != tc.wantHelp {
				t.Errorf("showHelp = %v, want %v", showHelp, tc.wantHelp)
			}
			if !slices.Equal(rest, tc.wantRest) {
				t.Errorf("rest = %q, want %q", rest, tc.wantRest)
			}
			if got, _ := cmd.Flags().GetString("host"); got != tc.wantHost {
				t.Errorf("--host = %q, want %q", got, tc.wantHost)
			}
			if got, _ := cmd.Flags().GetBool("new"); got != tc.wantNew {
				t.Errorf("--new = %v, want %v", got, tc.wantNew)
			}
			if got, _ := cmd.Flags().GetString("wall"); got != tc.wantWall {
				t.Errorf("--wall = %q, want %q", got, tc.wantWall)
			}
			if got, _ := cmd.Flags().GetBool("sync"); got != tc.wantSync {
				t.Errorf("--sync = %v, want %v", got, tc.wantSync)
			}
		})
	}
}

func TestResolveAgentHostOrderAndMacOffer(t *testing.T) {
	t.Run("host flag wins over env, hosts.toml default and sole host", func(t *testing.T) {
		hosttest.New(t)
		t.Setenv(client.DefaultHostEnv(), "")
		hosts := []client.Host{
			{Name: "alpha", SSH: "dev@alpha"},
			{Name: "beta", SSH: "dev@beta"},
		}
		if err := client.SaveHosts(context.Background(), hosts); err != nil {
			t.Fatal(err)
		}
		if err := client.SaveDefaultHost(context.Background(), "alpha"); err != nil {
			t.Fatal(err)
		}

		res, err := resolveAgentTargetRes(Root(), "claude", "beta")
		if err != nil || res.Auto || res.Host.Name != "beta" {
			t.Fatalf("--host beta = %+v, %v", res, err)
		}
		res, err = resolveAgentTargetRes(Root(), "claude", "")
		if err != nil || res.Auto || res.Host.Name != "alpha" {
			t.Fatalf("hosts.toml default alpha = %+v, %v", res, err)
		}
		t.Setenv(client.DefaultHostEnv(), "beta")
		res, err = resolveAgentTargetRes(Root(), "codex", "")
		if err != nil || res.Auto || res.Host.Name != "beta" {
			t.Fatalf("env default beta = %+v, %v", res, err)
		}
	})

	t.Run("missing default in hosts.toml reports clear error", func(t *testing.T) {
		hosttest.New(t)
		t.Setenv(client.DefaultHostEnv(), "")
		writeConfigFiles(t, "", "default = \"ghost\"\n[[host]]\nname = \"alpha\"\nssh = \"dev@alpha\"\n")
		_, err := resolveAgentTargetRes(Root(), "claude", "")
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Kind != client.KindNotFound || !strings.Contains(ue.Msg, `default host "ghost"`) {
			t.Fatalf("err = %+v, want KindNotFound for missing default", err)
		}
	})

	t.Run("sole saved non-shared host picked automatically", func(t *testing.T) {
		hosttest.New(t)
		t.Setenv(client.DefaultHostEnv(), "")
		if err := client.SaveHosts(context.Background(), []client.Host{{Name: "solo", SSH: "dev@solo"}}); err != nil {
			t.Fatal(err)
		}
		res, err := resolveAgentTargetRes(Root(), "claude", "")
		if err != nil || res.Auto || res.Host.Name != "solo" {
			t.Fatalf("sole host = %+v, %v", res, err)
		}
	})

	t.Run("multiple hosts without default fails with usage", func(t *testing.T) {
		hosttest.New(t)
		t.Setenv(client.DefaultHostEnv(), "")
		if err := client.SaveHosts(context.Background(), []client.Host{
			{Name: "alpha", SSH: "dev@alpha"},
			{Name: "beta", SSH: "dev@beta"},
		}); err != nil {
			t.Fatal(err)
		}
		got, code := lineErr(t, "run", "claude")
		if code != 2 || !strings.Contains(got, "name a host: you have 2 hosts and no default") ||
			!strings.Contains(got, brand.Name+" run --host alpha claude") || !strings.Contains(got, brand.Name+" host default alpha") {
			t.Fatalf("multi-host error: exit %d\n%s", code, got)
		}
	})

	t.Run("no hosts on linux fails with no_hosts", func(t *testing.T) {
		hosttest.New(t)
		origGOOS := agentHostGOOS
		agentHostGOOS = func() string { return "linux" }
		t.Cleanup(func() { agentHostGOOS = origGOOS })

		got, code := lineErr(t, "run", "claude")
		if code != 1 || !strings.Contains(got, "no hosts yet") || !strings.Contains(got, brand.Name+" setup") {
			t.Fatalf("linux no hosts: exit %d\n%s", code, got)
		}
	})

	t.Run("no hosts on macOS with input off fails with exit 4", func(t *testing.T) {
		hosttest.New(t)
		origGOOS := agentHostGOOS
		agentHostGOOS = func() string { return "darwin" }
		t.Cleanup(func() { agentHostGOOS = origGOOS })

		got, code := lineErr(t, "run", "--no-input", "claude")
		if code != 4 || !strings.Contains(got, "host add --local --yes") {
			t.Fatalf("darwin --no-input: exit %d\n%s", code, got)
		}
	})

	t.Run("no hosts on macOS offers host add --local interactively", func(t *testing.T) {
		hosttest.New(t)
		t.Setenv(noInputEnv, "")
		origGOOS, origSetup := agentHostGOOS, agentSetupMac
		agentHostGOOS = func() string { return "darwin" }
		called := false
		agentSetupMac = func(*cobra.Command) error {
			called = true
			return client.SaveHost(context.Background(), client.Host{
				Name:    lima.DefaultMacName,
				SSH:     "lima-mac",
				Machine: &client.Machine{Provider: "lima", ID: brand.Name + "-mac"},
			})
		}
		t.Cleanup(func() { agentHostGOOS, agentSetupMac = origGOOS, origSetup })

		// Answer yes at a real terminal -> runs host add --local, then reaches
		// Dial (which stops cleanly because lima-mac is not a real SSH target,
		// proving the host resolved to lima.DefaultMacName).
		term, done := inTerminal(t, "run", "--wall", "plain", "claude")
		term.WaitFor("Set up this Mac as a local host now? [Y/n] ")
		term.Type("y\r")
		_ = wait(t, done)
		if !called {
			t.Fatal("expected agentSetupMac to be called after answering yes")
		}
		if h, err := client.FindHost(lima.DefaultMacName); err != nil || h.Name != lima.DefaultMacName {
			t.Fatalf("expected %s host saved: %+v, %v", lima.DefaultMacName, h, err)
		}
	})

	t.Run("an agent flag before the agent's name is a usage error", func(t *testing.T) {
		hosttest.New(t)
		got, code := lineErr(t, "run", "-p", "hi", "claude")
		if code != 2 || !strings.Contains(got, "run has no flag -p") || !strings.Contains(got, brand.Name+" run claude -p hi") {
			t.Fatalf("flag before agent: exit %d\n%s", code, got)
		}
	})

	t.Run("no agent is a usage error that lists the agents", func(t *testing.T) {
		hosttest.New(t)
		got, code := lineErr(t, "run")
		if code != 2 || !strings.Contains(got, "run needs an agent: ") || !strings.Contains(got, "claude") {
			t.Fatalf("no agent: exit %d\n%s", code, got)
		}
	})

	t.Run("an unknown agent suggests the nearest", func(t *testing.T) {
		hosttest.New(t)
		got, code := lineErr(t, "run", "claud")
		if code != 3 || !strings.Contains(got, `there is no agent called "claud"`) || !strings.Contains(got, "claude") {
			t.Fatalf("unknown agent: exit %d\n%s", code, got)
		}
	})

	t.Run("typo in --host suggests nearest saved host", func(t *testing.T) {
		hosttest.New(t)
		if err := client.SaveHosts(context.Background(), []client.Host{{Name: "box", SSH: "dev@box"}}); err != nil {
			t.Fatal(err)
		}
		got, code := lineErr(t, "run", "--host", "boxe", "claude")
		if code != 3 || !strings.Contains(got, `Did you mean "box"?`) || !strings.Contains(got, "--host box") {
			t.Fatalf("--host typo: exit %d\n%s", code, got)
		}
	})
}

func TestRunCompletion(t *testing.T) {
	completionFixture(t)
	out, errOut, err := runApart(t, cobra.ShellCompRequestCmd, "run", "--host", "")
	if err != nil || !isQuietCompStderr(errOut) {
		t.Fatalf("__complete run --host: err=%v stderr=%q", err, errOut)
	}
	if !strings.Contains(out, "atlas\t") || !strings.Contains(out, "box\t") {
		t.Errorf("expected saved hosts in completion:\n%s", out)
	}

	out, errOut, err = runApart(t, cobra.ShellCompRequestCmd, "run", "--wall", "")
	if err != nil || !isQuietCompStderr(errOut) {
		t.Fatalf("__complete run --wall: err=%v stderr=%q", err, errOut)
	}
	if !strings.Contains(out, "process\t") || !strings.Contains(out, "microvm\t") {
		t.Errorf("expected wall levels in completion:\n%s", out)
	}

	out, errOut, err = runApart(t, cobra.ShellCompRequestCmd, "run", "--")
	if err != nil || !isQuietCompStderr(errOut) {
		t.Fatalf("__complete run --: err=%v stderr=%q", err, errOut)
	}
	for _, fl := range []string{"--host", "--new", "--wall", "--sync"} {
		if !strings.Contains(out, fl+"\t") {
			t.Errorf("missing %s in completion:\n%s", fl, out)
		}
	}

	out, errOut, err = runApart(t, cobra.ShellCompRequestCmd, "run", "--new", "")
	if err != nil || !isQuietCompStderr(errOut) {
		t.Fatalf("__complete run --new: err=%v stderr=%q", err, errOut)
	}
	if !strings.Contains(out, "claude\t") || !strings.Contains(out, "codex\t") {
		t.Errorf("expected agent names in completion after this tool's flags:\n%s", out)
	}
}
