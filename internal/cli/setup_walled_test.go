package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestRunSetupScriptFlagsConflictAndParse(t *testing.T) {
	root := Root()
	run := subcommand(root, "run")
	if run == nil {
		t.Fatal("run command missing")
	}
	for _, fl := range []string{"setup-script", "no-setup-script"} {
		if run.Flags().Lookup(fl) == nil {
			t.Errorf("run missing --%s", fl)
		}
	}

	// Prefix parsing keeps --setup-script before agent name and stops at agent args.
	rest, showHelp, err := parseAgentPrefix(run, []string{"--setup-script", "claude", "--no-setup-script"})
	if err != nil || showHelp {
		t.Fatalf("parseAgentPrefix: rest=%v showHelp=%v err=%v", rest, showHelp, err)
	}
	if got, _ := run.Flags().GetBool("setup-script"); !got {
		t.Fatal("expected --setup-script=true")
	}
	if got, _ := run.Flags().GetBool("no-setup-script"); got {
		t.Fatal("expected --no-setup-script after agent name to pass through to agent, not run")
	}
	if len(rest) != 2 || rest[0] != "claude" || rest[1] != "--no-setup-script" {
		t.Fatalf("rest = %v, want [claude --no-setup-script]", rest)
	}

	// Both flags together before agent name fail with usage error.
	got, code := lineErr(t, "run", "--setup-script", "--no-setup-script", "claude")
	if code != 2 || !strings.Contains(got, "--setup-script and --no-setup-script cannot go together") {
		t.Fatalf("conflict exit=%d out=%q", code, got)
	}
}

func TestAskSetupWalledVsUnwalledWording(t *testing.T) {
	var buf bytes.Buffer
	p := &prompter{ctx: context.Background(), in: strings.NewReader("n\n"), out: &buf, on: true}
	_, err := askSetup(p, "box", client.SetupQuestion{
		Repo:   "/home/me/src/app",
		Script: "/home/me/src/app/.x/setup",
		Hash:   "abc",
		Walled: true,
	}, client.SetupNotTrusted)
	if err != nil {
		t.Fatalf("askSetup walled: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "inside the sandbox before the agent, as user agent") {
		t.Fatalf("walled prompt did not mention sandbox/agent:\n%s", out)
	}
	if strings.Contains(out, "as you, with the session's environment and\nsecrets") {
		t.Fatalf("walled prompt should not say it runs as host user with secrets:\n%s", out)
	}
}

func TestFormatEventLineSetupDoneAndFailed(t *testing.T) {
	ts := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	code0 := 0
	doneLine := formatEventLine(api.WatchEvent{
		Event:    api.EventSetupDone,
		Host:     "box",
		Name:     "app",
		Time:     ts,
		Detail:   "/work/app/.x/setup",
		ExitCode: &code0,
	}, time.UTC)
	if !strings.Contains(doneLine, "setup_done") || !strings.Contains(doneLine, "/work/app/.x/setup finished") {
		t.Errorf("setup_done line = %q", doneLine)
	}

	code3 := 3
	failLine := formatEventLine(api.WatchEvent{
		Event:    api.EventSetupFailed,
		Host:     "box",
		Name:     "app",
		Time:     ts,
		Detail:   "/work/app/.x/setup",
		ExitCode: &code3,
	}, time.UTC)
	if !strings.Contains(failLine, "setup_failed") || !strings.Contains(failLine, "/work/app/.x/setup failed (code 3)") {
		t.Errorf("setup_failed line = %q", failLine)
	}
}

func TestSelectSeedSetupScriptsAmbiguity(t *testing.T) {
	one := &client.PreparedSeeds{
		Items: []client.PreparedSeed{
			{Name: "a", SetupScripts: &api.RepoSetupScripts{Repo: "/a", HasSetup: true, Hash: "h1"}},
			{Name: "b"},
		},
	}
	got, err := selectSeedSetupScripts(one)
	if err != nil || got == nil || got.SeedName != "a" {
		t.Fatalf("single setup among two seeds = (%+v, %v), want SeedName=a", got, err)
	}

	two := &client.PreparedSeeds{
		Items: []client.PreparedSeed{
			{Name: "a", SetupScripts: &api.RepoSetupScripts{Repo: "/a", HasSetup: true, Hash: "h1"}},
			{Name: "b", SetupScripts: &api.RepoSetupScripts{Repo: "/b", HasSetup: true, Hash: "h2"}},
		},
	}
	if _, err := selectSeedSetupScripts(two); err == nil {
		t.Fatal("expected ambiguity error when two seeded repositories define setup scripts")
	}
}
