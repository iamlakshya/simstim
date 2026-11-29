package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/mutagen"
)

func TestPullFlagValidationAndConfigCheck(t *testing.T) {
	t.Run("invalid --pull fails with usage exit code", func(t *testing.T) {
		newTestHost(t)
		got, code := lineErr(t, "run", "--pull", "sometimes", "claude")
		if code != 2 || !strings.Contains(got, "pull") {
			t.Fatalf("--pull sometimes = exit %d:\n%s", code, got)
		}
	})

	t.Run("config check validates sessions.pull", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		writeConfigFiles(t, "[sessions]\npull = \"auto\"\n", "")
		ok(t, "config", "check")

		writeConfigFiles(t, "[sessions]\npull = \"always\"\n", "")
		out, _, code := mainRun(t, "config", "check")
		if code == 0 || !strings.Contains(out, "sessions.pull") {
			t.Fatalf("bad sessions.pull = exit %d:\n%s", code, out)
		}
	})

	t.Run("shell completion offers --pull values", func(t *testing.T) {
		root := Root()
		cmd, _, err := root.Find([]string{"run"})
		if err != nil {
			t.Fatal(err)
		}
		vals, _ := completeRunArgs(cmd, []string{"--pull"}, "")
		joined := strings.Join(vals, "\n")
		for _, want := range []string{"ask", "auto", "never"} {
			if !strings.Contains(joined, want) {
				t.Errorf("completion for --pull missing %q in:\n%s", want, joined)
			}
		}
		eqVals, _ := completeRunArgs(cmd, nil, "--pull=a")
		eqJoined := strings.Join(eqVals, "\n")
		if !strings.Contains(eqJoined, "--pull=ask") || !strings.Contains(eqJoined, "--pull=auto") {
			t.Errorf("completion for --pull=a got:\n%s", eqJoined)
		}
	})
}

func TestOfferPullOnDetachModesAndPrompt(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	cmdGit := exec.CommandContext(context.Background(), "git", "-C", repo, "init", "-q", "-b", "main")
	if out, err := cmdGit.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}

	origProbe := probeLocalPullBundle
	origPull := runLocalPullBundle
	t.Cleanup(func() {
		probeLocalPullBundle = origProbe
		runLocalPullBundle = origPull
	})

	probeCalls := 0
	pullCalls := 0
	var lastPullOpt client.PullBundleOptions
	probeLocalPullBundle = func(_ context.Context, _ client.Host, _ *client.Session, opt client.PullBundleOptions) (client.PullBundleResult, error) {
		probeCalls++
		return client.PullBundleResult{
			Branch:   "main",
			Into:     opt.Into,
			Commits:  1,
			Dirty:    2,
			HasDirty: true,
		}, nil
	}
	runLocalPullBundle = func(_ context.Context, _ client.Host, _ *client.Session, opt client.PullBundleOptions) (client.PullBundleResult, error) {
		pullCalls++
		lastPullOpt = opt
		return client.PullBundleResult{
			Branch:   "main",
			Into:     opt.Into,
			Commits:  1,
			Dirty:    2,
			HasDirty: true,
		}, nil
	}

	baseOut := localAttachOutcome{
		Host:      client.Host{Name: "box"},
		Session:   client.Session{ID: "abcd2345", Name: "my-app"},
		LaptopDir: repo,
		Detached:  true,
	}
	wantBranch := brand.Name + "/my-app"

	// 1. --sync enabled skips pull completely.
	var stderr bytes.Buffer
	c := &cobra.Command{}
	c.SetErr(&stderr)
	outSync := baseOut
	outSync.SyncEnabled = true
	outSync.PullMode = api.PullModeAuto
	if err := offerPullOnDetach(context.Background(), c, outSync); err != nil {
		t.Fatal(err)
	}
	if probeCalls != 0 || pullCalls != 0 {
		t.Fatalf("--sync should skip pull, got probe=%d pull=%d", probeCalls, pullCalls)
	}

	// 2. --pull=never skips pull completely.
	outNever := baseOut
	outNever.PullMode = api.PullModeNever
	if err := offerPullOnDetach(context.Background(), c, outNever); err != nil {
		t.Fatal(err)
	}
	if probeCalls != 0 || pullCalls != 0 {
		t.Fatalf("--pull=never should skip pull, got probe=%d pull=%d", probeCalls, pullCalls)
	}

	// 3. --pull=auto pulls immediately into <brand>/my-app with IncludeDirty and prints one-line summary.
	stderr.Reset()
	outAuto := baseOut
	outAuto.PullMode = api.PullModeAuto
	if err := offerPullOnDetach(context.Background(), c, outAuto); err != nil {
		t.Fatal(err)
	}
	if probeCalls != 1 || pullCalls != 1 {
		t.Fatalf("--pull=auto got probe=%d pull=%d, want 1/1", probeCalls, pullCalls)
	}
	if lastPullOpt.Into != wantBranch || !lastPullOpt.IncludeDirty || !lastPullOpt.AllowForceIfLastQuarantine {
		t.Fatalf("unexpected PullBundleOptions: %+v", lastPullOpt)
	}
	if got := stderr.String(); !strings.Contains(got, "Pulled 1 commit and 2 uncommitted files into "+wantBranch) || !strings.Contains(got, "working tree unchanged") {
		t.Fatalf("--pull=auto summary = %q", got)
	}

	// 4. --pull=ask with input off prints one-line hint without pulling.
	stderr.Reset()
	t.Setenv(noInputEnv, "1")
	outAsk := baseOut
	outAsk.PullMode = api.PullModeAsk
	if err := offerPullOnDetach(context.Background(), c, outAsk); err != nil {
		t.Fatal(err)
	}
	if pullCalls != 1 {
		t.Fatalf("--pull=ask with no-input should not pull, got pullCalls=%d", pullCalls)
	}
	if got := stderr.String(); !strings.Contains(got, "1 commit and 2 uncommitted files") || !strings.Contains(got, "--include-dirty --into "+wantBranch) {
		t.Fatalf("--pull=ask no-input hint = %q", got)
	}

	// 5. Interactive terminal y/N prompt: default Enter declines; 'y' pulls.
	t.Setenv(noInputEnv, "")
	origHooks := activeLocalHooks
	t.Cleanup(func() { activeLocalHooks = origHooks })
	th := newTestHost(t)
	binDir := t.TempDir()
	fakeClaude := filepath.Join(binDir, "claude")
	_ = os.WriteFile(fakeClaude, []byte("#!/bin/sh\necho READY\nexec sleep 60\n"), 0o755)
	for _, rc := range []string{".profile", ".zprofile"} {
		_ = os.WriteFile(filepath.Join(th.h.Home, rc), []byte("export PATH=\""+binDir+":$PATH\"\n"), 0o644)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	origGetwd := agentGetwd
	agentGetwd = func() (string, error) { return repo, nil }
	t.Cleanup(func() { agentGetwd = origGetwd })
	activeLocalHooks = defaultLocalSessionHooks()

	// Answer Enter (default N) -> does not pull.
	term, done := inTerminal(t, "run", "--wall", "plain", "--pull", "ask", "claude")
	term.WaitFor("READY")
	term.Type("\x1c")
	term.WaitFor("Pull 1 commit and 2 uncommitted files from ")
	term.WaitFor("[y/N]")
	term.Type("\r")
	if err := wait(t, done); err != nil {
		t.Fatalf("interactive decline pull: %v\n%s", err, term.Output())
	}
	if pullCalls != 1 {
		t.Fatalf("Enter at y/N should not pull, got pullCalls=%d", pullCalls)
	}

	// Answer y -> pulls into <brand>/<name>.
	term, done = inTerminal(t, "run", "--wall", "plain", "--pull", "ask", "claude")
	term.WaitFor("READY")
	term.Type("\x1c")
	term.WaitFor("[y/N]")
	term.Type("y\r")
	if err := wait(t, done); err != nil {
		t.Fatalf("interactive accept pull: %v\n%s", err, term.Output())
	}
	if pullCalls != 2 {
		t.Fatalf("answering y should pull, got pullCalls=%d", pullCalls)
	}
}

func TestStopAndRmTerminateActiveMutagenSync(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock mutagen")
	}
	th := newTestHost(t)
	id1 := newSession(t, "sync-stop", "sleep", "60")
	id2 := newSession(t, "sync-rm", "sleep", "60")

	logPath := filepath.Join(t.TempDir(), "mutagen.log")
	mockBin := filepath.Join(t.TempDir(), "mock-mutagen")
	if err := os.WriteFile(mockBin, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+logPath+"'\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{id1, id2} {
		if _, err := mutagen.Start(context.Background(), mutagen.StartOptions{
			StateDir:        client.StateDir(),
			HostName:        "box",
			SessionID:       id,
			SessionName:     id,
			LaptopDir:       th.h.Home,
			RemoteWorkspace: "/work/" + id,
			RemoteHome:      "/home/agent",
			BinOverride:     mockBin,
			SkipSSHSetup:    true,
		}); err != nil {
			t.Fatalf("mutagen.Start(%s): %v", id, err)
		}
	}
	if got := mutagen.ListActive(client.StateDir()); len(got) != 2 {
		t.Fatalf("ListActive before stop/rm = %d, want 2", len(got))
	}

	okSaid(t, "stop", "box/"+id1)
	if got := mutagen.ListActive(client.StateDir()); len(got) != 1 || got[0].SessionID != id2 {
		t.Fatalf("ListActive after stop = %+v, want only %s", got, id2)
	}

	okSaid(t, "rm", "box/"+id2, "-y")
	if got := mutagen.ListActive(client.StateDir()); len(got) != 0 {
		t.Fatalf("ListActive after rm = %+v, want empty", got)
	}

	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, want := range []string{
		"sync terminate " + mutagen.SessionName("box", id1),
		"sync terminate " + mutagen.SessionName("box", id2),
		"daemon stop",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("mutagen log missing %q:\n%s", want, out)
		}
	}
}

func TestSyncStartFailureWarnsWithTryAndStillAttaches(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake agent")
	}
	th := newTestHost(t)
	binDir := t.TempDir()
	fakeClaude := filepath.Join(binDir, "claude")
	if err := os.WriteFile(fakeClaude, []byte("#!/bin/sh\necho ATTACHED_DESPITE_SYNC_FAIL\nexec sleep 60\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rc := range []string{".profile", ".zprofile"} {
		if err := os.WriteFile(filepath.Join(th.h.Home, rc), []byte("export PATH=\""+binDir+":$PATH\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	workDir := t.TempDir()
	origGetwd := agentGetwd
	agentGetwd = func() (string, error) { return workDir, nil }
	t.Cleanup(func() { agentGetwd = origGetwd })

	origHooks := activeLocalHooks
	var postOutcomes []localAttachOutcome
	activeLocalHooks = defaultLocalSessionHooks()
	activeLocalHooks.StartSync = func(_ context.Context, _ *cobra.Command, _ client.Host, _ client.Session, _ string) (localSyncHandle, error) {
		return nil, &client.UserError{
			Msg:  "could not start live two-way sync: handshake failed",
			Hint: "Run without --sync to pull changes on detach.",
			Code: "sync_failed",
		}
	}
	activeLocalHooks.PostAttach = func(_ context.Context, _ *cobra.Command, out localAttachOutcome) error {
		postOutcomes = append(postOutcomes, out)
		return nil
	}
	t.Cleanup(func() { activeLocalHooks = origHooks })

	term, done := inTerminal(t, "run", "--wall", "plain", "--sync", "claude")
	term.WaitFor("Warning: could not start live two-way sync")
	term.WaitFor("Try: Run without --sync")
	term.WaitFor("ATTACHED_DESPITE_SYNC_FAIL")
	term.Type("\x1c")
	if err := wait(t, done); err != nil {
		t.Fatalf("run --sync with failed sync start should still attach cleanly: %v\n%s", err, term.Output())
	}
	if len(postOutcomes) != 1 || postOutcomes[0].SyncEnabled {
		t.Fatalf("PostAttach outcomes = %+v, want 1 with SyncEnabled=false", postOutcomes)
	}
}
