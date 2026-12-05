package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/client/clienttest"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/keyread"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/provider"
	"github.com/iamlakshya/simstim/internal/schema"
)

type isolatedProvider struct {
	name string
	m    *clienttest.Machine
}

func (p isolatedProvider) Name() string { return p.name }

func (p isolatedProvider) Create(_ context.Context, req provider.Request) (client.Host, error) {
	return client.Host{Name: req.Name, Machine: &client.Machine{Provider: p.name, ID: p.name + "-" + req.Name}}, nil
}

func (p isolatedProvider) Open(client.Host) (client.Lifecycle, error) { return p.m, nil }

func TestMachineActionQuietUsesContextProviderAndStatusEscapesJSON(t *testing.T) {
	tr := &clienttest.Transport{}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	// Do NOT call client.RegisterProvider; wire only through app/withApp.
	p := isolatedProvider{name: "ctxonly", m: m}
	a := newApp(engine.Deps{
		Providers: []provider.Provider{p},
	}, localSessionHooks{})

	var out, errOut bytes.Buffer
	ctx := withIO(withApp(context.Background(), a), &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	})
	h := client.Host{
		Name:    "box",
		Machine: &client.Machine{Provider: "ctxonly", ID: "id-\u202e\x1b[31mevil"},
	}

	if err := machineActionQuiet(ctx, h, "stop"); err != nil {
		t.Fatalf("machineActionQuiet(stop) failed with context-wired provider: %v", err)
	}
	if err := machineActionQuiet(ctx, h, "start"); err != nil {
		t.Fatalf("machineActionQuiet(start) failed with context-wired provider: %v", err)
	}
	if err := machineAction(ctx, h, "status"); err != nil {
		t.Fatalf("machineAction(status): %v", err)
	}
	got := out.String()
	if !strings.Contains(got, `"state":"running"`) {
		t.Fatalf("status output missing compact state: %q", got)
	}
	if strings.Contains(got, "\u202e") || strings.Contains(got, "\x1b") {
		t.Fatalf("status output leaked unescaped bidi/control runes: %q", got)
	}
	if !strings.Contains(got, `\u202e`) || !strings.Contains(got, `\u001b`) {
		t.Fatalf("status output missing jsonSafe escapes: %q", got)
	}
}

func TestDebugProfileHonorsCommandCancellation(t *testing.T) {
	th := newTestHost(t)
	conn, err := client.Dial(context.Background(), th.ch, false)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := conn.NewSession(context.Background(), client.NewArgs{
		Agent: "shell",
		Argv:  []string{"/bin/sh", "-c", "sleep 30"},
		Cwd:   th.h.Home,
		Cols:  80,
		Rows:  24,
	})
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(250 * time.Millisecond)
		cancel()
	}()

	cmd := Root()
	var out, errOut bytes.Buffer
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"debug", "profile", "box/" + sess.ID, "cpu", "--for", "5s", "--json"})

	start := time.Now()
	err = cmd.ExecuteContext(ctx)
	elapsed := time.Since(start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("debug profile err = %v, want context.Canceled (elapsed=%s)", err, elapsed)
	}
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("debug profile took %s after cancel, want prompt cancellation", elapsed)
	}
}

func TestOldFlagAliasMarksTargetChanged(t *testing.T) {
	cmd := newCmd()
	if err := cmd.ParseFlags([]string{"-d", "/destination", "--seed", "."}); err != nil {
		t.Fatalf("ParseFlags: %v", err)
	}
	if !cmd.Flags().Changed("dir") {
		t.Fatal("new -d /destination left cmd.Flags().Changed(\"dir\") == false")
	}
	got, err := cmd.Flags().GetString("dir")
	if err != nil || got != "/destination" {
		t.Fatalf("dir = (%q, %v), want (/destination, nil)", got, err)
	}
}

func TestAnswerBuffersEnforceSizeLimit(t *testing.T) {
	t.Run("plain readLineOf rejects oversize stream without newline", func(t *testing.T) {
		oversize := strings.Repeat("x", maxAnswerBytes+16)
		_, err := readLineOf(context.Background(), strings.NewReader(oversize), io.Discard, "", false)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "answer_too_long" || ue.Kind != client.KindUsage {
			t.Fatalf("readLineOf oversize err = %v, want UserError answer_too_long", err)
		}
	})

	t.Run("plain readLineOf accepts exact maxAnswerBytes with CRLF", func(t *testing.T) {
		exact := strings.Repeat("a", maxAnswerBytes) + "\r\n"
		got, err := readLineOf(context.Background(), strings.NewReader(exact), io.Discard, "", false)
		if err != nil {
			t.Fatalf("readLineOf exact max err = %v", err)
		}
		if got != exact {
			t.Fatalf("readLineOf exact max len = %d, want %d", len(got), len(exact))
		}
	})

	t.Run("lineEditor rejects repeated pastes exceeding maxAnswerBytes", func(t *testing.T) {
		var e lineEditor
		chunk := strings.Repeat("p", maxAnswerBytes/2+1)
		e.key(keyread.Key{Kind: keyread.Paste, Text: chunk})
		if e.tooLong {
			t.Fatal("first half-size paste unexpectedly flagged tooLong")
		}
		e.key(keyread.Key{Kind: keyread.Paste, Text: chunk})
		if !e.tooLong {
			t.Fatal("second paste pushing past maxAnswerBytes did not flag tooLong")
		}
	})

	t.Run("lineEditor rejects rune past maxAnswerBytes and accounts for erase", func(t *testing.T) {
		var e lineEditor
		e.key(keyread.Key{Kind: keyread.Paste, Text: strings.Repeat("a", maxAnswerBytes)})
		if e.tooLong {
			t.Fatal("exact max paste flagged tooLong")
		}
		e.key(keyread.Key{Kind: keyread.Backspace})
		e.key(keyread.Key{Kind: keyread.Rune, Rune: 'b'})
		if e.tooLong {
			t.Fatal("replacing erased byte at exact max flagged tooLong")
		}
		e.key(keyread.Key{Kind: keyread.Rune, Rune: 'c'})
		if !e.tooLong {
			t.Fatal("rune exceeding maxAnswerBytes did not flag tooLong")
		}
	})
}

func TestAgentsLoginTokenDistinguishesNoTerminalFromNoInput(t *testing.T) {
	hosttest.New(t)
	// Without --no-input and with non-TTY stdin/stderr -> exit 2 (no_terminal).
	var ue *client.UserError
	_, _, err := runApart(t, "agents", "login", "claude", "--token")
	if !errors.As(err, &ue) || ue.Code != "no_terminal" || ue.Kind != client.KindUsage {
		t.Fatalf("non-TTY without --no-input = %v, want no_terminal (KindUsage)", err)
	}
	// With --no-input -> exit 4 (needs_terminal, KindNeedsAnswer).
	ue = nil
	_, _, err = runApart(t, "agents", "login", "claude", "--token", "--no-input")
	if !errors.As(err, &ue) || ue.Code != "needs_terminal" || ue.Kind != client.KindNeedsAnswer {
		t.Fatalf("--no-input = %v, want needs_terminal (KindNeedsAnswer)", err)
	}
}

func TestExecAndRunHintsQuoteAndValidateInputAndExecUsesIsWalled(t *testing.T) {
	t.Run("exec missing command uses typedAddress", func(t *testing.T) {
		hosttest.New(t)
		var ue *client.UserError
		_, _, err := runApart(t, "exec", "box/a; id")
		if !errors.As(err, &ue) || ue.Code != "missing_command" {
			t.Fatalf("exec bad target err = %v", err)
		}
		if strings.Contains(ue.Hint, "box/a; id") || !strings.Contains(ue.Hint, "<host>/<ID>") {
			t.Fatalf("exec Hint leaked raw shell syntax: %q", ue.Hint)
		}
	})

	t.Run("run misplaced agent flag quotes arguments and rejects controls", func(t *testing.T) {
		hosttest.New(t)
		var ue *client.UserError
		_, _, err := runApart(t, "run", "-p", "hello world; id", "claude")
		if !errors.As(err, &ue) || ue.Code != "unknown_flag" {
			t.Fatalf("run misplaced flag err = %v", err)
		}
		want := brand.Name + " run claude -p 'hello world; id'"
		if ue.Hint != want {
			t.Fatalf("run Hint = %q, want %q", ue.Hint, want)
		}

		// Without an identifiable agent, fall back to help instead of inventing one.
		ue = nil
		_, _, err = runApart(t, "run", "-p", "hello world; id")
		if !errors.As(err, &ue) || ue.Code != "unknown_flag" {
			t.Fatalf("run misplaced flag without agent err = %v", err)
		}
		if ue.Hint != brand.Name+" run --help" {
			t.Fatalf("run Hint without agent = %q, want %q", ue.Hint, brand.Name+" run --help")
		}

		ue = nil
		_, _, err = runApart(t, "run", "-p", "bad\x1b[31m", "claude")
		if !errors.As(err, &ue) || ue.Code != "unknown_flag" {
			t.Fatalf("run control flag err = %v", err)
		}
		if strings.Contains(ue.Hint, "bad") || !strings.Contains(ue.Hint, "--help") {
			t.Fatalf("run Hint should fall back to help on control input, got %q", ue.Hint)
		}
	})

	t.Run("exec uses api.IsWalled so Driver=none is rejected", func(t *testing.T) {
		withFake(t, []client.Session{{
			ID:    "abcd2345",
			Name:  "s1",
			Alive: true,
			Wall:  &api.WallInfo{Level: api.LevelProcess, Driver: api.LevelNone},
		}})
		if err := client.SaveHosts(context.Background(), []client.Host{{
			Name:    "box",
			Machine: &client.Machine{Provider: "fake", ID: "fake-box"},
		}}); err != nil {
			t.Fatal(err)
		}
		var ue *client.UserError
		_, _, err := runApart(t, "exec", "box/abcd2345", "--", "true")
		if !errors.As(err, &ue) || ue.Code != "not_walled" {
			t.Fatalf("exec with Driver=none err = %v, want not_walled", err)
		}
	})
}

func TestRunRejectsBrokenConfigStrictSettings(t *testing.T) {
	hosttest.New(t)
	if err := client.SaveHosts(context.Background(), []client.Host{{Name: "box", SSH: "box"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(client.ConfigDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// Malformed TOML that would silently drop [lock] under permissive LoadSettings.
	if err := os.WriteFile(filepath.Join(client.ConfigDir(), "config.toml"), []byte("[lock\ndeny = [\"evil.example\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var ue *client.UserError
	_, _, err := runApart(t, "run", "--host", "box", "claude")
	if !errors.As(err, &ue) || ue.Code != "bad_config" {
		t.Fatalf("run with broken config.toml err = %v, want bad_config", err)
	}
	if _, err := resolveAgentTargetRes(Root(), "claude", ""); err == nil {
		t.Fatal("resolveAgentTargetRes succeeded with broken config.toml, want strict error")
	}
}

func TestTryReuseFolderSessionDrainsPendingPolicy(t *testing.T) {
	th := newTestHost(t)
	conn, err := client.Dial(context.Background(), th.ch, false)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := conn.NewSession(context.Background(), client.NewArgs{
		Agent: "shell",
		Argv:  []string{"/bin/sh", "-c", "sleep 30"},
		Cwd:   th.h.Home,
		Cols:  80,
		Rows:  24,
	})
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}

	enable := true
	if err := client.MarkPolicyPending([]string{th.ch.Name}, true, &enable); err != nil {
		t.Fatal(err)
	}
	if pf, err := client.LoadPolicyPending(); err != nil || !pf.Hosts[th.ch.Name].Layers {
		t.Fatalf("expected pending policy before reuse: pf=%+v err=%v", pf, err)
	}

	sh, _ := agents.Find("shell")
	cmd := Root()
	cmd.SetContext(context.Background())
	reused, err := tryReuseFolderSession(cmd, th.ch, sh, th.h.Home, client.FolderSession{
		Folder:    th.h.Home,
		Agent:     sh.Kind,
		Host:      th.ch.Name,
		SessionID: sess.ID,
		Name:      sess.Name,
	}, "", "")
	if err != nil || reused == nil || reused.ID != sess.ID {
		t.Fatalf("tryReuseFolderSession = (%+v, %v), want session %s", reused, err, sess.ID)
	}
	if pf, err := client.LoadPolicyPending(); err != nil || pf.Hosts[th.ch.Name].Host != "" {
		t.Fatalf("tryReuseFolderSession left pending lockdown/policy undrained: pf=%+v err=%v", pf, err)
	}
}

type failingStopSyncHandle struct {
	err     error
	stopped bool
}

func (f *failingStopSyncHandle) Stop(context.Context) error {
	f.stopped = true
	return f.err
}

func TestAttachAgentSessionWarnsOnSyncStopFailureAndPreservesResult(t *testing.T) {
	hosttest.New(t)
	handle := &failingStopSyncHandle{err: errors.New("mutagen terminate failed: daemon busy")}
	a := newApp(engine.Deps{}, localSessionHooks{
		StartSync: func(context.Context, *cobra.Command, client.Host, client.Session, string) (localSyncHandle, error) {
			return handle, nil
		},
	})
	var errOut bytes.Buffer
	cmd := Root()
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(io.Discard)
	cmd.SetErr(&errOut)
	cmd.SetContext(withIO(withApp(context.Background(), a), &IOStreams{
		In:     strings.NewReader(""),
		Out:    io.Discard,
		ErrOut: &errOut,
	}))
	sh, _ := agents.Find("shell")
	err := attachAgentSession(cmd, client.Host{Name: "box"}, client.Session{ID: "abcd2345", Name: "work"}, sh, t.TempDir(), "never", true, false)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "no_terminal" {
		t.Fatalf("attachAgentSession err = %v, want preserved attach no_terminal error", err)
	}
	if !handle.stopped {
		t.Fatal("syncHandle.Stop was not called")
	}
	if !strings.Contains(errOut.String(), "mutagen terminate failed: daemon busy") || !strings.Contains(errOut.String(), "mutagen sync terminate") {
		t.Fatalf("stderr missing sync stop warning with concrete recovery Try hint:\n%s", errOut.String())
	}
}

func TestRememberFolderSessionOrWarnReportsImmutableAddressOnError(t *testing.T) {
	hosttest.New(t)
	// Block folder-sessions.json with a directory so saving fails cleanly.
	blocking := filepath.Join(client.StateDir(), "folder-sessions.json")
	if err := os.MkdirAll(blocking, 0o700); err != nil {
		t.Fatal(err)
	}
	var errOut bytes.Buffer
	cmd := Root()
	cmd.SetErr(&errOut)
	cmd.SetContext(withIO(context.Background(), &IOStreams{
		In:     strings.NewReader(""),
		Out:    io.Discard,
		ErrOut: &errOut,
	}))
	rememberFolderSessionOrWarn(cmd, client.FolderSession{
		Folder:    t.TempDir(),
		Agent:     "claude",
		Host:      "box",
		SessionID: "abcd2345",
		Name:      "proj",
	})
	got := errOut.String()
	if !strings.Contains(got, "Warning:") || !strings.Contains(got, "box/abcd2345") || !strings.Contains(got, "Try:") {
		t.Fatalf("rememberFolderSessionOrWarn stderr = %q, want Warning + box/abcd2345 + Try:", got)
	}
}

func TestAddressResolutionAndCompletionsUseInjectedStoreAndProviders(t *testing.T) {
	hosttest.New(t) // default store has no host named "iso"
	isoRoot := t.TempDir()
	isoStore := client.NewStore(client.Roots{
		ConfigDir: filepath.Join(isoRoot, "config"),
		CacheDir:  filepath.Join(isoRoot, "cache"),
		StateDir:  filepath.Join(isoRoot, "state"),
		HomeDir:   isoRoot,
	})
	tr := &clienttest.Transport{Sessions: []client.Session{{ID: "abcd2345", Name: "s1", Alive: true}}}
	m := clienttest.NewMachine(client.MachineRunning, tr)
	if err := isoStore.SaveHosts(context.Background(), []client.Host{{
		Name:    "iso",
		Machine: &client.Machine{Provider: "iso-prov", ID: "iso-1"},
	}}); err != nil {
		t.Fatal(err)
	}
	a := newApp(engine.Deps{
		Store:     isoStore,
		Providers: []provider.Provider{isolatedProvider{name: "iso-prov", m: m}},
	}, localSessionHooks{})

	cmd := Root()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetContext(withIO(withApp(context.Background(), a), &IOStreams{
		In:     strings.NewReader(""),
		Out:    &out,
		ErrOut: &errOut,
	}))

	// Trimmed whitespace and injected Store work identically to engine.
	addr, err := resolveAddress(cmd, " iso/s1 ", false)
	if err != nil || addr.host.Name != "iso" || addr.ref != "s1" {
		t.Fatalf("resolveAddress(iso/s1) = (%+v, %v), want host=iso ref=s1", addr, err)
	}
	if _, _, _, err := resolveEventsTarget(cmd, []string{"iso/s1"}, false); err != nil {
		t.Fatalf("resolveEventsTarget(iso/s1) with injected Store failed: %v", err)
	}
	hosts, _ := completeHosts(cmd, nil, "")
	if len(hosts) != 1 || !strings.HasPrefix(hosts[0], "iso\t") {
		t.Fatalf("completeHosts with injected Store = %v, want [iso...]", hosts)
	}
	provs, _ := completeProviders(cmd, nil, "")
	if len(provs) != 1 || provs[0] != "iso-prov" {
		t.Fatalf("completeProviders with injected Providers = %v, want [iso-prov]", provs)
	}
	h, err := agentHost(cmd, []string{"claude"}, "")
	if err != nil || h.Name != "iso" {
		t.Fatalf("agentHost with injected Store = (%+v, %v), want iso", h, err)
	}
	// config path uses storeOf(cmd).ConfigDir().
	pathCmd, _, err := cmd.Find([]string{"config", "path"})
	if err != nil {
		t.Fatal(err)
	}
	pathCmd.SetOut(&out)
	pathCmd.SetErr(&errOut)
	pathCmd.SetContext(cmd.Context())
	if err := pathCmd.RunE(pathCmd, nil); err != nil {
		t.Fatalf("config path: %v", err)
	}
	if !strings.Contains(out.String(), isoStore.ConfigDir()) {
		t.Fatalf("config path output = %q, want %q", out.String(), isoStore.ConfigDir())
	}
}

func TestAlertEventHelpAndCompletionMatchCanonicalCatalogue(t *testing.T) {
	root := Root()
	setCmd, _, err := root.Find([]string{"host", "alerts", "set"})
	if err != nil {
		t.Fatal(err)
	}
	f := setCmd.Flags().Lookup("events")
	if f == nil {
		t.Fatal("host alerts set missing --events flag")
	}
	wantNames := api.AlertEventNames()
	for _, name := range wantNames {
		if !strings.Contains(f.Usage, name) {
			t.Errorf("--events usage %q missing canonical event %q", f.Usage, name)
		}
	}
	if len(alertEventItems) != len(wantNames) {
		t.Fatalf("len(alertEventItems) = %d, want %d", len(alertEventItems), len(wantNames))
	}
	seen := make(map[string]bool, len(alertEventItems))
	for i, it := range alertEventItems {
		if it.val != wantNames[i] {
			t.Errorf("alertEventItems[%d] = %q, want %q", i, it.val, wantNames[i])
		}
		if seen[it.val] {
			t.Errorf("duplicate alertEventItems entry %q", it.val)
		}
		seen[it.val] = true
	}
}

func TestCompleteRunArgsRespectsAgentBoundaryAndLocalFlags(t *testing.T) {
	completionFixture(t)
	cmd := subcommand(Root(), "run")
	if cmd == nil {
		t.Fatal("run command missing")
	}
	// After the agent name or "--", tool flags like --host/--wall/--pull must
	// not complete host/wall/pull values for the agent's own arguments.
	for _, tc := range []struct {
		name       string
		args       []string
		toComplete string
	}{
		{"after agent --host space", []string{"claude", "--host"}, ""},
		{"after agent --host=", []string{"claude"}, "--host="},
		{"after agent --wall space", []string{"claude", "--wall"}, ""},
		{"after agent --pull=", []string{"claude"}, "--pull="},
		{"after -- separator", []string{"--", "--host"}, ""},
	} {
		vals, dir := completeRunArgs(cmd, tc.args, tc.toComplete)
		if len(vals) != 0 || dir != cobra.ShellCompDirectiveDefault {
			t.Errorf("%s: got (%v, %v), want (empty, Default)", tc.name, vals, dir)
		}
	}
	// Before the agent name, --host completes saved hosts + auto.
	hosts, _ := completeRunArgs(cmd, []string{"--host"}, "")
	if joined := strings.Join(hosts, "\n"); !strings.Contains(joined, "atlas\t") || !strings.Contains(joined, "auto\t") {
		t.Errorf("completeRunArgs(--host '') = %v, want atlas and auto", hosts)
	}
	// Before the agent name, completeRunArgs defers flag completion to Cobra
	// so every non-hidden local flag is emitted exactly once by __complete.
	flags, dir := completeRunArgs(cmd, nil, "--")
	if len(flags) != 0 || dir != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("completeRunArgs(nil, '--') = (%v, %v), want (empty, NoFileComp)", flags, dir)
	}
	out, errOut, err := runApart(t, cobra.ShellCompRequestCmd, "run", "--")
	if err != nil || !isQuietCompStderr(errOut) {
		t.Fatalf("__complete run --: err=%v stderr=%q", err, errOut)
	}
	for _, want := range []string{"--host\t", "--new\t", "--continue\t", "--wall\t", "--pull\t", "--sync\t", "--setup-script\t", "--no-setup-script\t"} {
		if got := strings.Count(out, want); got != 1 {
			t.Errorf("__complete run -- count(%q) = %d, want 1 in:\n%s", want, got, out)
		}
	}
}

func TestOldNamesOfSubcommandSuggestions(t *testing.T) {
	newTestHost(t)
	root := Root()
	if hostSet := findPath(root, "host", "set"); !strings.Contains(strings.Join(oldNamesOf(hostSet), ","), "idle") {
		t.Errorf("oldNamesOf(host set) = %v, want idle", oldNamesOf(hostSet))
	}
	if hostRm := findPath(root, "host", "rm"); !strings.Contains(strings.Join(oldNamesOf(hostRm), ","), "destroy") {
		t.Errorf("oldNamesOf(host rm) = %v, want destroy", oldNamesOf(hostRm))
	}
	gotIdle, code := lineErr(t, "host", "idl")
	if code != 2 || !strings.Contains(gotIdle, `Did you mean "set"?`) {
		t.Errorf("host idl = exit %d:\n%s", code, gotIdle)
	}
	gotDestroy, code := lineErr(t, "host", "destro", "box")
	if code != 2 || !strings.Contains(gotDestroy, `Did you mean "rm"?`) || !strings.Contains(gotDestroy, "Try: "+brand.Name+" host rm box") {
		t.Errorf("host destro box = exit %d:\n%s", code, gotDestroy)
	}
}

func TestDoctorMarkdownReportsHostFixesFailure(t *testing.T) {
	_, tr := withFake(t, nil)
	tr.Features = []string{"doctor.fix"}
	tr.Answers = map[string]any{
		"doctor": api.HostInfo{
			Hostname: "prod-fix-host.corp.example",
			User:     "bob",
			Distro:   "Debian 13",
			OS:       "linux",
			Arch:     "amd64",
			CPUs:     2,
			MemTotal: 4 << 30,
			DiskFree: 10 << 30,
			Version:  "0.2.0",
		},
	}
	tr.Fail("doctor.fix", &proto.Error{
		Code:    "bad_request",
		Message: "fix probe timed out on prod-fix-host.corp.example",
		Hint:    "retry",
	})
	if err := client.SaveHosts(context.Background(), []client.Host{{
		Name:    "prod-fix-box",
		Machine: &client.Machine{Provider: "fake", ID: "fake-fix"},
	}}); err != nil {
		t.Fatal(err)
	}
	out, errOut, err := runApart(t, "doctor", "--format", "markdown", "--host", "prod-fix-box")
	if err != nil {
		t.Fatalf("doctor --format markdown: %v\nstderr:\n%s", err, errOut)
	}
	if !strings.Contains(out, "Pending host fixes: unavailable (fix probe timed out on <host-") {
		t.Errorf("markdown missing redacted HostFixes error note:\n%s", out)
	}
	if strings.Contains(out, "prod-fix-host.corp.example") {
		t.Errorf("markdown leaked hostname in HostFixes error:\n%s", out)
	}
}

func TestFixesErrorDataUsesSchemaFix(t *testing.T) {
	ce := fixesCancelled(nil, context.Canceled)
	var cancelErr *cancelError
	if !errors.As(ce, &cancelErr) {
		t.Fatalf("fixesCancelled err = %T, want *cancelError", ce)
	}
	if string(cancelErr.data) != `{"fixes":[]}` {
		t.Errorf("fixesCancelled(nil) data = %s, want {\"fixes\":[]}", cancelErr.data)
	}

	_, err := applyAll([]api.Fix{{ID: "linger", Problem: "linger off"}}, func([]string) ([]api.Fix, error) {
		return []api.Fix{{ID: "linger", Problem: "linger off", Error: "needs root"}}, nil
	})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "fix_failed" {
		t.Fatalf("applyAll err = %v, want fix_failed", err)
	}
	var payload struct {
		Fixes []schema.Fix `json:"fixes"`
	}
	if err := json.Unmarshal(ue.Data, &payload); err != nil {
		t.Fatalf("unmarshal applyAll Data (%s): %v", ue.Data, err)
	}
	if len(payload.Fixes) != 1 || payload.Fixes[0].ID != "linger" || payload.Fixes[0].Error != "needs root" {
		t.Errorf("payload.Fixes = %+v", payload.Fixes)
	}
}

func TestSentenceHelpersUTF8Safe(t *testing.T) {
	if got := sentenceCase("über"); got != "Über" || !utf8.ValidString(got) {
		t.Errorf("sentenceCase(über) = %q (valid=%v), want Über", got, utf8.ValidString(got))
	}
	if got := sentence("über"); got != "Über." || !utf8.ValidString(got) {
		t.Errorf("sentence(über) = %q (valid=%v), want Über.", got, utf8.ValidString(got))
	}
	if got := sentenceCase(""); got != "" {
		t.Errorf("sentenceCase('') = %q, want empty", got)
	}
	if got := sentence(""); got != "" {
		t.Errorf("sentence('') = %q, want empty", got)
	}
}
