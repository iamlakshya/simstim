package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestSendWaitDoesNotClampToSixtySeconds(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "web", "sleep", "60")

	for _, tc := range []struct {
		name    string
		timeout time.Duration
	}{
		{name: "15m", timeout: 15 * time.Minute},
		{name: "unlimited", timeout: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := sendCmd()
			ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
			cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))
			if err := cmd.Flags().Set("wait", "idle"); err != nil {
				t.Fatal(err)
			}
			var gotHasDeadline bool
			var gotTimeout time.Duration
			err := runSendWith(cmd, []string{"box/" + id, "echo ok"}, false, "idle", tc.timeout, false,
				func(ctx context.Context, _ client.Host, _ *client.Conn, _ string, opts client.WaitOptions) (client.Session, error) {
					_, gotHasDeadline = ctx.Deadline()
					gotTimeout = opts.Timeout
					if err := opts.BeforeWait(ctx); err != nil {
						return client.Session{}, err
					}
					return *opts.Initial, nil
				})
			if err != nil {
				t.Fatalf("runSendWith(%s): %v", tc.name, err)
			}
			if gotHasDeadline {
				t.Fatalf("runSendWith(%s) passed a context with an inherited deadline (withSession 60s clamp)", tc.name)
			}
			if gotTimeout != tc.timeout {
				t.Fatalf("WaitOptions.Timeout = %v, want %v", gotTimeout, tc.timeout)
			}
		})
	}
}

func TestWaitAndSendMissingFlagHintsKeepTypedAddress(t *testing.T) {
	id := "abcd2345"
	if got, code := lineErr(t, "wait", "box/"+id); code != 2 || !strings.Contains(got, brand.Name+" wait box/"+id+" --until idle") {
		t.Errorf("wait box/%s missing --until: exit %d\n%s", id, code, got)
	}
	if got, code := lineErr(t, "wait", "-"); code != 2 || !strings.Contains(got, brand.Name+" wait - --until idle") {
		t.Errorf("wait - missing --until: exit %d\n%s", code, got)
	}
	if got, code := lineErr(t, "send", "box/"+id, "run tests", "--timeout", "1m"); code != 2 || !strings.Contains(got, brand.Name+" send box/"+id+" 'run tests' --wait idle --timeout 10m") {
		t.Errorf("send --timeout without --wait: exit %d\n%s", code, got)
	}
}

func TestArgsErrorSkipsPrecedingOptionalTokens(t *testing.T) {
	root := &cobra.Command{Use: brand.Name}
	cmd := &cobra.Command{
		Use:     "exec <host>/<session> [--timeout <duration>] -- <command>…",
		Example: "  " + brand.Name + " exec my-vps/auth-fix -- git status",
	}
	root.AddCommand(cmd)
	err := argsError(cmd, nil)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "missing_argument" {
		t.Fatalf("argsError(0 args) = %#v, want missing_argument", err)
	}
	if want := "exec needs <host>/<session> -- <command>…"; ue.Msg != want {
		t.Fatalf("argsError(0 args) Msg = %q, want %q", ue.Msg, want)
	}
	if strings.Contains(ue.Msg, "--timeout") {
		t.Fatalf("argsError(0 args) included optional token: %q", ue.Msg)
	}

	err = argsError(cmd, []string{"box/abcd2345"})
	if !errors.As(err, &ue) || ue.Msg != "exec needs -- <command>…" {
		t.Fatalf("argsError(1 arg) = %#v, want 'exec needs -- <command>…'", err)
	}
}

func TestPrintStopTextUsesSessionCommandAndFormatsUnnamedAndDirtyHost(t *testing.T) {
	run := func(hostName string, res *client.StopResult) string {
		var errBuf bytes.Buffer
		cmd := stopCmd()
		ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errBuf}
		attachIO(cmd, ios)
		cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))
		printStopText(cmd, hostName, res)
		return errBuf.String()
	}

	// 1. Multi-session primary with a control character in raw ID must fall back
	// to lsOf(host) via sessionCommand instead of printing a cleaned ID.
	multi := run("box", &client.StopResult{
		Session: client.Session{ID: "ab\x1bcd23", Name: "web"},
		Sessions: []client.Session{
			{ID: "ab\x1bcd23", Name: "web"},
			{ID: "efgh6789", Name: ""},
		},
	})
	if strings.Contains(multi, "resume box/abcd23") {
		t.Fatalf("printStopText printed cleaned ID in runnable resume command:\n%s", multi)
	}
	if !strings.Contains(multi, "Resume it with "+brand.Name+" ls box.") {
		t.Fatalf("printStopText did not fall back to lsOf(box):\n%s", multi)
	}
	if strings.Contains(multi, "  (") {
		t.Fatalf("printStopText printed empty name with leading space:\n%s", multi)
	}

	// 2. Unnamed single session prints without leading space, and dirty host is cleaned.
	unnamed := run("box\x1b[31m", &client.StopResult{
		Session: client.Session{ID: "abcd2345", Name: ""},
	})
	if strings.Contains(unnamed, "\x1b") {
		t.Fatalf("printStopText leaked raw ANSI escape from hostName:\n%q", unnamed)
	}
	if strings.Contains(unnamed, "Stopped  (abcd2345)") || strings.Contains(unnamed, " (abcd2345)") {
		t.Fatalf("printStopText misformatted unnamed session:\n%q", unnamed)
	}
	if !strings.Contains(unnamed, "Stopped abcd2345 on box") || !strings.Contains(unnamed, "Resume it with "+brand.Name+" ls.") {
		t.Fatalf("printStopText unnamed output = %q", unnamed)
	}
}

func TestValidateNewCountRejectsExcessiveCount(t *testing.T) {
	newTestHost(t)
	for _, n := range []string{"65", "1000000000000"} {
		got, code := lineErr(t, "new", "box", "--count", n, "--detach")
		if code != 2 || !strings.Contains(got, "exceeds the maximum") {
			t.Errorf("new --count %s: exit %d\n%s", n, code, got)
		}
	}
}

func TestLoadSettingsPairStrictMatchesSeparateReads(t *testing.T) {
	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("[sandbox]\npreset = \"locked\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := client.NewStore(client.Roots{ConfigDir: cfgDir, StateDir: t.TempDir(), CacheDir: t.TempDir()})
	merged, raw, err := loadStrictSettingsPair(st)
	if err != nil {
		t.Fatalf("loadStrictSettingsPair: %v", err)
	}
	if raw.Sandbox.Preset != "locked" || merged.Sandbox.Preset != "locked" {
		t.Fatalf("preset mismatch: merged=%q raw=%q", merged.Sandbox.Preset, raw.Sandbox.Preset)
	}
	if raw.Attach.DetachKey != "" {
		t.Fatalf("raw settings unexpectedly filled default DetachKey=%q", raw.Attach.DetachKey)
	}
	if merged.Attach.DetachKey == "" {
		t.Fatal("merged settings did not fill default DetachKey")
	}
}

func TestFinishNewNonTTYExecPreservesAndReportsCleanupFailure(t *testing.T) {
	for _, rm := range []bool{false, true} {
		name := "stop"
		if rm {
			name = "rm"
		}
		t.Run(name, func(t *testing.T) {
			var errBuf bytes.Buffer
			cmd := newCmd()
			ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: &errBuf}
			attachIO(cmd, ios)
			cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))

			execErr := &client.UserError{Msg: "command stream broke", Hint: "Try again.", Code: "exec_failed", Kind: client.KindFailed}
			cleanErr := &engine.Error{Code: "unreachable", Kind: client.KindFailed, Message: "host unreachable during cleanup"}
			err := finishNewNonTTYExecWith(
				cmd,
				client.Host{Name: "box"},
				&client.Session{ID: "abcd2345", Name: "ci"},
				[]string{"echo", "hello world"},
				nil,
				rm,
				func(context.Context, client.Host, *client.Session, string, map[string]string, io.Reader, io.Writer, io.Writer) (int, error) {
					return 1, execErr
				},
				func(*cobra.Command, client.Host, string) error {
					return cleanErr
				},
			)
			if !errors.Is(err, execErr) {
				t.Fatalf("err = %v, want to preserve execErr", err)
			}
			if !errors.Is(err, cleanErr) {
				t.Fatalf("err = %v, want to preserve cleanErr", err)
			}
			if errBuf.Len() != 0 {
				t.Fatalf("finishNewNonTTYExecWith printed to stderr instead of returning one combined error:\n%s", errBuf.String())
			}
			rep := describe(err, cmd)
			if rep.code != "exec_failed" || rep.kind != client.KindFailed {
				t.Fatalf("describe = %+v, want exec_failed/KindFailed", rep)
			}
			if !strings.Contains(rep.msg, "command stream broke") || !strings.Contains(rep.msg, "box/abcd2345") || !strings.Contains(rep.msg, "host unreachable during cleanup") {
				t.Fatalf("describe.msg = %q, want both execErr, box/abcd2345, and cleanErr", rep.msg)
			}
		})
	}
}

func TestResolveInSessionHostMismatchHintQuotesSuffixAndDropsUsePrefix(t *testing.T) {
	cmd := newCmd()
	_, err := resolveInSession(context.Background(), cmd, nil, "mybox", "other/task; touch marker")
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "host_mismatch" {
		t.Fatalf("resolveInSession err = %#v, want host_mismatch", err)
	}
	want := brand.Name + " new mybox --in 'task; touch marker'"
	if ue.Hint != want {
		t.Fatalf("host_mismatch Hint = %q, want %q", ue.Hint, want)
	}

	_, err = resolveInSession(context.Background(), cmd, nil, "mybox", "other/--flag")
	if !errors.As(err, &ue) || ue.Hint != brand.Name+" new mybox --in <session>" {
		t.Fatalf("host_mismatch flag-like Hint = %#v, want placeholder", ue)
	}
}

func TestJoinShellCommandUsesClientShellQuote(t *testing.T) {
	got := joinShellCommand([]string{"echo", "hello world", "it's"})
	want := strings.Join([]string{client.ShellQuote("echo"), client.ShellQuote("hello world"), client.ShellQuote("it's")}, " ")
	if got != want {
		t.Fatalf("joinShellCommand = %q, want %q", got, want)
	}
}

func TestRunShellUsesEngineInjectedStoreNotDefaultStore(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "web", "sleep", "60")

	// Global DefaultStore configures /bin/bash; isolated Store configures /bin/sh.
	if err := os.WriteFile(client.SettingsPath(), []byte("[sandbox]\nshell = \"/bin/bash\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	isoCfg := t.TempDir()
	if err := os.WriteFile(filepath.Join(isoCfg, "config.toml"), []byte("[sandbox]\nshell = \"/bin/sh\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hostsRaw, err := os.ReadFile(client.HostsPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(isoCfg, "hosts.toml"), hostsRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	st := client.NewStore(client.Roots{ConfigDir: isoCfg, StateDir: t.TempDir(), CacheDir: t.TempDir()})
	a := newApp(engine.Deps{Store: st}, activeLocalHooks)

	var out, errOut bytes.Buffer
	ios := &IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
	root := rootWithAppAndIO(a, ios)
	root.SetArgs([]string{"shell", "box/" + id, "--detach", "--json"})
	if err := root.ExecuteContext(withIO(withApp(context.Background(), a), ios)); err != nil {
		t.Fatalf("shell --detach --json failed: %v\nstderr=%s", err, errOut.String())
	}
	var sess schema.Session
	if err := json.Unmarshal(out.Bytes(), &sess); err != nil {
		t.Fatalf("decode shell --json: %v\n%s", err, out.String())
	}
	m, err := host.LoadManifest(sess.ID)
	if err != nil {
		t.Fatalf("LoadManifest(%s): %v", sess.ID, err)
	}
	if len(m.Agent.Argv) == 0 || m.Agent.Argv[0] != "/bin/sh" {
		t.Fatalf("shell manifest Argv = %v, want /bin/sh from injected Store (not /bin/bash from DefaultStore)", m.Agent.Argv)
	}
}

func TestStoppedHostMatchesUnreachableCodeNotMessageText(t *testing.T) {
	script := filepath.Join(t.TempDir(), "prov.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho '{\"state\":\"stopped\"}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := client.Host{Name: "box", Provider: &client.Provider{Script: script}}

	// Matches Code: "unreachable" even when Msg does not start with "cannot reach".
	err := stoppedHost(context.Background(), h, &client.UserError{
		Msg:  "dial timed out",
		Code: "unreachable",
	})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "host_stopped" {
		t.Fatalf("stoppedHost(unreachable) = %#v, want host_stopped", err)
	}

	// Does NOT match non-unreachable errors even if Msg starts with "cannot reach".
	orig := &client.UserError{Msg: "cannot reach auth agent", Code: "auth_failed"}
	if got := stoppedHost(context.Background(), h, orig); !errors.Is(got, orig) {
		t.Fatalf("stoppedHost(auth_failed) = %#v, want original error unchanged", got)
	}
}

func TestShowChangedPolicyLayersPropagatesBrokenConfigFromStore(t *testing.T) {
	cfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("not = [valid toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := client.NewStore(client.Roots{ConfigDir: cfgDir, StateDir: t.TempDir(), CacheDir: t.TempDir()})
	h := client.Host{Name: "box", SSH: "box"}
	s := client.Session{
		ID:    "abcd2345",
		State: api.StateWorking,
		Alive: true,
		Wall:  &api.WallInfo{Level: api.LevelProcess},
	}
	snap := &api.PolicySnapshot{}
	layers, err := showChangedPolicyLayers(st, h, s, snap)
	if err == nil || len(layers) != 0 {
		t.Fatalf("showChangedPolicyLayers with broken config = (%v, %v), want error", layers, err)
	}
}

func TestConceptsReturnsDefensiveClone(t *testing.T) {
	first := Concepts()
	if len(first) == 0 {
		t.Fatal("Concepts() returned empty slice")
	}
	origWord := first[0].Word
	first[0].Word = "mutated"
	second := Concepts()
	if second[0].Word != origWord {
		t.Fatalf("Concepts()[0].Word was mutated to %q, want %q", second[0].Word, origWord)
	}
}

func TestSSHProxyOldHelperHintUsesHostUpgradeAndStore(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "web", "sleep", "60")

	// Copy hosts.toml into an isolated Store and remove the global hosts.toml so
	// openSSHProxyBackend must find the host through storeOf(cmd).
	isoCfg := t.TempDir()
	hostsRaw, err := os.ReadFile(client.HostsPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(isoCfg, "hosts.toml"), hostsRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(client.HostsPath()); err != nil {
		t.Fatal(err)
	}
	st := client.NewStore(client.Roots{ConfigDir: isoCfg, StateDir: t.TempDir(), CacheDir: t.TempDir()})
	a := newApp(engine.Deps{Store: st}, activeLocalHooks)

	t.Cleanup(host.SetBridgeFeaturesForTest(slices.DeleteFunc(host.BridgeFeatures(), func(f string) bool { return f == api.FeatureSFTP })))

	cmd := sshProxyCmd()
	cmd.SetContext(withApp(context.Background(), a))
	_, _, err = openSSHProxyBackend(cmd, id+".box."+brand.Name)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "helper_old" {
		t.Fatalf("openSSHProxyBackend old helper = %#v, want helper_old", err)
	}
	if want := brand.Name + " host upgrade box"; ue.Hint != want {
		t.Fatalf("ssh-proxy helper_old Hint = %q, want %q", ue.Hint, want)
	}
}

func TestUpgradeArgsRejectsInvalidHostNamesWithoutRepeatingThem(t *testing.T) {
	root := Root()
	cmd, _, err := root.Find([]string{"upgrade"})
	if err != nil {
		t.Fatal(err)
	}

	err = upgradeArgs(cmd, []string{"my-vps"})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Hint != brand.Name+" host upgrade my-vps" {
		t.Fatalf("upgradeArgs(valid) = %#v, want host upgrade my-vps hint", err)
	}

	for _, bad := range []string{"bad; host", "--evil", "with space"} {
		err = upgradeArgs(cmd, []string{bad})
		if !errors.As(err, &ue) || ue.Code != "bad_args" {
			t.Fatalf("upgradeArgs(%q) = %#v, want bad_args", bad, err)
		}
		if strings.Contains(ue.Hint, bad) {
			t.Fatalf("upgradeArgs(%q) repeated invalid host name in Hint: %q", bad, ue.Hint)
		}
		if ue.Hint != helpOf(cmd) {
			t.Fatalf("upgradeArgs(%q) Hint = %q, want %q", bad, ue.Hint, helpOf(cmd))
		}
	}
}

func TestRunExternalHostUpgradeBoundsStderrAndTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fixture")
	}
	dir := t.TempDir()
	noisy := filepath.Join(dir, "noisy.sh")
	noisyScript := "#!/bin/sh\nhead -c 262144 /dev/zero | tr '\\0' 'x' >&2\necho TAIL_MARKER >&2\nexit 1\n"
	if err := os.WriteFile(noisy, []byte(noisyScript), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := upgradeCmd()
	ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(context.Background(), ios), defaultApp()))

	err := runExternalHostUpgrade(context.Background(), cmd, noisy, "box", true, 10*time.Second)
	if err == nil {
		t.Fatal("expected noisy external upgrade to fail")
	}
	if len(err.Error()) > maxForwardStderrBytes {
		t.Fatalf("external upgrade stderr len = %d, want <= %d", len(err.Error()), maxForwardStderrBytes)
	}
	if !strings.Contains(err.Error(), "TAIL_MARKER") {
		t.Fatalf("external upgrade stderr lost trailing marker: %q", err.Error()[max(0, len(err.Error())-64):])
	}

	slow := filepath.Join(dir, "slow.sh")
	if err := os.WriteFile(slow, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = runExternalHostUpgrade(context.Background(), cmd, slow, "box", true, 150*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected slow external upgrade to time out")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("runExternalHostUpgrade blocked %v past 150ms timeout", elapsed)
	}
}

func TestDefaultUpgradeHostQuietUsesInjectedStore(t *testing.T) {
	newTestHost(t) // populates global DefaultStore with "box"

	// Empty isolated Store has no hosts; quiet host upgrade must consult storeOf(cmd).
	st := client.NewStore(client.Roots{ConfigDir: t.TempDir(), StateDir: t.TempDir(), CacheDir: t.TempDir()})
	a := newApp(engine.Deps{Store: st}, activeLocalHooks)
	cmd := upgradeCmd()
	ios := &IOStreams{In: strings.NewReader(""), Out: io.Discard, ErrOut: io.Discard}
	attachIO(cmd, ios)
	cmd.SetContext(withApp(withIO(context.Background(), ios), a))

	err := defaultUpgradeHost(cmd.Context(), cmd, "", false, "box", true)
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "host_not_found" {
		t.Fatalf("defaultUpgradeHost quiet with empty injected Store = %#v, want host_not_found", err)
	}
}
