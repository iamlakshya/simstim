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

	"github.com/spf13/cobra"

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
			cleanErr := errors.New("host unreachable during cleanup")
			err := finishNewNonTTYExecWith(
				cmd,
				client.Host{Name: "box"},
				&client.Session{ID: "abcd2345", Name: "ci"},
				[]string{"echo", "hello world"},
				rm,
				func(context.Context, client.Host, *client.Session, string, io.Reader, io.Writer, io.Writer) (int, error) {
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
			if !strings.Contains(errBuf.String(), "box/abcd2345") {
				t.Fatalf("stderr warning missing retained session address:\n%s", errBuf.String())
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
