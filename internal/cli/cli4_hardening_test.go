package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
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
