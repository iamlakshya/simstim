package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestPullHonoursHostPullMaxAndRecordsPulledRetries(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	hosttest.SkipOnGit254(t)
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")

	gitc := func(dir string, args ...string) string {
		t.Helper()
		out, err := runGit(dir, args...)
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(out)
	}

	remote := filepath.Join(th.h.Home, "src", "cli3-app")
	if err := os.MkdirAll(remote, 0o755); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "add", "a.txt")
	gitc(remote, "commit", "-q", "-m", "base")

	local := filepath.Join(th.h.Root, "cli3-clone")
	gitc(th.h.Root, "clone", "-q", remote, local)

	gitc(remote, "checkout", "-q", "-b", "feature")
	if err := os.WriteFile(filepath.Join(remote, "change.txt"), []byte(strings.Repeat("x", 2048)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "add", "change.txt")
	gitc(remote, "commit", "-q", "-m", "add change")
	wantHead := gitc(remote, "rev-parse", "HEAD")

	okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--name", "cli3", "--dir", remote, "--", "sleep", "60")
	t.Chdir(local)

	// 1. Per-host sandbox.pull_max override is honoured even when global pull_max is larger.
	hosts, err := client.LoadHosts()
	if err != nil || len(hosts) != 1 {
		t.Fatalf("LoadHosts = (%+v, %v)", hosts, err)
	}
	hosts[0].Sandbox = &client.HostSandbox{PullMax: "10B"}
	if err := client.SaveHost(context.Background(), hosts[0]); err != nil {
		t.Fatalf("SaveHost: %v", err)
	}
	errOut, code := lineErr(t, "pull", "box/cli3")
	if code == 0 || !strings.Contains(strings.ToLower(errOut), "pull_max") && !strings.Contains(strings.ToLower(errOut), "limit") && !strings.Contains(strings.ToLower(errOut), "bundle") {
		t.Fatalf("pull over host sandbox.pull_max: code=%d out=%q", code, errOut)
	}

	// Restore default host pull_max.
	hosts[0].Sandbox = nil
	if err := client.SaveHost(context.Background(), hosts[0]); err != nil {
		t.Fatalf("SaveHost restore: %v", err)
	}

	// 2. If recording pulled commits fails, pull surfaces record_pulled_failed
	// instead of silently succeeding, while preserving the updated local branch.
	origRecord := recordPulled
	t.Cleanup(func() { recordPulled = origRecord })
	recordPulled = func(context.Context, client.Host, *client.Conn, string, string) error {
		return errors.New("rpc timeout")
	}
	errOut, code = lineErr(t, "pull", "box/cli3")
	if code == 0 || !strings.Contains(errOut, "could not mark commits as pulled on box") || !strings.Contains(errOut, "updated local branch feature") {
		t.Fatalf("record_pulled_failed output: code=%d out=%q", code, errOut)
	}
	if got := gitc(local, "rev-parse", "refs/heads/feature"); got != wantHead {
		t.Fatalf("local branch feature = %q, want %q", got, wantHead)
	}

	// 3. Re-running pull after local branch is already up to date (NothingNew)
	// still calls RecordPulled with CommitHead so host state heals, and conn is
	// nil because pullCmd closed the discovery connection before transferring.
	var recorded []string
	var sawNilConn bool
	recordPulled = func(ctx context.Context, h client.Host, conn *client.Conn, sessionID, commitHead string) error {
		recorded = append(recorded, commitHead)
		sawNilConn = conn == nil
		return origRecord(ctx, h, conn, sessionID, commitHead)
	}
	okSaid(t, "pull", "box/cli3")
	if len(recorded) != 1 || recorded[0] != wantHead {
		t.Fatalf("retry RecordPulled calls = %q, want [%q]", recorded, wantHead)
	}
	if !sawNilConn {
		t.Fatal("pullCmd kept discovery conn open instead of closing it before git pull")
	}
}

func TestPullDoesNotClampConversationContextTo60sDiscoveryTimeout(t *testing.T) {
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")

	okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--name", "conv", "--", "sleep", "60")

	origProbe, origPull := probeSessionConversation, pullSessionConversation
	t.Cleanup(func() {
		probeSessionConversation = origProbe
		pullSessionConversation = origPull
	})
	probeSessionConversation = func(context.Context, client.Host, *client.Session, string, string) (client.ConversationProbe, error) {
		return client.ConversationProbe{
			AgentKind:   "claude",
			LocalTarget: "~/.claude/projects/-app",
			TotalFiles:  1,
			NewFiles:    1,
			NewBytes:    128,
		}, nil
	}
	var gotHasDeadline bool
	var gotTransferTimeout bool
	pullSessionConversation = func(ctx context.Context, _ client.Host, _ *client.Session, _ string, opt client.PullConversationOptions) (client.PullConversationResult, error) {
		_, gotHasDeadline = ctx.Deadline()
		gotTransferTimeout = opt.TransferTimeout > 0
		return client.PullConversationResult{AgentKind: "claude", LocalTarget: "~/.claude/projects/-app", Files: 1, Bytes: 128}, nil
	}

	// Run through runPullWithSession as pullCmd does (outer ctx with no deadline).
	hosts, err := client.LoadHosts()
	if err != nil || len(hosts) != 1 {
		t.Fatalf("LoadHosts: %v", err)
	}
	sess := &client.Session{
		ID:    "conv1234",
		Name:  "conv",
		Agent: "claude",
		Alive: true,
		Wall:  &api.WallInfo{Level: api.LevelProcess, GuestHome: "/home/agent"},
	}
	cmd := pullCmd()
	cmd.SetContext(context.Background())
	if err := runPullWithSession(context.Background(), cmd, hosts[0], nil, sess, pullRunOpts{
		conversation:  true,
		knownFeatures: true,
		hasSFTP:       true,
		hasContinue:   true,
	}); err != nil {
		t.Fatalf("runPullWithSession: %v", err)
	}
	if gotHasDeadline {
		t.Fatal("pullSessionConversation received a deadlined outer context; expected unbounded outer ctx")
	}
	if !gotTransferTimeout {
		t.Fatal("pullSessionConversation did not set TransferTimeout for the remote transfer phase")
	}
}

type blockingPullTransport struct{}

func (blockingPullTransport) Run(ctx context.Context, _ string, _ io.Reader) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (blockingPullTransport) Start(ctx context.Context, _ string) (client.Proc, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (blockingPullTransport) Label() string     { return "blocking" }
func (blockingPullTransport) ReachHint() string { return "" }

func TestPullTransferTimeoutAndRecordPulledRetryHint(t *testing.T) {
	t.Run("PullBundleOn enforces TransferTimeout on stalled transport", func(t *testing.T) {
		h := client.Host{Name: "box"}
		s := &client.Session{ID: "abcd2345", Name: "work", Cwd: "/work"}
		_, err := client.PullBundleOn(context.Background(), blockingPullTransport{}, h, s, client.PullBundleOptions{
			LocalRepo:       t.TempDir(),
			TransferTimeout: 15 * time.Millisecond,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("PullBundleOn stalled err = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("recordPulledError preserves --repo and --apply flags via tryAddress", func(t *testing.T) {
		root := Root()
		cmd, _, err := root.Find([]string{"pull"})
		if err != nil {
			t.Fatalf("Find(pull): %v", err)
		}
		cmd.SetContext(withLine(context.Background(), []string{"pull", "box/work", "--repo", "api", "--apply"}))
		h := client.Host{Name: "box"}
		s := &client.Session{ID: "abcd2345", Name: "work"}
		rerr := recordPulledError(cmd, h, s, client.PullBundleResult{}, true, errors.New("rpc timeout"))
		var ue *client.UserError
		if !errors.As(rerr, &ue) || ue.Code != "record_pulled_failed" {
			t.Fatalf("recordPulledError = %#v, want record_pulled_failed", rerr)
		}
		want := brand.Name + " pull box/abcd2345 --repo api --apply"
		if !strings.Contains(ue.Hint, want) {
			t.Fatalf("recordPulledError hint = %q, want %q", ue.Hint, want)
		}
	})

	t.Run("cancelled pull does not misreport not_a_repo", func(t *testing.T) {
		t.Chdir(t.TempDir())
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		cmd := pullCmd()
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetContext(ctx)
		cmd.SetArgs([]string{"box/work"})
		err := cmd.Execute()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled pull err = %v, want context.Canceled (not not_a_repo)", err)
		}
	})

	t.Run("cancellation and timeout during recordPulled preserve completed pull report and retry hint", func(t *testing.T) {
		origRecord := recordPulled
		t.Cleanup(func() { recordPulled = origRecord })

		h := client.Host{Name: "box"}
		s := &client.Session{ID: "abcd2345", Name: "work"}
		res := client.PullBundleResult{
			Branch:     "feature",
			Into:       "feature",
			CommitHead: "0123456789abcdef0123456789abcdef01234567",
		}
		wantCmd := brand.Name + " pull box/abcd2345 --repo api --apply"

		// 1. Cancellation during recordPulled prints completed pull output, preserves
		// context.Canceled, exits 130 (even when signalled), and keeps partial-success + retry hint.
		root := Root()
		cmd, _, err := root.Find([]string{"pull"})
		if err != nil {
			t.Fatalf("Find(pull): %v", err)
		}
		var errOut bytes.Buffer
		attachIO(cmd, &IOStreams{Out: &bytes.Buffer{}, ErrOut: &errOut})
		cctx, cancel := context.WithCancel(withLine(context.Background(), []string{"pull", "box/work", "--repo", "api", "--apply"}))
		cmd.SetContext(cctx)
		recordPulled = func(context.Context, client.Host, *client.Conn, string, string) error {
			cancel()
			return context.Canceled
		}
		rerr := recordPulledResult(cctx, cmd, h, nil, s, res, false, true)
		if !errors.Is(rerr, context.Canceled) {
			t.Fatalf("cancelled recordPulledResult err = %#v, want context.Canceled", rerr)
		}
		if !strings.Contains(errOut.String(), "Applied feature from work on box to the working tree.") {
			t.Fatalf("cancelled recordPulledResult omitted completed pull report: %q", errOut.String())
		}
		for _, signalled := range []bool{false, true} {
			var rendered bytes.Buffer
			code := printError(&rendered, rerr, cmd, false, signalled)
			if code != client.KindCancelled.ExitCode() {
				t.Fatalf("cancelled recordPulled (signalled=%v) exit = %d, want %d", signalled, code, client.KindCancelled.ExitCode())
			}
			got := rendered.String()
			if !strings.Contains(got, "applied changes to your working tree") || !strings.Contains(got, wantCmd) {
				t.Fatalf("cancelled recordPulled (signalled=%v) output missing partial-success or retry hint:\n%s", signalled, got)
			}
		}

		// 2. Outer deadline exceeded during recordPulled prints completed pull report,
		// preserves context.DeadlineExceeded, exits 124, and keeps partial-success + retry hint.
		errOut.Reset()
		dctx, dcancel := context.WithDeadline(withLine(context.Background(), []string{"pull", "box/work", "--repo", "api"}), time.Now().Add(-time.Second))
		defer dcancel()
		cmd.SetContext(dctx)
		recordPulled = func(context.Context, client.Host, *client.Conn, string, string) error {
			return context.DeadlineExceeded
		}
		terr := recordPulledResult(dctx, cmd, h, nil, s, res, false, false)
		if !errors.Is(terr, context.DeadlineExceeded) {
			t.Fatalf("timed-out recordPulledResult err = %#v, want context.DeadlineExceeded", terr)
		}
		if !strings.Contains(errOut.String(), "Fetched feature from work on box into feature") {
			t.Fatalf("timed-out recordPulledResult omitted completed pull report: %q", errOut.String())
		}
		var rendered bytes.Buffer
		code := printError(&rendered, terr, cmd, false, false)
		if code != client.KindTimeout.ExitCode() {
			t.Fatalf("timed-out recordPulled exit = %d, want %d", code, client.KindTimeout.ExitCode())
		}
		got := rendered.String()
		if !strings.Contains(got, "updated local branch feature") || !strings.Contains(got, brand.Name+" pull box/abcd2345 --repo api") {
			t.Fatalf("timed-out recordPulled output missing partial-success or retry hint:\n%s", got)
		}
	})
}
