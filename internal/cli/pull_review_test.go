package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestPullLegacySSHEnforcesReviewAndOldHelperHints(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	hosttest.SkipOnGit254(t)
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")

	oldFeatures := host.Features
	host.Features = slices.DeleteFunc(slices.Clone(oldFeatures), func(f string) bool { return f == api.FeaturePullBundle })
	t.Cleanup(func() { host.Features = oldFeatures })

	gitc := func(dir string, args ...string) string {
		t.Helper()
		out, err := runGit(dir, args...)
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(out)
	}

	remote := filepath.Join(th.h.Home, "src", "legacy-app")
	if err := os.MkdirAll(remote, 0o755); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(remote, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "add", "a.txt")
	gitc(remote, "commit", "-q", "-m", "base")

	local := filepath.Join(th.h.Root, "legacy-clone")
	gitc(th.h.Root, "clone", "-q", remote, local)

	// Session adds a flagged workflow file on a new branch.
	gitc(remote, "checkout", "-q", "-b", "feature")
	wfDir := filepath.Join(remote, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte("name: ci\non: push\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitc(remote, "add", ".github/workflows/ci.yml")
	gitc(remote, "commit", "-q", "-m", "add workflow")

	okSaid(t, "new", "box", "--detach", "--wall", "none", "--downgrade", "--name", "legacy", "--dir", remote, "--", "sleep", "60")
	t.Chdir(local)

	// 1. Old helper rejects --repo and --apply with host upgrade hint.
	for _, flagArgs := range [][]string{
		{"pull", "box/legacy", "--repo", "api"},
		{"pull", "box/legacy", "--apply"},
	} {
		errOut, code := lineErr(t, flagArgs...)
		if code != 1 || !strings.Contains(errOut, brand.Name+" host upgrade box") {
			t.Fatalf("%v: exit %d, want helper_old with host upgrade hint:\n%s", flagArgs, code, errOut)
		}
	}

	// 2. Legacy SSH pull enforces flagged-file review and refuses without --allow-flagged.
	errOut, code := lineErr(t, "pull", "box/legacy", "--no-input")
	if code != 5 || !strings.Contains(errOut, "flagged files") {
		t.Fatalf("legacy pull flagged without --allow-flagged: exit %d, want 5:\n%s", code, errOut)
	}
	if _, err := runGit(local, "rev-parse", "--verify", "refs/heads/feature"); err == nil {
		t.Fatal("legacy pull updated refs/heads/feature despite flagged-file refusal")
	}

	// 3. With --allow-flagged, legacy SSH pull updates refs/heads/feature cleanly.
	out := okSaid(t, "pull", "box/legacy", "--allow-flagged")
	if !strings.Contains(out, "Fetched feature from legacy on box into feature") {
		t.Fatalf("legacy pull --allow-flagged output:\n%s", out)
	}
	if got := gitc(local, "log", "--format=%s", "-1", "feature"); got != "add workflow" {
		t.Fatalf("feature HEAD = %q, want add workflow", got)
	}
}

func TestPullConversationCancelReportsPriorGitChange(t *testing.T) {
	origProbe := probeSessionConversation
	t.Cleanup(func() { probeSessionConversation = origProbe })
	probeSessionConversation = func(_ context.Context, _ client.Host, _ *client.Session, _, _ string) (client.ConversationProbe, error) {
		return client.ConversationProbe{
			AgentKind:   "claude",
			LocalTarget: "~/.claude/projects/-work-app",
			TotalFiles:  1,
			NewFiles:    1,
			NewBytes:    512,
		}, nil
	}

	term := hosttest.NewTerminal(t, 80, 12)
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetIn(term.TTY)
	cmd.SetOut(term.TTY)
	cmd.SetErr(term.TTY)
	t.Setenv(noInputEnv, "")

	h := client.Host{Name: "box"}
	sess := &client.Session{
		ID: "abcd2345", Name: "app", Agent: "claude", Alive: true,
		Wall: &api.WallInfo{Level: api.LevelProcess, GuestHome: "/Users/me"},
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- offerPullConversation(context.Background(), cmd, h, nil, sess, "/work/app", pullConversationOpts{
			Mode:         api.PullModeAsk,
			PriorChanges: []string{"updated local branch review/app"},
		})
	}()

	term.WaitFor("Bring back claude conversation")
	term.Type("\x1b")

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected cancel error, got nil")
		}
		var errBuf bytes.Buffer
		_ = finish(&errBuf, err, cmd, false, false, false, nil)
		got := errBuf.String()
		if !strings.Contains(got, "Done before that: updated local branch review/app") {
			t.Fatalf("cancel output did not report prior git change:\n%s", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for conversation prompt cancel")
	}
}

type trackingCloser struct {
	once   sync.Once
	closed chan struct{}
}

func newTrackingCloser() *trackingCloser {
	return &trackingCloser{closed: make(chan struct{})}
}

func (c *trackingCloser) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestConvProbeAndPullCancelClosesReusedSFTP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	closer := newTrackingCloser()
	h := client.Host{Name: "box"}
	sess := &client.Session{ID: "abcd2345", Name: "app", Agent: "claude", Alive: true}
	var fakeSC sftp.Client

	_, err := runConvProbe(ctx, &fakeSC, closer, h, sess, t.TempDir(), client.DefaultCPMaxBytes)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runConvProbe cancelled err = %v, want context.Canceled", err)
	}
	select {
	case <-closer.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("runConvProbe did not close sharedCloser on cancelled context")
	}

	closer2 := newTrackingCloser()
	_, err = runConvPull(ctx, &fakeSC, closer2, h, sess, t.TempDir(), client.PullConversationOptions{MaxBytes: client.DefaultCPMaxBytes})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runConvPull cancelled err = %v, want context.Canceled", err)
	}
	select {
	case <-closer2.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("runConvPull did not close sharedCloser on cancelled context")
	}
}
