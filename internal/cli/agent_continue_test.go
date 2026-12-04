package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

func TestRunContinuePrefixFlagAndCompletion(t *testing.T) {
	root := Root()
	cmd := subcommand(root, "run")
	if cmd == nil {
		t.Fatal("run command missing")
	}
	if cmd.Flags().Lookup("continue") == nil {
		t.Fatal("run is missing --continue")
	}

	// --continue before agent belongs to this tool.
	rest, showHelp, err := parseAgentPrefix(cmd, []string{"--continue", "claude", "-p", "hi"})
	if err != nil || showHelp {
		t.Fatalf("parseAgentPrefix(--continue claude): rest=%q showHelp=%v err=%v", rest, showHelp, err)
	}
	if got, _ := cmd.Flags().GetBool("continue"); !got {
		t.Error("expected --continue=true before agent")
	}
	if !slices.Equal(rest, []string{"claude", "-p", "hi"}) {
		t.Errorf("rest = %q, want [claude -p hi]", rest)
	}

	// --continue after agent passes straight through to the agent.
	cmd2 := subcommand(Root(), "run")
	rest2, _, err := parseAgentPrefix(cmd2, []string{"claude", "--continue"})
	if err != nil {
		t.Fatalf("parseAgentPrefix(claude --continue): %v", err)
	}
	if got, _ := cmd2.Flags().GetBool("continue"); got {
		t.Error("--continue after agent must belong to the agent, not this tool")
	}
	if !slices.Equal(rest2, []string{"claude", "--continue"}) {
		t.Errorf("rest2 = %q, want [claude --continue]", rest2)
	}

	// Completion lists --continue once before the agent name via Cobra's
	// flag completion (without duplicating it from completeRunArgs).
	out, errOut, err := runApart(t, cobra.ShellCompRequestCmd, "run", "--c")
	if err != nil || !isQuietCompStderr(errOut) {
		t.Fatalf("__complete run --c: err=%v stderr=%q", err, errOut)
	}
	if strings.Count(out, "--continue\t") != 1 {
		t.Errorf("completion for --c want --continue exactly once:\n%s", out)
	}
}

func TestRunContinueValidationErrors(t *testing.T) {
	t.Run("unsupported agent fails with usage exit 2", func(t *testing.T) {
		newTestHost(t)
		got, code := lineErr(t, "run", "--continue", "shell")
		if code != 2 || !strings.Contains(got, "does not support carrying local conversations") {
			t.Fatalf("run --continue shell = exit %d:\n%s", code, got)
		}
	})

	t.Run("wall none is refused with exit 5", func(t *testing.T) {
		newTestHost(t)
		got, code := lineErr(t, "run", "--continue", "--wall", "none", "claude")
		if code != 5 || !strings.Contains(got, "needs a walled session") {
			t.Fatalf("run --continue --wall none claude = exit %d:\n%s", code, got)
		}
	})

	t.Run("missing local conversation fails cleanly before dial", func(t *testing.T) {
		newTestHost(t)
		emptyHome := t.TempDir()
		t.Setenv("HOME", emptyHome)
		workDir := filepath.Join(t.TempDir(), "empty-proj")
		if err := os.MkdirAll(workDir, 0o755); err != nil {
			t.Fatal(err)
		}
		origGetwd := agentGetwd
		agentGetwd = func() (string, error) { return workDir, nil }
		t.Cleanup(func() { agentGetwd = origGetwd })

		term, done := inTerminal(t, "run", "--continue", "claude")
		err := wait(t, done)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "conversation_not_found" {
			t.Fatalf("missing conversation err = %v, want conversation_not_found\n%s", err, term.Output())
		}
	})
}

func TestConfirmAndNoteCarriedConversation(t *testing.T) {
	t.Run("clean transcript prints note on stderr through engine and observer", func(t *testing.T) {
		var stderr bytes.Buffer
		cmd := &cobra.Command{}
		ios := &IOStreams{In: strings.NewReader(""), Out: &bytes.Buffer{}, ErrOut: &stderr}
		cmd.SetContext(withIO(context.Background(), ios))
		attachIO(cmd, ios)
		conv := &client.PreparedConversation{
			AgentKind:  "claude",
			TotalBytes: 2048,
			Files:      []client.ConversationFile{{SrcRel: ".claude/projects/-x/a.jsonl", DestRel: ".claude/projects/-x/a.jsonl", Size: 2048}},
			Skipped:    []string{".claude/projects/-x/link (symbolic link)"},
		}
		if err := engine.ConfirmCarriedConversation(cmd.Context(), sessionObserver(cmd), "my-vps", conv); err != nil {
			t.Fatalf("ConfirmCarriedConversation clean: %v", err)
		}
		got := stderr.String()
		if !strings.Contains(got, "Carrying local claude conversation (1 file, 2.0 KiB) to my-vps") ||
			!strings.Contains(got, "Transcripts stay on the host as session data") ||
			!strings.Contains(got, "Skipped .claude/projects/-x/link (symbolic link)") {
			t.Fatalf("unexpected stderr:\n%s", got)
		}
	})

	t.Run("pasted secret under no-input refuses without leaking secret", func(t *testing.T) {
		t.Setenv(noInputEnv, "1")
		var stderr bytes.Buffer
		cmd := &cobra.Command{}
		ios := &IOStreams{In: strings.NewReader(""), Out: &bytes.Buffer{}, ErrOut: &stderr}
		cmd.SetContext(withIO(context.Background(), ios))
		attachIO(cmd, ios)
		conv := &client.PreparedConversation{
			AgentKind:  "claude",
			TotalBytes: 512,
			Files:      []client.ConversationFile{{SrcRel: ".claude/projects/-x/a.jsonl", DestRel: ".claude/projects/-x/a.jsonl", Size: 512}},
			Findings:   []client.ConversationFinding{{Path: ".claude/projects/-x/a.jsonl", Kind: "Anthropic API key"}},
		}
		err := engine.ConfirmCarriedConversation(cmd.Context(), sessionObserver(cmd), "my-vps", conv)
		var ue *client.UserError
		if !errors.As(err, &ue) || ue.Code != "copy_sensitive" || !strings.Contains(ue.Msg, "Anthropic API key") {
			t.Fatalf("secret no-input err = %v, want copy_sensitive", err)
		}
	})
}

func TestOfferPullConversationAndExplicitFlag(t *testing.T) {
	origProbe := probeSessionConversation
	origPull := pullSessionConversation
	t.Cleanup(func() {
		probeSessionConversation = origProbe
		pullSessionConversation = origPull
	})

	var probeCalls, pullCalls int
	var lastPullOpt client.PullConversationOptions
	probeSessionConversation = func(_ context.Context, _ client.Host, _ *client.Session, _, _ string) (client.ConversationProbe, error) {
		probeCalls++
		return client.ConversationProbe{
			AgentKind:   "claude",
			LocalTarget: "~/.claude/projects/-work-app",
			TotalFiles:  2,
			NewFiles:    1,
			NewBytes:    4096,
		}, nil
	}
	pullSessionConversation = func(_ context.Context, _ client.Host, _ *client.Session, _ string, opt client.PullConversationOptions) (client.PullConversationResult, error) {
		pullCalls++
		lastPullOpt = opt
		return client.PullConversationResult{
			AgentKind:   "claude",
			LocalTarget: "~/.claude/projects/-work-app",
			Files:       1,
			Bytes:       4096,
			Diverged:    []string{".claude/projects/-work-app/div.jsonl"},
		}, nil
	}

	h := client.Host{Name: "box"}
	sess := &client.Session{
		ID:    "abcd2345",
		Name:  "app",
		Agent: "claude",
		Alive: true,
		Wall:  &api.WallInfo{Level: api.LevelProcess, GuestHome: "/Users/me"},
	}

	// 1. PullModeNever without Explicit does nothing.
	var stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&stderr)
	if err := offerPullConversation(context.Background(), cmd, h, nil, sess, "/work/app", pullConversationOpts{Mode: api.PullModeNever}); err != nil {
		t.Fatal(err)
	}
	if probeCalls != 0 || pullCalls != 0 {
		t.Fatalf("PullModeNever called probe=%d pull=%d", probeCalls, pullCalls)
	}

	// 2. PullModeAsk with input off prints hint without pulling.
	t.Setenv(noInputEnv, "1")
	stderr.Reset()
	if err := offerPullConversation(context.Background(), cmd, h, nil, sess, "/work/app", pullConversationOpts{Mode: api.PullModeAsk}); err != nil {
		t.Fatal(err)
	}
	if probeCalls != 1 || pullCalls != 0 {
		t.Fatalf("no-input ask called probe=%d pull=%d, want 1/0", probeCalls, pullCalls)
	}
	if got := stderr.String(); !strings.Contains(got, brand.Name+" pull box/abcd2345 --conversation") {
		t.Fatalf("no-input hint = %q", got)
	}

	// 3. Explicit --conversation pulls without asking, reports brought files & diverged notice.
	stderr.Reset()
	if err := offerPullConversation(context.Background(), cmd, h, nil, sess, "/work/app", pullConversationOpts{
		Mode:         api.PullModeAsk,
		Explicit:     true,
		Force:        true,
		AllowFlagged: true,
	}); err != nil {
		t.Fatal(err)
	}
	if pullCalls != 1 || !lastPullOpt.Force || !lastPullOpt.AllowFlagged {
		t.Fatalf("explicit pull: calls=%d opt=%+v", pullCalls, lastPullOpt)
	}
	if got := stderr.String(); !strings.Contains(got, "Brought back claude conversation (1 file, 4.0 KiB)") ||
		!strings.Contains(got, "local conversation diverged") {
		t.Fatalf("explicit pull stderr = %q", got)
	}

	// 4. PullModeAuto pulls without asking.
	stderr.Reset()
	if err := offerPullConversation(context.Background(), cmd, h, nil, sess, "/work/app", pullConversationOpts{Mode: api.PullModeAuto}); err != nil {
		t.Fatal(err)
	}
	if pullCalls != 2 {
		t.Fatalf("auto pull calls = %d, want 2", pullCalls)
	}

	// 5. Explicit --conversation on unsupported agent returns continue_unsupported.
	shellSess := *sess
	shellSess.Agent = "shell"
	err := offerPullConversation(context.Background(), cmd, h, nil, &shellSess, "/work/app", pullConversationOpts{Explicit: true})
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Code != "continue_unsupported" {
		t.Fatalf("shell --conversation err = %v, want continue_unsupported", err)
	}

	// 6. Explicit --conversation on unwalled session returns continue_wall.
	plainSess := *sess
	plainSess.Wall = nil
	err = offerPullConversation(context.Background(), cmd, h, nil, &plainSess, "/work/app", pullConversationOpts{Explicit: true})
	if !errors.As(err, &ue) || ue.Code != "continue_wall" {
		t.Fatalf("unwalled --conversation err = %v, want continue_wall", err)
	}
}

func TestPullConversationOutsideGitRepo(t *testing.T) {
	newTestHost(t)
	id := newSession(t, "plain-conv", "sleep", "60")
	nonGitDir := t.TempDir()
	t.Chdir(nonGitDir)

	// Without --conversation, pull outside a git repo fails with not_a_repo.
	got, code := lineErr(t, "pull", "box/"+id)
	if code != 1 || !strings.Contains(got, "not in a git repository") {
		t.Fatalf("pull outside git repo = exit %d:\n%s", code, got)
	}

	// With --conversation on a shell session, pull gets past the git repo check
	// and reports continue_unsupported cleanly.
	got, code = lineErr(t, "pull", "box/"+id, "--conversation")
	if code != 2 || !strings.Contains(got, "does not support pulling conversations") {
		t.Fatalf("pull --conversation on shell session = exit %d:\n%s", code, got)
	}

	// With --conversation inside a git repo (without --into/--repo/--include-dirty),
	// pull skips git branch checks and goes straight to conversation pull.
	gitDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(gitDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(gitDir)
	got, code = lineErr(t, "pull", "box/"+id, "--conversation")
	if code != 2 || !strings.Contains(got, "does not support pulling conversations") {
		t.Fatalf("pull --conversation in git dir = exit %d:\n%s", code, got)
	}

	// Sanity check ConversationKinds aligns with agents package.
	if !slices.Contains(agents.ConversationKinds(), "claude") {
		t.Fatal("claude missing from agents.ConversationKinds()")
	}
}
