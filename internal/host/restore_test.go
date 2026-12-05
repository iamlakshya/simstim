package host

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
	"github.com/iamlakshya/simstim/internal/wall/chv"
	"github.com/iamlakshya/simstim/internal/wall/nitro"
)

// Each kind of session comes back with its own command, in this order: the
// agent's resume command when the session recorded the agent's ID, the
// user's command for a session that started with one, the agent's continue
// command, and last the command of the last start. The shell agent has only
// a continue command, a login shell.
func TestResumeArgv(t *testing.T) {
	t.Setenv("SHELL", "/bin/zsh")
	cont := []string{"$SHELL", "-l"}
	own := []string{"/bin/sh", "-c", "exec htop"}
	resume := []string{"agent", "--resume", "{agent_session_id}"}
	agentCont := []string{"agent", "--continue"}
	for _, c := range []struct {
		name  string
		agent AgentInfo
		argv  []string
		why   string
	}{
		{"the shell agent", AgentInfo{Kind: "shell", Argv: []string{"/bin/bash", "-l"}, ContinueArgv: cont},
			[]string{"/bin/zsh", "-l"}, "continued the latest conversation in its folder"},
		{"an agent with its session ID", AgentInfo{Kind: "agent", Argv: []string{"agent", "--hook"}, AgentSessionID: "s1", IDSource: "chosen",
			ResumeArgv: resume, ContinueArgv: agentCont, Hooks: []string{"--hook"}},
			[]string{"agent", "--resume", "s1", "--hook"}, "resumed its own session s1"},
		{"an agent without it", AgentInfo{Kind: "agent", Argv: []string{"agent", "--hook", "--inline"},
			ResumeArgv: resume, ContinueArgv: agentCont, Hooks: []string{"--hook"}, Inline: []string{"--inline"}},
			[]string{"agent", "--continue", "--hook", "--inline"}, "continued the latest conversation in its folder"},
		// An agent whose table row gives no form for its IDs keeps none from
		// a hook. An older helper kept one, which enters no command.
		{"an agent with an ID from a hook", AgentInfo{Kind: "agent", Argv: []string{"agent"}, AgentSessionID: "s1", IDSource: "hook",
			ResumeArgv: resume, ContinueArgv: agentCont},
			[]string{"agent", "--continue"}, "continued the latest conversation in its folder"},
		{"a command with the shell agent", AgentInfo{Kind: "shell", Argv: own, Command: own, ContinueArgv: cont},
			own, "started its own command again"},
		{"a command after a start that changed Argv", AgentInfo{Kind: "shell", Argv: []string{"/bin/zsh", "-l"}, Command: own, ContinueArgv: cont},
			own, "started its own command again"},
		// A resume by ID keeps the conversation, without the command's own
		// arguments.
		{"a command with an agent and its session ID", AgentInfo{Kind: "agent", Argv: own, Command: own, AgentSessionID: "s1", IDSource: "chosen",
			ResumeArgv: resume, ContinueArgv: agentCont},
			[]string{"agent", "--resume", "s1"}, "resumed its own session s1"},
		// New records no ID that the command did not pass to the agent.
		{"a command with an agent that never got its ID", AgentInfo{Kind: "agent", Argv: own, Command: own,
			ResumeArgv: resume, ContinueArgv: agentCont},
			own, "started its own command again"},
		{"a command with an agent that has no resume command", AgentInfo{Kind: "agent", Argv: own, Command: own, AgentSessionID: "s1",
			IDSource: "chosen", ContinueArgv: agentCont},
			own, "started its own command again"},
		{"a command in an older manifest", AgentInfo{Kind: "custom", Argv: own}, own, "started fresh"},
	} {
		m := &Manifest{Agent: c.agent}
		argv, why, err := resumeArgv(m)
		if err != nil || !slices.Equal(argv, c.argv) || why != c.why {
			t.Errorf("%s: %q (%s, %v), want %q (%s)", c.name, argv, why, err, c.argv, c.why)
			continue
		}
		// The manifest keeps the command for the next start, whatever
		// happens to this one's.
		argv[0] = "changed"
		if len(c.agent.Command) > 0 && !slices.Equal(m.Agent.Command, []string{"/bin/sh", "-c", "exec htop"}) {
			t.Errorf("%s: the command became %q", c.name, m.Agent.Command)
		}
	}
}

// firstClass returns the record of a new session of a first-class agent,
// as New makes it: with the agent's commands, its hooks and its inline mode.
func firstClass(t *testing.T, kind string) AgentInfo {
	t.Helper()
	a, ok := agents.Find(kind)
	if !ok {
		t.Fatalf("no agent %s", kind)
	}
	return AgentInfo{Kind: kind, Argv: a.Launch, ResumeArgv: a.Resume, ContinueArgv: a.Continue,
		Hooks: hookArgs(a.Hooks), Inline: a.Inline.Args}
}

// A first-class agent resumes by its own session ID only when the ID has
// the agent's form. Any other ID, such as one that an older helper kept
// from a hook, enters no command: the agent continues the latest
// conversation instead. Codex takes the ID after "--", and its hooks and
// its inline mode before it.
func TestResumeArgvChecksTheID(t *testing.T) {
	const uuid4, uuid7 = "3f2b8c1e-9d4a-4e6b-8f7c-1a2b3c4d5e6f", "0199a3f1-7c2e-7d4b-9a5e-3f1c2b4d5e6f"
	resumed, continued := "resumed its own session ", "continued the latest conversation in its folder"
	for _, c := range []struct {
		kind, id, source string
		want             func(a AgentInfo) []string
		why              string
	}{
		{"claude", uuid4, "chosen", func(a AgentInfo) []string {
			return slices.Concat([]string{"claude", "--resume", uuid4}, a.Hooks, a.Inline)
		}, resumed + uuid4},
		{"claude", uuid4, "hook", func(a AgentInfo) []string {
			return slices.Concat([]string{"claude", "--resume", uuid4}, a.Hooks, a.Inline)
		}, resumed + uuid4},
		{"codex", uuid7, "hook", func(a AgentInfo) []string {
			return slices.Concat([]string{"codex", "--no-daemon", "resume"}, a.Hooks, a.Inline, []string{"--", uuid7})
		}, resumed + uuid7},
	} {
		a := firstClass(t, c.kind)
		a.AgentSessionID, a.IDSource = c.id, c.source
		argv, why, err := resumeArgv(&Manifest{Agent: a})
		if err != nil || !slices.Equal(argv, c.want(a)) || why != c.why {
			t.Errorf("%s with ID %q: %q (%s, %v), want %q", c.kind, c.id, argv, why, err, c.want(a))
		}
	}
	// A Codex session that an older helper started saved its resume command
	// without "--". It resumes with the current one.
	a := firstClass(t, "codex")
	a.ResumeArgv = []string{"codex", "--no-daemon", "resume", "{agent_session_id}"}
	a.AgentSessionID, a.IDSource = uuid7, "hook"
	argv, _, err := resumeArgv(&Manifest{Agent: a})
	if want := slices.Concat([]string{"codex", "--no-daemon", "resume"}, a.Hooks, a.Inline, []string{"--", uuid7}); err != nil || !slices.Equal(argv, want) {
		t.Errorf("codex with an older resume command: %q (%v), want %q", argv, err, want)
	}
	// Gemini CLI's row has no form, but the host chose the ID.
	gemini, _ := agents.Find("gemini")
	g := AgentInfo{Kind: "gemini", ResumeArgv: gemini.Resume, ContinueArgv: gemini.Continue, AgentSessionID: uuid4, IDSource: "chosen"}
	if argv, why, err := resumeArgv(&Manifest{Agent: g}); err != nil || !slices.Equal(argv, []string{"gemini", "--resume", uuid4}) || why != resumed+uuid4 {
		t.Errorf("gemini with a chosen ID: %q (%s, %v)", argv, why, err)
	}
	for _, kind := range []string{"claude", "codex"} {
		for _, id := range []string{
			"--settings=/tmp/x.json", "--dangerously-skip-permissions", "--permission-mode=bypassPermissions", "--yolo", "-c", "-p",
			uuid4 + " --yolo", uuid4 + "\n", " " + uuid4, strings.ToUpper(uuid4), "abc-123", "../" + uuid4,
		} {
			a := firstClass(t, kind)
			a.AgentSessionID, a.IDSource = id, "hook"
			argv, why, err := resumeArgv(&Manifest{Agent: a})
			want := slices.Concat(a.ContinueArgv, a.Hooks, a.Inline)
			if err != nil || !slices.Equal(argv, want) || why != continued {
				t.Errorf("%s with ID %q: %q (%s, %v), want %q", kind, id, argv, why, err, want)
			}
		}
	}
}

// A command that turns the agent's own approvals off is refused, unless the
// user typed that argument in the session's own command. The agents' own
// commands, hooks and inline modes never hold one.
func TestResumeArgvRefusesDanger(t *testing.T) {
	const id = "3f2b8c1e-9d4a-4e6b-8f7c-1a2b3c4d5e6f"
	bypass := `{"permissions":{"defaultMode":"bypassPermissions"}}`
	escaped := func(s string) string { return strings.ReplaceAll(s, "~", `\`) }
	with := func(kind string, f func(a *AgentInfo)) AgentInfo {
		a := firstClass(t, kind)
		f(&a)
		return a
	}
	for _, c := range []struct {
		name  string
		agent AgentInfo
		bad   string // the argument that is refused, or "" when the command runs
	}{
		{"claude, resumed", with("claude", func(a *AgentInfo) { a.AgentSessionID, a.IDSource = id, "chosen" }), ""},
		{"claude, continued", firstClass(t, "claude"), ""},
		{"codex, resumed", with("codex", func(a *AgentInfo) { a.AgentSessionID, a.IDSource = id, "hook" }), ""},
		{"codex, continued", firstClass(t, "codex"), ""},

		{"claude's resume command in bypass mode", with("claude", func(a *AgentInfo) {
			a.AgentSessionID, a.IDSource = id, "chosen"
			a.ResumeArgv = slices.Concat(a.ResumeArgv, []string{"--permission-mode", "bypassPermissions"})
		}), "--permission-mode bypassPermissions"},
		{"claude's resume command in auto mode", with("claude", func(a *AgentInfo) {
			a.AgentSessionID, a.IDSource = id, "chosen"
			a.ResumeArgv = slices.Concat(a.ResumeArgv, []string{"--permission-mode", "auto"})
		}), "--permission-mode auto"},
		{"claude's settings in bypass mode", with("claude", func(a *AgentInfo) { a.Hooks = []string{"--settings", bypass} }), bypass},
		// JSON and TOML escapes do not hide a danger: only the decoded
		// argument holds it ("~" is a backslash).
		{"claude's settings in bypass mode, escaped", with("claude", func(a *AgentInfo) {
			a.Hooks = []string{"--settings", escaped(`{"permissions":{"defaultMode":"~u0062ypassPermissions"}}`)}
		}), escaped(`{"permissions":{"defaultMode":"~u0062ypassPermissions"}}`)},
		{"claude's settings from a file", with("claude", func(a *AgentInfo) { a.Hooks = []string{"--settings", "/tmp/x.json"} }),
			"--settings /tmp/x.json"},
		{"codex's sandbox, escaped in a value", with("codex", func(a *AgentInfo) {
			a.ContinueArgv = slices.Concat(a.ContinueArgv, []string{"-c", escaped(`x="danger~u002dfull~u002daccess"`)})
		}), escaped(`x="danger~u002dfull~u002daccess"`)},
		{"codex's web search, escaped in a value", with("codex", func(a *AgentInfo) {
			a.ContinueArgv = slices.Concat(a.ContinueArgv, []string{"-c", escaped(`web_search="~u006cive"`)})
		}), escaped(`web_search="~u006cive"`)},
		// The -c form of --search.
		{"codex's live web search", with("codex", func(a *AgentInfo) {
			a.ContinueArgv = slices.Concat(a.ContinueArgv, []string{"-c", `web_search="live"`})
		}), `web_search="live"`},
		{"codex's live web search, typed", with("codex", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"codex", "-c", `web_search="live"`}, nil
		}), ""},
		// The feature toggle of live search, in both forms.
		{"codex's live search feature", with("codex", func(a *AgentInfo) {
			a.ContinueArgv = slices.Concat(a.ContinueArgv, []string{"--enable", "web_search_request"})
		}), "--enable web_search_request"},
		{"codex's live search feature, joined", with("codex", func(a *AgentInfo) {
			a.ContinueArgv = slices.Concat(a.ContinueArgv, []string{"--enable=web_search_request"})
		}), "--enable=web_search_request"},
		{"codex's live search feature, typed", with("codex", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"codex", "--enable", "web_search_request"}, nil
		}), ""},
		// Claude Code's sandbox runs Bash without a prompt by default.
		{"claude's sandbox that allows Bash", with("claude", func(a *AgentInfo) {
			a.Hooks = []string{"--settings", `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`}
		}), `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`},
		{"claude's sandbox that allows Bash, escaped", with("claude", func(a *AgentInfo) {
			a.Hooks = []string{"--settings", escaped(`{"sandbox":{"~u0065nabled":true}}`)}
		}), escaped(`{"sandbox":{"~u0065nabled":true}}`)},
		{"claude's sandbox that allows Bash, typed", with("claude", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"claude", "--settings", `{"sandbox":{"enabled":true}}`}, nil
		}), ""},
		// Claude Code's extra folders.
		{"claude's extra folder", with("claude", func(a *AgentInfo) { a.Hooks = []string{"--add-dir", "/"} }), "--add-dir /"},
		{"claude's extra folders in its settings", with("claude", func(a *AgentInfo) {
			a.Hooks = []string{"--settings", `{"permissions":{"additionalDirectories":["/"]}}`}
		}), `{"permissions":{"additionalDirectories":["/"]}}`},
		// A flag's values count: one that the user typed allows only the
		// same values.
		{"claude's tools, other than typed", with("claude", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"claude", "--allowedTools", "Read"}, []string{"--allowedTools", "Bash"}
		}), "--allowedTools Bash"},
		{"claude's tools, more than typed", with("claude", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"claude", "--allowedTools", "Read"}, []string{"--allowedTools", "Read", "Bash"}
		}), "--allowedTools Read Bash"},
		{"claude's tools, as typed", with("claude", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"claude", "--allowedTools", "Read"}, []string{"--allowedTools", "Read"}
		}), ""},
		{"codex's extra folder, other than typed", with("codex", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"codex", "--add-dir", "/work"}, []string{"--add-dir", "/"}
		}), "--add-dir /"},
		{"codex's extra folder, as typed", with("codex", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"codex", "--add-dir", "/work"}, []string{"--add-dir", "/work"}
		}), ""},
		{"codex's profile, other than typed", with("codex", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"codex", "--profile", "safe"}, []string{"--profile", "unsafe"}
		}), "--profile unsafe"},
		{"codex's profile, as typed", with("codex", func(a *AgentInfo) {
			a.Command, a.Hooks = []string{"codex", "--profile", "safe"}, []string{"--profile", "safe"}
		}), ""},
		{"codex's approvals off", with("codex", func(a *AgentInfo) {
			a.ContinueArgv = slices.Concat(a.ContinueArgv, []string{"-a", "never"})
		}), "-a never"},
		{"claude's continue command that skips permissions", with("claude", func(a *AgentInfo) {
			a.ContinueArgv = slices.Concat(a.ContinueArgv, []string{"--dangerously-skip-permissions"})
		}), "--dangerously-skip-permissions"},
		{"codex's continue command with a sandbox mode", with("codex", func(a *AgentInfo) {
			a.ContinueArgv = slices.Concat(a.ContinueArgv, []string{"-c", `sandbox_mode="danger-full-access"`})
		}), `sandbox_mode="danger-full-access"`},
		{"codex's resume command with --yolo", with("codex", func(a *AgentInfo) {
			a.AgentSessionID, a.IDSource = id, "hook"
			a.ResumeArgv = []string{"codex", "--yolo", "resume", "--", "{agent_session_id}"}
		}), "--yolo"},
		{"codex's profile", with("codex", func(a *AgentInfo) { a.Inline = []string{"-pwork"} }), "-pwork"},

		// The user typed these, and the session's own command runs again.
		{"claude in bypass mode, typed", with("claude", func(a *AgentInfo) {
			a.Command = []string{"claude", "--permission-mode", "bypassPermissions"}
			a.Hooks = nil
		}), ""},
		{"claude's settings in bypass mode, typed", with("claude", func(a *AgentInfo) {
			a.Command = []string{"claude", "--settings", bypass}
			a.Hooks = nil
		}), ""},
		{"codex with a sandbox mode, typed", with("codex", func(a *AgentInfo) {
			a.Command = []string{"codex", "-c", `sandbox_mode="danger-full-access"`}
			a.Hooks = nil
		}), ""},
		// A resume by ID drops the typed flag, as it drops the command's
		// other arguments.
		{"claude resumed after a typed flag", with("claude", func(a *AgentInfo) {
			a.Command = []string{"claude", "--dangerously-skip-permissions", "--session-id", id}
			a.AgentSessionID, a.IDSource, a.Hooks = id, "chosen", nil
		}), ""},
		{"claude with a typed command and an untyped danger flag", with("claude", func(a *AgentInfo) {
			a.Command = []string{"claude", "--model", "opus"}
			a.Hooks = []string{"--dangerously-skip-permissions"}
		}), "--dangerously-skip-permissions"},
		// The rule is for each argument: one in the agent's resume command
		// or hooks passes when the session's own command holds it too, with
		// the same value.
		{"claude's resume command with a mode that the user typed", with("claude", func(a *AgentInfo) {
			a.Command = []string{"claude", "--permission-mode", "auto", "--session-id", id}
			a.AgentSessionID, a.IDSource, a.Hooks = id, "chosen", []string{"--dangerously-skip-permissions"}
			a.ResumeArgv = slices.Concat(a.ResumeArgv, []string{"--permission-mode", "auto"})
		}), "--dangerously-skip-permissions"},
		{"claude's resume command and hooks with flags that the user typed", with("claude", func(a *AgentInfo) {
			a.Command = []string{"claude", "--permission-mode", "auto", "--dangerously-skip-permissions", "--session-id", id}
			a.AgentSessionID, a.IDSource, a.Hooks = id, "chosen", []string{"--dangerously-skip-permissions"}
			a.ResumeArgv = slices.Concat(a.ResumeArgv, []string{"--permission-mode", "auto"})
		}), ""},
		{"claude's resume command with another mode than the user typed", with("claude", func(a *AgentInfo) {
			a.Command = []string{"claude", "--permission-mode", "acceptEdits", "--session-id", id}
			a.AgentSessionID, a.IDSource, a.Hooks = id, "chosen", nil
			a.ResumeArgv = slices.Concat(a.ResumeArgv, []string{"--permission-mode", "auto"})
		}), "--permission-mode auto"},
		// A program that is not in the agent table has no such flags.
		{"a command of no agent", AgentInfo{Kind: "custom", Argv: []string{"tool", "--yolo"}}, ""},
	} {
		argv, _, err := resumeArgv(&Manifest{Name: "app", Agent: c.agent})
		if c.bad == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		var pe *proto.Error
		if !errors.As(err, &pe) || pe.Code != dangerRefused || pe.Hint == "" || argv != nil ||
			!strings.Contains(pe.Message, "app did not start again") || !strings.Contains(pe.Message, strconv.Quote(clip(c.bad, 60))) {
			t.Errorf("%s: %q, %v, want the %s error for %q, with a hint", c.name, argv, err, dangerRefused, c.bad)
		}
	}
}

// The extra arguments go before a "--" that ends the options, else at the
// end, and the command given stays as it was.
func TestWithOptions(t *testing.T) {
	for _, c := range []struct {
		argv, want []string
	}{
		{[]string{"a", "x"}, []string{"a", "x", "-h", "-i"}},
		{[]string{"a", "--", "x"}, []string{"a", "-h", "-i", "--", "x"}},
		{[]string{"a", "--", "x", "--", "y"}, []string{"a", "-h", "-i", "--", "x", "--", "y"}},
		{[]string{"--"}, []string{"-h", "-i", "--"}},
	} {
		in := slices.Clone(c.argv)
		if got := withOptions(in, []string{"-h"}, nil, []string{"-i"}); !slices.Equal(got, c.want) || !slices.Equal(in, c.argv) {
			t.Errorf("withOptions(%q) = %q, want %q", c.argv, got, c.want)
		}
	}
}

func TestRestoreReportsSaveFailureOnParkedStopped(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))

	// 1. Lazy-restore parked-stopped path: point m.ID at a regular-file path
	// so LoadManifest(dirID) succeeds while m.Save() fails with ENOTDIR.
	dirID := "rstf2345"
	blockedID := "blkd2345"
	if err := os.MkdirAll(paths.SessionsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.SessionDir(blockedID), []byte("not-a-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manifest{
		Schema:  1,
		ID:      blockedID,
		Name:    "lazy-save-fail",
		Restart: Restart{Policy: "resume", MaxAttempts: 3},
		Run:     Runtime{BootID: "old-boot"},
		Status:  Status{State: StateIdle, Since: time.Now().UTC()},
		Wall:    &WallRecord{Level: api.LevelMicroVM, Driver: chv.DriverName},
	}
	if err := m.SaveTo(paths.Manifest(dirID)); err != nil {
		t.Fatal(err)
	}

	results := Restore(false)
	if len(results) != 1 || results[0].ID != dirID || results[0].Action != "failed" {
		t.Fatalf("Restore(lazy save failure) = %+v, want Action=failed", results)
	}

	// 1b. Corrupt manifest must be reported as Action=failed instead of omitted (Codex #10).
	const badID = "rstb2345"
	if err := os.MkdirAll(paths.SessionDir(badID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Manifest(badID), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	results2 := Restore(true)
	var sawBad bool
	for _, r := range results2 {
		if r.ID == badID && r.Action == "failed" && strings.Contains(r.Why, "cannot read manifest") && r.Hint != "" {
			sawBad = true
		}
	}
	if !sawBad {
		t.Fatalf("Restore(true) omitted corrupt manifest %s: %+v", badID, results2)
	}
	_ = os.RemoveAll(paths.SessionDir(badID))

	// 2. CodeNoRoom parked-stopped path in runRestoreStart also reports Action=failed
	// when saving the stopped manifest fails.
	oldMem := admitMemoryLimit
	admitMemoryLimit = func() int64 { return 64 << 20 }
	t.Cleanup(func() { admitMemoryLimit = oldMem })

	m2 := &Manifest{
		Schema:  1,
		ID:      blockedID,
		Name:    "noroom-save-fail",
		Cwd:     home,
		Agent:   AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Limits:  Limits{MemoryMax: 512 << 20, MemoryAsked: 512 << 20},
		Restart: Restart{Policy: "resume", MaxAttempts: 3},
		Run:     Runtime{BootID: "old-boot"},
		Status:  Status{State: StateWorking, Since: time.Now().UTC()},
		Wall:    &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	var r2 RestoreResult
	runRestoreStart(m2, BootID(), &r2)
	if r2.Action != "failed" {
		t.Fatalf("runRestoreStart(no_room + save failure) = %+v, want Action=failed", r2)
	}
}

// TestStartAgainCleansUpOnDeliverSecretsFailure verifies Agy #5 / Codex #10.
func TestStartAgainCleansUpOnDeliverSecretsFailure(t *testing.T) {
	home := testhome.TempDir(t, "sags-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	oldStartSup := startSupervisor
	startSupervisor = func(*Manifest) error { return nil }
	t.Cleanup(func() { startSupervisor = oldStartSup })

	const id = "sags2345"
	m := &Manifest{
		Schema:  1,
		ID:      id,
		Name:    "secret-fail",
		Cwd:     home,
		Agent:   AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Secrets: []string{"API_KEY"},
		Status:  Status{State: StateStopped},
		Wall:    &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	_, _, err := startAgain(m, again{
		label:   resumedLabel,
		reason:  "test resume",
		secrets: map[string]api.Secret{"API_KEY": "secret-val"},
	})
	if err == nil {
		t.Fatal("expected deliverSecrets error, got nil")
	}
	reloaded, lerr := LoadManifest(id)
	if lerr != nil {
		t.Fatal(lerr)
	}
	if reloaded.Status.State == StateStarting {
		t.Fatalf("manifest stayed in StateStarting after deliverSecrets failure (reservation leaked): %+v", reloaded.Status)
	}

	// 2. Unwalled startSessionProc failure must mark manifest StateErrored instead of leaving StateStarting (Agy #6).
	startSupervisor = func(*Manifest) error { return errors.New("launch boom") }
	const unwID = "unwf2345"
	unw := &Manifest{
		Schema: 1,
		ID:     unwID,
		Name:   "unwalled-fail",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Status: Status{State: StateStopped},
	}
	if err := unw.Save(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := startAgain(unw, again{label: resumedLabel, reason: "test unwalled"}); err == nil {
		t.Fatal("expected startSessionProc error for unwalled session, got nil")
	}
	reloadedUnw, lerr := LoadManifest(unwID)
	if lerr != nil || reloadedUnw.Status.State != StateErrored {
		t.Fatalf("unwalled manifest after launch failure = (%+v, %v), want StateErrored", reloadedUnw, lerr)
	}

	// 3. cleanupFailedRestart must preserve reservation and return error when shutdown is unconfirmed (Codex #5).
	fakeSystemctl(t, "loaded\n", nil)
	oldStopWait := stopWait
	stopWait = 30 * time.Millisecond
	t.Cleanup(func() { stopWait = oldStopWait })
	const keepID = "keep2345"
	keepM := &Manifest{
		Schema: 1,
		ID:     keepID,
		Name:   "unconfirmed-stop",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Limits: Limits{MemoryMax: 512 << 20, Declared: 512 << 20},
		Run:    Runtime{Unit: UnitName(keepID), BootID: BootID()},
		Status: Status{State: StateStarting, Since: time.Now().UTC()},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := keepM.Save(); err != nil {
		t.Fatal(err)
	}
	if cerr := cleanupFailedRestart(keepM, true, errors.New("secrets timed out"), nil); cerr == nil {
		t.Fatal("cleanupFailedRestart returned nil despite unconfirmed unit stop")
	}
	reloadedKeep, lerr := LoadManifest(keepID)
	if lerr != nil || reloadedKeep.Status.State != StateStarting || !countsTowardAdmission(reloadedKeep, BootID(), time.Now().UTC()) {
		t.Fatalf("manifest reservation released on unconfirmed shutdown: (%+v, %v)", reloadedKeep, lerr)
	}

	// 4. Shared admitFootprintIndex serves sequential Restore admissions with a single directory scan (Codex #9).
	oldMem := admitMemoryLimit
	admitMemoryLimit = func() int64 { return 3 << 30 }
	t.Cleanup(func() { admitMemoryLimit = oldMem })
	idx := &admitFootprintIndex{}
	for i, sid := range []string{"idxa2345", "idxb2345", "idxc2345"} {
		sm := &Manifest{
			Schema: 1,
			ID:     sid,
			Name:   sid,
			Cwd:    home,
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Limits: Limits{MemoryMax: 1 << 30, MemoryAsked: 1 << 30},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
		}
		err := admitSandboxWith(sm, admitOptions{Verb: "restore", Count: 1, SkipDrain: true, Footprint: idx})
		if i < 2 && err != nil {
			t.Fatalf("indexed admit %d failed: %v", i, err)
		}
		if i == 2 && !isProtoErrorCode(err, api.CodeNoRoom) {
			t.Fatalf("third indexed admit = %v, want no_room", err)
		}
	}
	if idx.scans != 1 {
		t.Fatalf("admitFootprintIndex scans = %d across 3 admissions, want 1", idx.scans)
	}

	// 5. startAgain refreshes admitFootprintIndex after waitStarted:
	// (a) a StateErrored manifest returned by waitStarted is dropped from the index;
	// (b) sequential Nitro restores clear startingBytes once started instead of double-counting
	// against live sysfs.MemPoolFreeBytes.
	admitMemoryLimit = func() int64 { return 16 << 30 }
	errIdx := &admitFootprintIndex{}
	const errWaitID = "erwt2345"
	errM := &Manifest{
		Schema: 1,
		ID:     errWaitID,
		Name:   "errored-wait",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Limits: Limits{MemoryMax: 512 << 20, MemoryAsked: 512 << 20},
		Status: Status{State: StateStopped},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := errM.Save(); err != nil {
		t.Fatal(err)
	}
	startSupervisor = func(sm *Manifest) error {
		failed := *sm
		failed.Status = Status{State: StateErrored, Since: time.Now().UTC(), Reason: "agent exited immediately"}
		failed.Run.AgentPID = 0
		return failed.Save()
	}
	if _, _, err := startAgain(errM, again{
		label:      restoredLabel,
		reason:     "test restore",
		skipDrain:  true,
		admitIndex: errIdx,
	}); err == nil {
		t.Fatal("startAgain(StateErrored after waitStarted) succeeded, want error")
	}
	if _, pinned := errIdx.entries[errWaitID]; pinned {
		t.Fatalf("errored session %s stayed pinned in admitFootprintIndex: %+v", errWaitID, errIdx.entries[errWaitID])
	}

	// (b) Sequential Nitro restores with a 2-sandbox pool.
	nitro1 := &Manifest{
		Schema: 1,
		ID:     "ntr12345",
		Name:   "nitro-1",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Limits: Limits{MemoryMax: 512 << 20, MemoryAsked: 512 << 20, CPUs: 2},
		Status: Status{State: StateStopped},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: nitro.DriverName},
	}
	nitro2 := &Manifest{
		Schema: 1,
		ID:     "ntr22345",
		Name:   "nitro-2",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Limits: Limits{MemoryMax: 512 << 20, MemoryAsked: 512 << 20, CPUs: 2},
		Status: Status{State: StateStopped},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: nitro.DriverName},
	}
	for _, nm := range []*Manifest{nitro1, nitro2} {
		if err := nm.Save(); err != nil {
			t.Fatal(err)
		}
	}
	unitMem := sandboxDeclaredMemory(nitro1)
	poolTotal := 2 * unitMem
	poolFree := poolTotal
	oldNitroState := readNitroAdmitState
	readNitroAdmitState = func() nitroAdmitState {
		return nitroAdmitState{
			HostCPUs: 16,
			Sysfs: nitro.SysfsInfo{
				HasMemPool:       true,
				MemPoolBytes:     poolTotal,
				MemPoolFreeBytes: poolFree,
				HasPCIeSlots:     true,
				PCIeSlots:        64,
			},
		}
	}
	t.Cleanup(func() { readNitroAdmitState = oldNitroState })
	startSupervisor = func(sm *Manifest) error {
		poolFree -= sandboxDeclaredMemory(sm)
		sock := paths.Socket(sm.ID)
		if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
			return err
		}
		ln, err := net.Listen("unix", sock)
		if err != nil {
			return err
		}
		t.Cleanup(func() { _ = ln.Close() })
		started := *sm
		started.Run.AgentPID = 4242
		started.Status = Status{State: StateIdle, Since: time.Now().UTC()}
		return started.Save()
	}
	nitroIdx := &admitFootprintIndex{}
	if _, _, err := startAgain(nitro1, again{
		label:      restoredLabel,
		reason:     "test nitro restore 1",
		skipDrain:  true,
		admitIndex: nitroIdx,
	}); err != nil {
		t.Fatalf("first Nitro startAgain failed: %v", err)
	}
	if nitroIdx.nitro.startingBytes != 0 || nitroIdx.nitro.activeBytes != unitMem {
		t.Fatalf("admitFootprintIndex after first Nitro start = (starting=%d active=%d), want (0, %d)",
			nitroIdx.nitro.startingBytes, nitroIdx.nitro.activeBytes, unitMem)
	}
	if _, _, err := startAgain(nitro2, again{
		label:      restoredLabel,
		reason:     "test nitro restore 2",
		skipDrain:  true,
		admitIndex: nitroIdx,
	}); err != nil {
		t.Fatalf("second Nitro startAgain falsely refused (stale startingBytes): %v", err)
	}
	if nitroIdx.scans != 1 || nitroIdx.nitro.startingBytes != 0 || nitroIdx.nitro.activeBytes != poolTotal {
		t.Fatalf("nitroIdx after two restores = (scans=%d starting=%d active=%d), want (1, 0, %d)",
			nitroIdx.scans, nitroIdx.nitro.startingBytes, nitroIdx.nitro.activeBytes, poolTotal)
	}
	nitro3 := &Manifest{
		Schema: 1,
		ID:     "ntr32345",
		Name:   "nitro-3",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Limits: Limits{MemoryMax: 512 << 20, MemoryAsked: 512 << 20, CPUs: 2},
		Status: Status{State: StateStopped},
		Wall:   &WallRecord{Level: api.LevelMicroVM, Driver: nitro.DriverName},
	}
	if err := nitro3.Save(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := startAgain(nitro3, again{
		label:      restoredLabel,
		reason:     "test nitro restore 3",
		skipDrain:  true,
		admitIndex: nitroIdx,
	}); !isProtoErrorCode(err, api.CodeNoRoom) {
		t.Fatalf("third Nitro startAgain = %v, want no_room", err)
	}

	// 5. Persisted StopUnconfirmed blocks Fork, Restore and non-systemd Stop/Resume/Delete
	// on the same boot, allows systemd Stop to recover once unit teardown succeeds, and
	// clears automatically after a host reboot (different BootID).
	const uncID = "unc72345"
	uncM := &Manifest{
		Schema: 1,
		ID:     uncID,
		Name:   "unconfirmed-disk",
		Cwd:    home,
		Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Run:    Runtime{BootID: BootID(), StopUnconfirmed: true},
		Status: Status{State: StateErrored, Since: time.Now().UTC(), Source: "system", Reason: "sandbox stop did not confirm exit"},
		Wall:   &WallRecord{Level: api.LevelProcess, Driver: api.LevelProcess},
	}
	if err := uncM.Save(); err != nil {
		t.Fatal(err)
	}
	if !uncM.HasUnconfirmedStop() {
		t.Fatal("HasUnconfirmedStop() = false on current boot, want true")
	}
	if _, err := Fork(api.ForkArgs{ID: uncID}); !isProtoErrorCode(err, "stop_failed") {
		t.Fatalf("Fork on StopUnconfirmed = %v, want stop_failed", err)
	}
	if r, ok := restoreOneWith(uncID, nil, BootID(), true, nil, nil, false); !ok || r.Action != "skipped" || !strings.Contains(r.Why, "confirm exit") {
		t.Fatalf("restoreOneWith on StopUnconfirmed = (%+v, %v), want skipped", r, ok)
	}
	if _, err := Stop(api.StopArgs{ID: uncID}); !isProtoErrorCode(err, "stop_failed") {
		t.Fatalf("Stop without unit on StopUnconfirmed = %v, want stop_failed", err)
	}
	if _, err := Resume(api.ResumeArgs{ID: uncID}); !isProtoErrorCode(err, "stop_failed") {
		t.Fatalf("Resume without unit on StopUnconfirmed = %v, want stop_failed", err)
	}
	if _, err := Delete(uncID); !isProtoErrorCode(err, "stop_failed") {
		t.Fatalf("Delete without unit on StopUnconfirmed = %v, want stop_failed", err)
	}
	// Reboot (mismatched BootID) clears HasUnconfirmedStop automatically.
	rebooted := *uncM
	rebooted.Run.BootID = "different-boot-id"
	if cur := BootID(); cur != "" && rebooted.HasUnconfirmedStop() {
		t.Fatal("HasUnconfirmedStop() = true after BootID changed across reboot, want false")
	}
	// With a systemd unit whose teardown succeeds, Stop confirms exit and clears StopUnconfirmed.
	fakeSystemctl(t, "not-found\n", nil)
	uncM.Run.Unit = UnitName(uncID)
	if err := uncM.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := Stop(api.StopArgs{ID: uncID}); err != nil {
		t.Fatalf("Stop with systemd unit on StopUnconfirmed: %v", err)
	}
	cleared, lerr := LoadManifest(uncID)
	if lerr != nil || cleared.Run.StopUnconfirmed || cleared.Status.State != StateStopped {
		t.Fatalf("manifest after confirmed systemd Stop = (%+v, %v), want StopUnconfirmed=false StateStopped", cleared, lerr)
	}

	// 6. Concurrent admission outside the restore index must invalidate the cached
	// footprint under place.lock so the next restore admission rescans and
	// refuses over-subscription instead of overlooking the new reservation.
	t.Run("concurrent_admission_invalidates_restore_index", func(t *testing.T) {
		subHome := t.TempDir()
		t.Setenv("HOME", subHome)
		t.Setenv("XDG_STATE_HOME", filepath.Join(subHome, "state"))
		t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))
		oldLimit := admitMemoryLimit
		admitMemoryLimit = func() int64 { return 2 << 30 }
		t.Cleanup(func() { admitMemoryLimit = oldLimit })

		idx := &admitFootprintIndex{}
		m1 := &Manifest{
			Schema: 1,
			ID:     NewID(),
			Name:   "restore-1",
			Cwd:    subHome,
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Limits: Limits{MemoryMax: 1 << 30, MemoryAsked: 1 << 30},
			Status: Status{State: StateStopped},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := admitSandboxWith(m1, admitOptions{Verb: "restore", Count: 1, SkipDrain: true, Footprint: idx}); err != nil {
			t.Fatalf("admitSandboxWith(m1): %v", err)
		}
		if idx.scans != 1 {
			t.Fatalf("idx.scans after m1 = %d, want 1", idx.scans)
		}

		// Another process admits a 1 GiB sandbox using its own place.lock cycle.
		other := &Manifest{
			Schema: 1,
			ID:     NewID(),
			Name:   "concurrent-new",
			Cwd:    subHome,
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Limits: Limits{MemoryMax: 1 << 30, MemoryAsked: 1 << 30},
			Status: Status{State: StateStopped},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := admitSandbox(other); err != nil {
			t.Fatalf("admitSandbox(other): %v", err)
		}

		// Host now has 2 GiB / 2 GiB reserved; restore's next admission must
		// rescan and refuse m2 with no_room rather than relying on stale cache.
		m2 := &Manifest{
			Schema: 1,
			ID:     NewID(),
			Name:   "restore-2",
			Cwd:    subHome,
			Agent:  AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
			Limits: Limits{MemoryMax: 1 << 30, MemoryAsked: 1 << 30},
			Status: Status{State: StateStopped},
			Wall:   &WallRecord{Level: api.LevelProcess, Driver: "process"},
		}
		if err := admitSandboxWith(m2, admitOptions{Verb: "restore", Count: 1, SkipDrain: true, Footprint: idx}); !isProtoErrorCode(err, api.CodeNoRoom) {
			t.Fatalf("admitSandboxWith(m2 after concurrent admit) = %v, want no_room", err)
		}
		if idx.scans != 2 {
			t.Fatalf("idx.scans after concurrent invalidation = %d, want 2", idx.scans)
		}
	})
}
