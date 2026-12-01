package host

import (
	"slices"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
)

func TestAgentArgvAppendsAgentArgsAndKeepsHooks(t *testing.T) {
	claude, ok := agents.Find("claude")
	if !ok {
		t.Fatal("claude missing from the agent table (agents.All)")
	}

	// Extra prompt arguments append after launch + hooks while keeping --session-id.
	a := NewArgs{Agent: "claude", AgentArgs: []string{"-p", "explain this repo"}}
	out, hooks, uuid := agentArgv(claude.Launch, a, claude, true, false)
	if len(hooks) == 0 {
		t.Fatal("expected claude hooks to remain attached")
	}
	if !passesID(out, uuid) {
		t.Errorf("expected session uuid %s in argv %q", uuid, out)
	}
	if len(out) < 2 || !slices.Equal(out[len(out)-2:], []string{"-p", "explain this repo"}) {
		t.Errorf("argv tail = %q, want [-p \"explain this repo\"]", out)
	}

	// --resume drops the auto-generated --session-id placeholder so claude --resume works cleanly.
	aResume := NewArgs{Agent: "claude", AgentArgs: []string{"--resume"}}
	outResume, hooksResume, uuidResume := agentArgv(claude.Launch, aResume, claude, true, false)
	if len(hooksResume) == 0 {
		t.Fatal("expected hooks on --resume")
	}
	if passesID(outResume, uuidResume) {
		t.Errorf("expected --session-id to be omitted when --resume is passed: %q", outResume)
	}
	if slices.Contains(outResume, "--session-id") {
		t.Errorf("unexpected --session-id flag in %q", outResume)
	}
	if outResume[len(outResume)-1] != "--resume" {
		t.Errorf("last arg = %q, want --resume", outResume[len(outResume)-1])
	}

	// processAgentArgv applies the exact same rules for walled sessions.
	wOut, wHooks, wUUID := processAgentArgv(claude.Launch, aResume, claude, true, false, "/run/bin/hook")
	if len(wHooks) == 0 || passesID(wOut, wUUID) || slices.Contains(wOut, "--session-id") || wOut[len(wOut)-1] != "--resume" {
		t.Errorf("processAgentArgv(--resume) = %q (hooks=%d)", wOut, len(wHooks))
	}

	// Codex keeps --no-daemon, hooks, inline --no-alt-screen and appends AgentArgs.
	codex, ok := agents.Find("codex")
	if !ok {
		t.Fatal("codex missing from the agent table (agents.All)")
	}
	aCodex := NewArgs{Agent: "codex", Inline: true, AgentArgs: []string{"exec", "fix tests"}}
	cOut, cHooks, _ := processAgentArgv(codex.Launch, aCodex, codex, true, true, "/run/bin/hook")
	if len(cHooks) == 0 || !slices.Contains(cOut, "--no-daemon") || !slices.Contains(cOut, "--no-alt-screen") {
		t.Errorf("codex argv missing defaults: %q", cOut)
	}
	if !slices.Equal(cOut[len(cOut)-2:], []string{"exec", "fix tests"}) {
		t.Errorf("codex argv tail = %q, want [exec \"fix tests\"]", cOut)
	}
}
