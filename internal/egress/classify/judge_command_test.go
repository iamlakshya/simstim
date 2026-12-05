package classify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestCommandJudge(t *testing.T) {
	// CommandJudge invoking this test binary in helper mode (portable, no shell).
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cj, err := NewCommandJudge(fmt.Sprintf("%q -test.run=^TestJudgeHelperProcess$", exe))
	if err != nil {
		t.Fatalf("NewCommandJudge: %v", err)
	}
	t.Setenv("CLASSIFY_TEST_HELPER", "1")
	cmdAns, err := cj.Judge(context.Background(), JudgeRequest{
		Host: "api.stripe.com",
		Port: 443,
		Task: "Stripe webhook verification",
	})
	if err != nil {
		t.Fatalf("CommandJudge: %v", err)
	}
	if cmdAns.Decision != DecisionAllow || !strings.Contains(cmdAns.Reason, "Stripe") {
		t.Fatalf("CommandJudge answer = %+v", cmdAns)
	}
}

func TestCommandJudgeRejectsOversizedOutput(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cj, err := NewCommandJudge(fmt.Sprintf("%q -test.run=^TestJudgeHelperProcess$", exe))
	if err != nil {
		t.Fatalf("NewCommandJudge: %v", err)
	}
	t.Setenv("CLASSIFY_TEST_HELPER", "oversize")
	ans, err := cj.Judge(context.Background(), JudgeRequest{Host: "oversize.example", Port: 443})
	if err == nil {
		t.Fatalf("CommandJudge accepted oversized malformed stdout as %+v, want overflow error", ans)
	}
}

// Regression test for T0656 #19 and R2-7a-codex #12: NewCommandJudge rejects
// empty argv[0] with a Try: hint and shares api.SplitShellWords parsing.
func TestNewCommandJudgeRejectsEmptyArgv0(t *testing.T) {
	t.Parallel()

	for _, cmd := range []string{`"" --flag`, `'' --flag`, `"   " --flag`, `""`} {
		_, err := NewCommandJudge(cmd)
		if err == nil {
			t.Fatalf("NewCommandJudge(%q) unexpectedly succeeded", cmd)
		}
		if !strings.Contains(err.Error(), "Try:") {
			t.Fatalf("NewCommandJudge(%q) err = %q, want Try: hint", cmd, err.Error())
		}
		if strings.Contains(err.Error(), "%!w(<nil>)") {
			t.Fatalf("NewCommandJudge(%q) err formatted nil wrap: %q", cmd, err.Error())
		}
	}
}

// TestJudgeHelperProcess acts as a portable command judge subprocess when
// CLASSIFY_TEST_HELPER=1 is set.
func TestJudgeHelperProcess(t *testing.T) {
	mode := os.Getenv("CLASSIFY_TEST_HELPER")
	if mode == "" {
		return
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(2)
	}
	if mode == "oversize" {
		prefix := `{"decision":"allow","reason":"ok","scope":"once"}`
		_, _ = io.WriteString(os.Stdout, prefix+strings.Repeat(" ", maxCommandStdoutBytes-len(prefix))+"INVALID_TRAILING_GARBAGE")
		os.Exit(0)
	}
	var req JudgeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		os.Exit(3)
	}
	ans := JudgeAnswer{Decision: DecisionUnsure, Reason: "unknown host"}
	if strings.Contains(strings.ToLower(req.Task), "stripe") && req.Host == "api.stripe.com" {
		ans = JudgeAnswer{Decision: DecisionAllow, Reason: "matches Stripe task", Scope: "session"}
	}
	_ = json.NewEncoder(os.Stdout).Encode(ans)
	os.Exit(0)
}
