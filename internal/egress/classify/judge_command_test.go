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

// TestJudgeHelperProcess acts as a portable command judge subprocess when
// CLASSIFY_TEST_HELPER=1 is set.
func TestJudgeHelperProcess(t *testing.T) {
	if os.Getenv("CLASSIFY_TEST_HELPER") != "1" {
		return
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		os.Exit(2)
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
