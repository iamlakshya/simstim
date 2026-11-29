package egress

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/agents"
)

// TestWalledAgentPhoneRemoteControlBlocked documents and verifies why vendor
// phone-relay features (Claude Code /remote-control and Codex Remote
// Connections) cannot bypass a walled session's model gateway or guard.
func TestWalledAgentPhoneRemoteControlBlocked(t *testing.T) {
	claude, ok := agents.Find("claude")
	if !ok || claude.ModelGuard == nil {
		t.Fatal("claude agent or ModelGuard missing")
	}
	codex, ok := agents.Find("codex")
	if !ok || codex.SubscriptionGateway == nil || codex.SubscriptionGateway.Guard == nil {
		t.Fatal("codex agent or SubscriptionGateway.Guard missing")
	}

	// Direct CONNECT to model hosts is always refused even under preset = "open".
	eng, err := NewEngine(Config{Sandbox: SandboxConfig{Preset: PresetOpen}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"api.anthropic.com", "api.openai.com", "chatgpt.com"} {
		d := eng.Decide(Request{Host: host, Port: 443})
		if d.Action != ActionDeny {
			t.Errorf("direct CONNECT %s under preset=open = %s, want deny", host, d.Action)
		}
	}

	// Claude Remote Control uses control-plane endpoints outside /v1/messages.
	for _, ep := range []struct{ method, path string }{
		{"POST", "/v1/environments"},
		{"GET", "/v1/sessions"},
		{"POST", "/v1/sessions"},
	} {
		if ref := checkModelPath(claude.ModelGuard, ep.method, ep.path, nil); ref == nil {
			t.Errorf("claudeGuard allowed %s %s, want refusal", ep.method, ep.path)
		}
	}
	if ref := checkModelPath(claude.ModelGuard, "POST", "/v1/messages", nil); ref != nil {
		t.Errorf("claudeGuard refused POST /v1/messages: %+v", ref)
	}

	// Codex walled config disables WebSockets and restricts /gw/chatgpt to inference paths.
	if !strings.Contains(codex.SubscriptionGateway.ConfigTmpl, "supports_websockets = false") {
		t.Error("codex subscription gateway template should disable websockets")
	}
	for _, ep := range []struct{ method, path string }{
		{"POST", "/backend-api/codex/remote-connections"},
		{"GET", "/backend-api/wham/tasks"},
	} {
		if ref := checkModelPath(codex.SubscriptionGateway.Guard, ep.method, ep.path, nil); ref == nil {
			t.Errorf("codexChatGPTGuard allowed %s %s, want refusal", ep.method, ep.path)
		}
	}
	if ref := checkModelPath(codex.SubscriptionGateway.Guard, "POST", "/backend-api/codex/responses", nil); ref != nil {
		t.Errorf("codexChatGPTGuard refused POST /backend-api/codex/responses: %+v", ref)
	}
}
