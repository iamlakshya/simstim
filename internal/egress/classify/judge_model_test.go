package classify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestJudgeRequestStrictFieldsAndNoLeak(t *testing.T) {
	t.Parallel()

	// Verify JudgeRequest JSON fields strictly match spec 7.8 allowlist.
	allowedFields := map[string]bool{
		"host": true, "port": true, "registrable": true, "already_reached": true,
		"domain_age": true, "popularity": true, "method": true, "path": true,
		"repo": true, "ecosystems": true, "agent": true, "profile": true, "task": true,
	}
	rt := reflect.TypeOf(JudgeRequest{})
	for i := range rt.NumField() {
		tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]
		if !allowedFields[tag] {
			t.Fatalf("unexpected JudgeRequest field %q", tag)
		}
	}

	var capturedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		capturedBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"decision\":\"allow\",\"reason\":\"fits task\",\"scope\":\"session\"}"}}]}`)
	}))
	defer srv.Close()

	mj, err := NewModelJudge(ModelJudgeOptions{
		Endpoint:   srv.URL + "/v1",
		Model:      "test-model",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewModelJudge: %v", err)
	}

	longPath := "/" + strings.Repeat("p", 320) + "?secret_query=SUPER_SECRET_TOKEN&body=LEAK_ME"
	cl, err := New(Options{
		Config: api.ClassifierConfig{
			Judge:    api.ClassifierJudgeModel,
			Endpoint: srv.URL + "/v1",
			Model:    "test-model",
			MaxScope: api.ClassifierScopeOnce,
		},
		Session: SessionContext{
			Agent:      "claude",
			Profile:    "backend",
			Repo:       "github.com/acme/api",
			Ecosystems: []string{"go"},
			Task:       "Integrate Stripe billing API",
		},
		Judge: mj,
	})
	if err != nil {
		t.Fatalf("New classifier: %v", err)
	}
	defer cl.Close()

	res := cl.Classify(context.Background(), Input{
		Host:   "docs.stripe.com",
		Port:   443,
		Method: "GET",
		Path:   longPath,
	})
	if res.Decision != DecisionAllow {
		t.Fatalf("Decision = %q, want allow (res=%+v)", res.Decision, res)
	}
	// Scope must be clamped to once despite model asking for session.
	if res.Scope != api.ClassifierScopeOnce {
		t.Fatalf("Scope = %q, want once (clamped to max_scope)", res.Scope)
	}
	if strings.Contains(capturedBody, "SUPER_SECRET_TOKEN") || strings.Contains(capturedBody, "LEAK_ME") {
		t.Fatalf("judge prompt leaked query string: %s", capturedBody)
	}
	var wire struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(capturedBody), &wire); err != nil {
		t.Fatalf("unmarshal judge HTTP body: %v", err)
	}
	if len(wire.Messages) != 2 {
		t.Fatalf("want 2 messages, got %d", len(wire.Messages))
	}
	var gotReq JudgeRequest
	if err := json.Unmarshal([]byte(wire.Messages[1].Content), &gotReq); err != nil {
		t.Fatalf("user message must be strict JSON JudgeRequest: %v (%s)", err, wire.Messages[1].Content)
	}
	if len(gotReq.Path) > MaxPathBytes {
		t.Fatalf("path len = %d, want <= %d", len(gotReq.Path), MaxPathBytes)
	}
	if gotReq.Task != "Integrate Stripe billing API" || gotReq.Repo != "github.com/acme/api" || gotReq.Agent != "claude" {
		t.Fatalf("session context missing from JudgeRequest: %+v", gotReq)
	}
}

func TestAnthropicModelJudge(t *testing.T) {
	t.Parallel()

	var gotAPIKey string
	var gotVersion string
	var mu sync.Mutex
	anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAPIKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		mu.Unlock()
		if r.URL.Path != "/v1/messages" {
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		resp := map[string]any{
			"content": []map[string]string{{
				"type": "text",
				"text": "```json\n{\"decision\":\"allow\",\"reason\":\"matches repo\",\"scope\":\"once\"}\n```",
			}},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer anthSrv.Close()

	// Verify bare https://api.anthropic.com normalises to /v1/messages.
	bareAnth, err := NewModelJudge(ModelJudgeOptions{
		Endpoint: "https://api.anthropic.com",
		Model:    "claude-haiku-4-5",
	})
	if err != nil {
		t.Fatalf("NewModelJudge bare anthropic: %v", err)
	}
	if bareAnth.endpoint != "https://api.anthropic.com/v1/messages" || !bareAnth.isAnthropic {
		t.Fatalf("bare anthropic endpoint = %q (isAnthropic=%v)", bareAnth.endpoint, bareAnth.isAnthropic)
	}

	mj, err := NewModelJudge(ModelJudgeOptions{
		Endpoint:   anthSrv.URL + "/v1/messages",
		Model:      "claude-haiku-4-5",
		KeyFunc:    func(string) string { return "sk-ant-test-secret" },
		HTTPClient: anthSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewModelJudge anthropic: %v", err)
	}
	ans, err := mj.Judge(context.Background(), JudgeRequest{Host: "docs.stripe.com", Port: 443, Task: "billing"})
	if err != nil {
		t.Fatalf("Anthropic Judge: %v", err)
	}
	if ans.Decision != DecisionAllow || ans.Reason != "matches repo" {
		t.Fatalf("unexpected Anthropic answer: %+v", ans)
	}
	mu.Lock()
	if gotAPIKey != "sk-ant-test-secret" || gotVersion != anthropicAPIVersion {
		mu.Unlock()
		t.Fatalf("headers key=%q version=%q", gotAPIKey, gotVersion)
	}
	mu.Unlock()
}

func TestParseJudgeAnswerJSONRejectsTrailingData(t *testing.T) {
	t.Parallel()

	bad := []string{
		`{"decision":"allow","reason":"ok","scope":"once"} {"decision":"deny","reason":"second"}`,
		`{"decision":"allow","reason":"ok","scope":"once"} extra prose`,
		"```json\n{\"decision\":\"allow\",\"reason\":\"ok\"} trailing\n```",
	}
	for _, raw := range bad {
		if ans, ok := ParseJudgeAnswerJSON([]byte(raw)); ok {
			t.Errorf("ParseJudgeAnswerJSON(%q) = (%+v, true), want ok=false", raw, ans)
		}
	}
	if ans, ok := ParseJudgeAnswerJSON([]byte("  {\"decision\":\"allow\",\"reason\":\"ok\",\"scope\":\"once\"} \n\t ")); !ok || ans.Decision != DecisionAllow {
		t.Fatalf("valid JSON with trailing whitespace failed: (%+v, %v)", ans, ok)
	}
}

func TestModelJudgeRejectsOversizedResponse(t *testing.T) {
	t.Parallel()

	prefix := `{"choices":[{"message":{"content":"{\"decision\":\"allow\",\"reason\":\"ok\",\"scope\":\"once\"}"}}]}`
	padded := prefix + strings.Repeat(" ", MaxModelResponseBytes-len(prefix)) + "INVALID_TRAILING_GARBAGE"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, padded)
	}))
	defer srv.Close()

	mj, err := NewModelJudge(ModelJudgeOptions{
		Endpoint:   srv.URL + "/v1",
		Model:      "test-model",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewModelJudge: %v", err)
	}
	ans, err := mj.Judge(context.Background(), JudgeRequest{Host: "oversize.example", Port: 443})
	if err == nil {
		t.Fatalf("ModelJudge accepted oversized malformed response as %+v, want overflow error", ans)
	}
}
