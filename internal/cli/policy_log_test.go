package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestPolicyLogValidationAndLiveRead(t *testing.T) {
	th := newTestHost(t)
	t.Setenv("NO_COLOR", "1")

	// Missing --in fails with exit 4 (layer_missing).
	if got, code := lineErr(t, "policy", "log"); code != 4 || !strings.Contains(got, "say which session's policy log") {
		t.Fatalf("policy log without --in: code=%d out=%q", code, got)
	}
	// Unknown --door fails with exit 2.
	if got, code := lineErr(t, "policy", "log", "--in", "box/s1", "--door", "bogus"); code != 2 || !strings.Contains(got, "unknown policy log door") {
		t.Fatalf("policy log bad door: code=%d out=%q", code, got)
	}
	// Bad --since fails with exit 2.
	if got, code := lineErr(t, "policy", "log", "--in", "box/s1", "--since", "notaduration"); code != 2 || !strings.Contains(got, "not a valid duration") {
		t.Fatalf("policy log bad since: code=%d out=%q", code, got)
	}

	// Create a stopped walled session manifest and trusted audit.jsonl on the fake host.
	id := api.NewSessionID()
	sessDir := filepath.Join(th.h.Home, ".local", "state", brand.Name, "sessions", id)
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := host.Manifest{
		ID: id, Name: "auth-fix", Agent: host.AgentInfo{Kind: "claude"}, Cwd: "/work/app",
		CreatedAt: time.Now().UTC().Add(-time.Hour),
		Status:    host.Status{State: host.StateStopped, Since: time.Now().UTC().Add(-5 * time.Minute)},
		Wall:      &host.WallRecord{Level: api.LevelProcess, Driver: "process", ExposedSecrets: []string{"OPENAI_API_KEY"}},
	}
	mb, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(sessDir, "manifest.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var lines strings.Builder
	for _, e := range []api.PolicyLogEntry{
		{Time: now.Add(-2 * time.Hour).Format(time.RFC3339), Event: "start", Session: id, Wall: "process", Driver: "process"},
		{Time: now.Add(-10 * time.Minute).Format(time.RFC3339), Event: "secret_exposed", Session: id, Detail: "OPENAI_API_KEY"},
		{Time: now.Add(-2 * time.Minute).Format(time.RFC3339), Event: "egress_denied", Session: id, Detail: "evil.example:443" + hostile},
	} {
		eb, _ := json.Marshal(e)
		lines.Write(eb)
		lines.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(sessDir, "audit.jsonl"), []byte(lines.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plain text output cleans hostile host bytes and filters by --door/--since.
	out := ok(t, "policy", "log", "--in", "box/auth-fix")
	noHostBits(t, "policy log", out)
	for _, want := range []string{"secret", "exposed", "OPENAI_API_KEY", "net", "deny", "evil.example:443"} {
		if !strings.Contains(out, want) {
			t.Errorf("policy log missing %q:\n%s", want, out)
		}
	}

	filtered := ok(t, "policy", "log", "--in", "box/auth-fix", "--door", "net", "--since", "30m")
	if strings.Contains(filtered, "OPENAI_API_KEY") || !strings.Contains(filtered, "evil.example:443") {
		t.Errorf("policy log --door net --since 30m unexpected:\n%s", filtered)
	}

	// JSON output returns an array with v=1 elements and a structured detail object.
	rawJSON := okJSON(t, "policy", "log", "--in", "box/auth-fix", "--door", "secret", "--json")
	if err := schema.ValidateCLIOutput("policy_log", []byte(rawJSON)); err != nil {
		t.Fatalf("policy log --json failed schema validation: %v\n%s", err, rawJSON)
	}
	var items []schema.PolicyLogEntry
	if err := json.Unmarshal([]byte(rawJSON), &items); err != nil {
		t.Fatalf("unmarshal policy log json: %v\n%s", err, rawJSON)
	}
	if len(items) != 1 || items[0].V != 1 || items[0].Event != "secret_exposed" || items[0].Door != "secret" ||
		items[0].Detail == nil || items[0].Detail.Decision != "exposed" || len(items[0].Detail.Secrets) != 1 || items[0].Detail.Secrets[0] != "OPENAI_API_KEY" {
		t.Fatalf("unexpected policy log json: %+v", items)
	}
}

func TestPolicyLogReadableAndJSONGoldens(t *testing.T) {
	exit0 := 0
	exit137 := 137
	entries := []api.PolicyLogEntry{
		{Time: "2026-11-29T00:00:20Z", Event: "start", Session: "abcd2345", Wall: "microvm", Driver: "chv"},
		{Time: "2026-11-29T00:00:21Z", Event: "wall_downgraded", Session: "abcd2345", Wall: "process", Driver: "process", Detail: "from microvm"},
		{Time: "2026-11-29T00:00:22Z", Event: "secrets_armed", Session: "abcd2345", Detail: "routes=2"},
		{Time: "2026-11-29T00:00:23Z", Event: "secret_exposed", Session: "abcd2345", Detail: "OPENAI_API_KEY"},
		{Time: "2026-11-29T00:00:24.18Z", Event: "egress", Session: "abcd2345", Detail: `{"v":1,"t":"2026-11-29T00:00:24.18Z","kind":"net","host":"example.com","port":443,"mode":"splice","method":"CONNECT","status":200,"up":1877,"down":6467,"rule":"preset:open","decision":"allow"}`},
		{Time: "2026-11-29T00:00:24.20Z", Event: "egress", Session: "abcd2345", Detail: `{"v":1,"t":"2026-11-29T00:00:24.20Z","kind":"net","host":"169.254.169.254","port":80,"mode":"http","method":"GET","path":"/","status":403,"rule":"range","decision":"deny","why":"link-local and cloud metadata (RFC 3927)"}`},
		{Time: "2026-11-29T00:00:25Z", Event: "egress", Session: "abcd2345", Detail: `{"v":1,"kind":"dns","host":"example.com","mode":"synthetic","rule":"preset:open","decision":"allow","why":"synthetic"}`},
		{Time: "2026-11-29T00:00:26Z", Event: "egress", Session: "abcd2345", Detail: `{"v":1,"kind":"net","host":"api.anthropic.com","port":443,"mode":"gateway","method":"POST","path":"/v1/messages","status":200,"up":900,"down":4200,"rule":"agent:claude","secret":"ANTHROPIC_API_KEY","decision":"allow","tokens":{"model":"claude-sonnet-4-5","input_tokens":1000,"output_tokens":250,"total_tokens":1250},"usage":"reported"}`},
		{Time: "2026-11-29T00:00:27Z", Event: "egress", Session: "abcd2345", Detail: `{"v":1,"kind":"net","host":"api.anthropic.com","port":443,"mode":"gateway","method":"POST","path":"/v1/messages","status":429,"rule":"model_budget","decision":"deny","why":"model budget reached (2000000/2000000 tokens)","budget_used":2000000,"budget_limit":2000000}`},
		{Time: "2026-11-29T00:00:28Z", Event: "egress", Session: "abcd2345", Detail: `{"v":1,"kind":"net","host":"github.com","port":443,"mode":"intercept","method":"POST","path":"/acme/api.git/git-receive-pack","status":403,"rule":"service:receive_pack","decision":"deny","why":"pushing ref \"refs/heads/main\" is not allowed"}`},
		{Time: "2026-11-29T00:00:29Z", Event: "policy_allow", Session: "abcd2345", Detail: "push:github.com/acme/api"},
		{Time: "2026-11-29T00:00:30Z", Event: "egress", Session: "abcd2345", Detail: `{"v":1,"kind":"net","host":"api.github.com","port":443,"mode":"intercept","method":"POST","path":"/repos/acme/api/tokens","status":201,"rule":"secret_minted","secret":"GITHUB_TOKEN","decision":"allow","minted":1}`},
		{Time: "2026-11-29T00:00:31Z", Event: "pull", Session: "abcd2345", Detail: "empty=false size=14336 head=a1b2c3d4e5f6"},
		{Time: "2026-11-29T00:00:32Z", Event: "pulled", Session: "abcd2345", Detail: "acme/api"},
		{Time: "2026-11-29T00:00:33Z", Event: "port_grant", Session: "abcd2345", Detail: "port 8080"},
		{Time: "2026-11-29T00:00:34Z", Event: "port_refused", Session: "abcd2345", Detail: "port 8080 peer inside session"},
		{Time: "2026-11-29T00:00:35Z", Event: "ssh_key_armed", Session: "abcd2345", Detail: "key=deploy fingerprint=SHA256:abc"},
		{Time: "2026-11-29T00:00:36Z", Event: "ssh_sign", Session: "abcd2345", Detail: `{"key":"deploy","fingerprint":"SHA256:abc","algorithm":"ssh-ed25519","host_key":"SHA256:xyz","host_key_type":"ssh-ed25519"}`},
		{Time: "2026-11-29T00:00:37Z", Event: "exec", Session: "abcd2345", Detail: "pytest"},
		{Time: "2026-11-29T00:00:38Z", Event: "upload", Session: "abcd2345", Detail: "spec.txt"},
		{Time: "2026-11-29T00:00:39Z", Event: "fork", Session: "abcd2345", Detail: "c1,c2"},
		{Time: "2026-11-29T00:00:40Z", Event: "guest_end", Session: "abcd2345", ExitCode: &exit0},
		{Time: "2026-11-29T00:00:41Z", Event: "link_error", Session: "abcd2345", ExitCode: &exit137, Signal: "SIGKILL", OOM: true},
	}

	var textBuf strings.Builder
	mapped := make([]schema.PolicyLogEntry, len(entries))
	var ndjsonBuf bytes.Buffer
	for i, e := range entries {
		textBuf.WriteString(formatPolicyLogLine(e, time.UTC))
		textBuf.WriteByte('\n')
		mapped[i] = mapPolicyLogEntry(e)
		if err := writePolicyLogJSONLine(&ndjsonBuf, e); err != nil {
			t.Fatalf("writePolicyLogJSONLine[%d]: %v", i, err)
		}
	}

	// Verify text golden.
	compareGolden(t, filepath.Join("testdata", "policy_log.golden"), textBuf.String())

	// Verify pretty JSON array golden + schema validation.
	jsonBytes, err := versioned(mapped)
	if err != nil {
		t.Fatalf("versioned policy log: %v", err)
	}
	if err := schema.ValidateCLIOutput("policy_log", jsonBytes); err != nil {
		t.Fatalf("policy_log JSON failed schema validation: %v\n%s", err, jsonBytes)
	}
	compareGolden(t, filepath.Join("testdata", "policy_log_json.golden"), string(jsonBytes))

	// Verify --follow --json NDJSON stream validates line-by-line and never puts
	// a JSON string in detail.
	ndLines := strings.Split(strings.TrimSpace(ndjsonBuf.String()), "\n")
	if len(ndLines) != len(entries) {
		t.Fatalf("NDJSON line count = %d, want %d", len(ndLines), len(entries))
	}
	for i, line := range ndLines {
		if err := schema.Validate("policy_log", []byte(line)); err != nil {
			t.Errorf("NDJSON line %d failed schema validation: %v\n%s", i, err, line)
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			t.Fatalf("decode NDJSON line %d: %v", i, err)
		}
		if det, ok := raw["detail"]; ok {
			if _, isObj := det.(map[string]any); !isObj {
				t.Errorf("NDJSON line %d detail is %T, want object: %s", i, det, line)
			}
		}
	}
}

func compareGolden(t *testing.T, path, got string) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v (run go test ./internal/cli -run TestPolicyLogReadableAndJSONGoldens -update)", path, err)
	}
	if got != string(want) {
		t.Errorf("%s differs:\n--- got\n%s--- want\n%s", path, got, string(want))
	}
}

func TestShowAndLsWalledDetailsAndExposedBadge(t *testing.T) {
	hosttest.New(t)
	s := client.Session{
		ID:             "w1a2b3c4",
		Name:           "auth-fix",
		Agent:          "claude",
		Cwd:            "/work/app",
		State:          api.StateWorking,
		Alive:          true,
		BoundSecrets:   []string{"ANTHROPIC_API_KEY"},
		ExposedSecrets: []string{"OPENAI_API_KEY"},
		Unknown:        "ask",
		Profile:        "work",
		Repo:           "github.com/acme/api",
		Held:           []string{"api.example.com:443"},
		Wall:           &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv", Preset: "balanced"},
	}
	snap := &api.PolicySnapshot{
		Rules: []api.PolicyRule{
			{ID: "g1", Action: "allow", Target: "api.anthropic.com", Layer: "agent:claude"},
			{ID: "g2", Action: "deny", Target: "evil.example", Layer: "all"},
		},
		Held: []api.HeldRequest{{ID: "h1", Host: "api.example.com", Port: 443}},
	}
	desc := describeSessionWithPolicy("box", s, snap)
	for _, want := range []string{
		"Bound secrets", "ANTHROPIC_API_KEY",
		"Exposed secrets", "exposed: OPENAI_API_KEY",
		"Sandbox", "microvm",
		"Policy", "preset balanced, unknown ask, profile work, repo github.com/acme/api",
		"Held requests", "api.example.com:443",
		"Policy layers", "agent:claude, all",
		"Policy rules", "1 allow, 1 deny, 1 held",
	} {
		if !strings.Contains(desc, want) {
			t.Errorf("describeSessionWithPolicy missing %q:\n%s", want, desc)
		}
	}

	// ls shows wall column and indents child sessions under their primary.
	out, _ := captureOutput(t, func() {
		printSessions([]hostSessions{{Host: "box", Sessions: []client.Session{
			{ID: "p1", Name: "auth-fix", Agent: "claude", Cwd: "/work/app", State: api.StateWorking, CreatedAt: time.Now(), Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv"}},
			{ID: "u1", Name: "plain", Agent: "shell", Cwd: "/tmp", State: api.StateIdle, CreatedAt: time.Now()},
			{ID: "c1", Name: "auth-sh", SandboxOf: "p1", Agent: "shell", Cwd: "/work/app", State: api.StateIdle, CreatedAt: time.Now(), Wall: &api.WallInfo{Level: api.LevelMicroVM, Driver: "chv"}},
		}}})
	})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got:\n%s", out)
	}
	if !strings.Contains(lines[0], "auth-fix") || !strings.Contains(lines[0], "microvm") {
		t.Errorf("line 0 = %q, want primary microvm", lines[0])
	}
	if !strings.Contains(lines[1], "  auth-sh") {
		t.Errorf("line 1 = %q, want indented child directly after primary", lines[1])
	}
	if !strings.Contains(lines[2], "plain") || !strings.Contains(lines[2], " - ") {
		t.Errorf("line 2 = %q, want unwalled row with - wall", lines[2])
	}
}
