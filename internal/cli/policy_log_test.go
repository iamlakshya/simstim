package cli

import (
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
	for _, want := range []string{"secret_exposed", "OPENAI_API_KEY", "egress_denied", "evil.example:443"} {
		if !strings.Contains(out, want) {
			t.Errorf("policy log missing %q:\n%s", want, out)
		}
	}

	filtered := ok(t, "policy", "log", "--in", "box/auth-fix", "--door", "net", "--since", "30m")
	if strings.Contains(filtered, "secret_exposed") || !strings.Contains(filtered, "egress_denied") {
		t.Errorf("policy log --door net --since 30m unexpected:\n%s", filtered)
	}

	// JSON output returns an array with v=1 elements.
	rawJSON := okJSON(t, "policy", "log", "--in", "box/auth-fix", "--door", "secret", "--json")
	var items []struct {
		V     int    `json:"v"`
		Event string `json:"event"`
		Door  string `json:"door"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &items); err != nil {
		t.Fatalf("unmarshal policy log json: %v\n%s", err, rawJSON)
	}
	if len(items) != 1 || items[0].V != 1 || items[0].Event != "secret_exposed" || items[0].Door != "secret" {
		t.Fatalf("unexpected policy log json: %+v", items)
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
