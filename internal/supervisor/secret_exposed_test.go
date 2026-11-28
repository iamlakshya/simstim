package supervisor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/alerts"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
)

func TestSupervisorSecretExposedAuditAndAlert(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)

	eventsOut := filepath.Join(tmp, "alerts-received.jsonl")
	alertsPath := filepath.Join(tmp, "alerts.toml")
	cfg := "[[destination]]\ntype = \"command\"\nrun = \"cat >> " + eventsOut + "\"\n"
	if err := os.WriteFile(alertsPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	id := api.NewSessionID()
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()

	sup := &Supervisor{
		id: id,
		m: &host.Manifest{
			ID:    id,
			Name:  "exposed-test",
			Agent: host.AgentInfo{Kind: "claude"},
			Cwd:   "/work/app",
			Wall: &host.WallRecord{
				Level:          api.LevelProcess,
				Driver:         "process",
				ExposedSecrets: []string{"OPENAI_API_KEY", "CUSTOM_TOKEN"},
			},
		},
		audit:    aud,
		opt:      Options{AlertsPath: alertsPath},
		sessions: map[string]*sandboxSession{},
	}
	sup.initAlerts()
	sup.finishStart(guest.StartResp{AgentPID: 123, Cols: 80, Rows: 24}, false)
	sup.notifyStarted(false)

	// Wait for the asynchronous alert delivery to write alerts-received.jsonl.
	deadline := time.Now().Add(5 * time.Second)
	var alertRaw string
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(eventsOut); err == nil && strings.Contains(string(b), `"event":"`+alerts.SecretExposed+`"`) {
			alertRaw = string(b)
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(alertRaw, `"event":"secret_exposed"`) || !strings.Contains(alertRaw, "OPENAI_API_KEY, CUSTOM_TOKEN") {
		t.Fatalf("missing secret_exposed alert with secret names; got:\n%s", alertRaw)
	}

	// Verify audit.jsonl recorded secret_exposed with the names (never values).
	audBytes, err := os.ReadFile(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	var sawExposed bool
	for _, line := range strings.Split(strings.TrimSpace(string(audBytes)), "\n") {
		var e AuditEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.Event == "secret_exposed" && e.Detail == "OPENAI_API_KEY, CUSTOM_TOKEN" {
			sawExposed = true
		}
	}
	if !sawExposed {
		t.Fatalf("audit.jsonl missing secret_exposed entry:\n%s", audBytes)
	}

	if sup.alerts != nil {
		sup.alerts.Close(2 * time.Second)
	}
}
