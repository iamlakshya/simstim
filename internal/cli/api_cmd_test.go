package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func TestAPISchemaCommand(t *testing.T) {
	// Plain table lists every registered schema.
	out, errOut, err := runApart(t, "api", "schema")
	if err != nil || errOut != "" {
		t.Fatalf("api schema: %v\nstderr: %q", err, errOut)
	}
	for _, name := range schema.Names() {
		if !strings.Contains(out, name) {
			t.Errorf("api schema table missing %q", name)
		}
	}

	// --json prints the versioned catalogue and validates against schema_list.
	catOut := okJSON(t, "api", "schema", "--json")
	checkJSON(t, "api schema --json", catOut, false)
	if err := schema.Validate("schema_list", []byte(catOut)); err != nil {
		t.Errorf("api schema --json failed schema validation: %v", err)
	}

	// Single schema prints a Draft 2020-12 JSON Schema document, including
	// versioned exec contracts (provider_job and alert_event).
	for _, name := range []string{"session", "provider_job", "alert_event"} {
		sessOut, errOut, err := runApart(t, "api", "schema", name)
		if err != nil || errOut != "" {
			t.Fatalf("api schema %s: %v\nstderr: %q", name, err, errOut)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(sessOut), &doc); err != nil {
			t.Fatalf("decode %s schema: %v", name, err)
		}
		if doc["$schema"] != schema.Draft202012 {
			t.Errorf("%s $schema = %v, want %s", name, doc["$schema"], schema.Draft202012)
		}
		wantID := schema.SchemaID(name, schema.Version)
		if doc["$id"] != wantID {
			t.Errorf("%s $id = %v, want %s", name, doc["$id"], wantID)
		}
	}

	// --all --json prints every schema keyed by name.
	allOut := okJSON(t, "api", "schema", "--all", "--json")
	var bundle struct {
		V       int                       `json:"v"`
		Schemas map[string]map[string]any `json:"schemas"`
	}
	if err := json.Unmarshal([]byte(allOut), &bundle); err != nil {
		t.Fatalf("decode --all bundle: %v", err)
	}
	if bundle.V != schema.Version || len(bundle.Schemas) != len(schema.Names()) {
		t.Errorf("bundle v=%d count=%d, want %d schemas", bundle.V, len(bundle.Schemas), len(schema.Names()))
	}

	// Unknown schema exits 3 with suggestion and Try: line.
	errText, code := lineErr(t, "api", "schema", "sesson")
	if code != 3 || !strings.Contains(errText, `Did you mean "session"?`) || !strings.Contains(errText, "Try: "+brand.Name+" api schema session") {
		t.Errorf("unknown schema: exit %d\n%s", code, errText)
	}

	// --all with a schema name is a usage error (exit 2).
	errText, code = lineErr(t, "api", "schema", "session", "--all")
	if code != 2 || !strings.Contains(errText, "--all cannot be used with a schema name") {
		t.Errorf("--all with name: exit %d\n%s", code, errText)
	}
}

func TestCLIJSONOutputsValidateAgainstSchemas(t *testing.T) {
	th := newTestHost(t)
	th.h.Install(client.HelperVersion(), "")
	newSession(t, "web", "/bin/sh")
	newSession(t, "ren", "sleep", "60")
	newSession(t, "del", "sleep", "60")
	dbgID := newSession(t, "dbg", "/bin/sh", "-c", "exec sleep 60")
	_ = dbgID
	ended := newSession(t, "done", "/bin/sh", "-c", "exit 0")
	agentEnded(t, ended)
	bundleDir := t.TempDir()
	t.Chdir(bundleDir)

	cases := []struct {
		schemaName string
		args       []string
	}{
		{"session", []string{"new", "box", "--detach", "--json", "--wall", "none", "--downgrade", "--name", "s1", "--", "sleep", "60"}},
		{"session", []string{"show", "box/web", "--json"}},
		{"session", []string{"show", "box/web", "--screen", "--json"}},
		{"session", []string{"stop", "box/s1", "--json"}},
		{"session", []string{"wait", "box/web", "--until", "running", "--json"}},
		{"session", []string{"send", "box/web", "hello", "--no-enter", "--json"}},
		{"session", []string{"resume", "box/done", "--detach", "--json"}},
		{"host_sessions", []string{"ls", "--json"}},
		{"prune_host", []string{"prune", "box", "--dry-run", "--json"}},
		{"event", []string{"events", "box", "--json"}},
		{"session_log", []string{"logs", "box/web", "--json"}},
		{"ports", []string{"ports", "box/web", "--json"}},
		{"rename", []string{"rename", "box/ren", "ren2", "--json"}},
		{"rm", []string{"rm", "box/del", "-y", "--json"}},
		{"debug_start", []string{"debug", "start", "box/dbg", "--for", "10m", "--only", "memory,runtime", "--json"}},
		{"debug_save", []string{"debug", "save", "box/dbg", "--json"}},
		{"debug_profile", []string{"debug", "profile", "box/dbg", "heap", "--json"}},
		{"debug_bundle", []string{"debug", "bundle", "box/dbg", "--json"}},
		{"debug_stop", []string{"debug", "stop", "box/dbg", "--json"}},
		{"policy_snapshot", []string{"policy", "ls", "--all", "--json"}},
		{"policy_decision", []string{"policy", "check", "pastebin.com", "--all", "--json"}},
		{"policy_rule", []string{"policy", "allow", "api.example.com", "--all", "--dry-run", "--json"}},
		{"policy_remove", []string{"policy", "rm", "api.example.com", "--all", "--dry-run", "--json"}},
		{"policy_apply", []string{"policy", "apply", "--dry-run", "--json"}},
		{"doctor", []string{"doctor", "--json"}},
		{"host", []string{"host", "ls", "--json"}},
		{"host_default", []string{"host", "default", "--json"}},
		{"host_show", []string{"host", "show", "box", "--json"}},
		{"host_set", []string{"host", "set", "box", "label.env=test", "--json"}},
		{"host_test", []string{"host", "test", "box", "--json"}},
		{"host_doctor", []string{"host", "doctor", "box", "--json"}},
		{"host_restore", []string{"host", "restore", "box", "--json"}},
		{"host_start", []string{"host", "start", "box", "--json"}},
		{"host_stop", []string{"host", "stop", "box", "--json"}},
		{"host_status", []string{"host", "status", "box", "--json"}},
		{"host_alerts_set", []string{"host", "alerts", "set", "box", "--command", "true", "--events", "failed", "--json"}},
		{"host_alerts_test", []string{"host", "alerts", "test", "box", "--json"}},
		{"host_alerts", []string{"host", "alerts", "box", "--json"}},
		{"alert_log", []string{"host", "alerts", "log", "box", "--json"}},
		{"host_alerts_off", []string{"host", "alerts", "off", "box", "--json"}},
		{"agent", []string{"agents", "ls", "--json"}},
		{"keymap", []string{"config", "keymap", "--json"}},
		{"config_path", []string{"config", "path", "--json"}},
		{"config_check", []string{"config", "check", "--json"}},
		{"version", []string{"version", "--json"}},
		{"schema_list", []string{"api", "schema", "--json"}},
	}
	for _, tc := range cases {
		out, errOut, err := runApart(t, tc.args...)
		if err != nil {
			t.Errorf("%v: %v\n%s", tc.args, err, errOut)
			continue
		}
		if err := schema.ValidateCLIOutput(tc.schemaName, []byte(out)); err != nil {
			t.Errorf("%v failed validation against %q: %v\n%s", tc.args, tc.schemaName, err, out)
		}
		for _, line := range strings.Split(strings.TrimSpace(errOut), "\n") {
			if line == "" {
				continue
			}
			if err := schema.Validate("warning", []byte(line)); err != nil {
				t.Errorf("%v stderr warning failed validation: %v\n%s", tc.args, err, line)
			}
		}
	}

	// Failing commands with --json emit valid error lines on stderr.
	_, errOut, code := mainRun(t, "host", "test", "nowhere", "--json")
	if code != 3 {
		t.Fatalf("expected exit 3, got %d (%q)", code, errOut)
	}
	if err := schema.Validate("error", []byte(errOut)); err != nil {
		t.Errorf("error line failed validation: %v\n%s", err, errOut)
	}

	// Host removal validates against host_rm (run last because it forgets box).
	rmOut, rmErr, err := runApart(t, "host", "rm", "box", "--json")
	if err != nil || rmErr != "" {
		t.Fatalf("host rm box --json: %v\n%s", err, rmErr)
	}
	if err := schema.ValidateCLIOutput("host_rm", []byte(rmOut)); err != nil {
		t.Errorf("host rm --json failed validation against host_rm: %v\n%s", err, rmOut)
	}

	// Validate host_add, host_create and host_rekey CLI outputs against their
	// registered schemas in dedicated isolated subtests.
	validateHostAddCreateRekeySchemas(t)
}

func TestPolicySnapshotLANAndHostDoctorFixesContracts(t *testing.T) {
	newTestHost(t)

	// policy ls --json preserves both lan=false and lan=true and validates.
	for _, tc := range []struct {
		toml string
		want bool
	}{
		{"[network]\nlan = false\n", false},
		{"[network]\nlan = true\n", true},
	} {
		writeConfigFiles(t, tc.toml, "")
		out := okJSON(t, "policy", "ls", "--all", "--json")
		if err := schema.Validate("policy_snapshot", []byte(out)); err != nil {
			t.Fatalf("policy ls (%s) failed schema validation: %v\n%s", tc.toml, err, out)
		}
		var snap struct {
			LAN *bool `json:"lan"`
		}
		if err := json.Unmarshal([]byte(out), &snap); err != nil {
			t.Fatalf("decode policy ls: %v", err)
		}
		if snap.LAN == nil || *snap.LAN != tc.want {
			t.Errorf("policy ls (%s) lan = %v, want %v\n%s", tc.toml, snap.LAN, tc.want, out)
		}
	}

	// Plain host doctor --json omits "fixes"; host doctor --fix -y --json
	// always includes "fixes" (including empty `[]` when zero fixes apply) and
	// validates against host_doctor.
	plainDoc := okJSON(t, "host", "doctor", "box", "--json")
	if strings.Contains(plainDoc, `"fixes"`) {
		t.Errorf("plain host doctor --json unexpectedly included fixes:\n%s", plainDoc)
	}
	if err := schema.Validate("host_doctor", []byte(plainDoc)); err != nil {
		t.Errorf("plain host doctor --json failed validation: %v", err)
	}
	fixDoc := okJSON(t, "host", "doctor", "box", "--fix", "-y", "--json")
	if !strings.Contains(fixDoc, `"fixes"`) {
		t.Errorf("host doctor --fix -y --json omitted fixes:\n%s", fixDoc)
	}
	if err := schema.Validate("host_doctor", []byte(fixDoc)); err != nil {
		t.Errorf("host doctor --fix -y --json failed validation: %v\n%s", err, fixDoc)
	}
	var baseInfo client.HostInfo
	if err := json.Unmarshal([]byte(plainDoc), &baseInfo); err != nil {
		t.Fatalf("decode host doctor info: %v", err)
	}
	for _, empty := range [][]api.Fix{nil, {}} {
		emptyFixJSON, err := versioned(mapHostDoctor(baseInfo, empty, true))
		if err != nil {
			t.Fatalf("versioned(mapHostDoctor empty fixes): %v", err)
		}
		var fixObj map[string]any
		if err := json.Unmarshal(emptyFixJSON, &fixObj); err != nil {
			t.Fatalf("decode empty fixes json: %v", err)
		}
		fixesVal, ok := fixObj["fixes"].([]any)
		if !ok || len(fixesVal) != 0 {
			t.Errorf("host doctor --fix -y --json empty fixes (%#v) = %#v, want []\n%s", empty, fixObj["fixes"], emptyFixJSON)
		}
		if err := schema.Validate("host_doctor", emptyFixJSON); err != nil {
			t.Errorf("host doctor --fix -y --json empty fixes failed validation: %v\n%s", err, emptyFixJSON)
		}
	}

	// fork --json output validates against the registered fork schema.
	now := time.Now().UTC()
	child := client.Session{
		ID: "abcd2345", Name: "auth-1", Agent: "claude", Cwd: "/work",
		State: api.StateWorking, CreatedAt: now, Since: now, Alive: true,
		Cols: 80, Rows: 24, ForkOf: "src12345", ForkOfName: "auth-fix",
	}
	forkOut, err := captureStdoutErr(t, func() error {
		return printForkJSON(forkCmd(), client.Host{Name: "box"}, &client.ForkResult{
			Source: "src12345", SourceName: "auth-fix",
			Children: []client.ForkItem{{Name: "auth-1", Session: &child}},
		}, nil)
	})
	if err != nil {
		t.Fatalf("printForkJSON: %v", err)
	}
	if err := schema.Validate("fork", []byte(forkOut)); err != nil {
		t.Errorf("fork --json failed validation: %v\n%s", err, forkOut)
	}
}

func captureStdoutErr(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	var ret error
	out := captureStdoutFork(t, func() { ret = fn() })
	return out, ret
}
