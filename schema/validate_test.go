package schema_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/schema"
)

func TestValidateEdgeAndInvalidPayloads(t *testing.T) {
	validFixtures := validSchemaFixtures()
	// Empty Fixes slice on HostDoctorResult marshals as `"fixes":[]` when non-nil
	// and is omitted when nil (preserving `host doctor --fix -y --json` contract).
	rawWithEmptyFixes, err := json.Marshal(validFixtures["host_doctor"])
	if err != nil || !strings.Contains(string(rawWithEmptyFixes), `"fixes":[]`) {
		t.Errorf("host_doctor with empty fixes = %s (%v), want \"fixes\":[]", rawWithEmptyFixes, err)
	}
	plainDoctor := validFixtures["host_doctor"].(schema.HostDoctorResult)
	plainDoctor.Fixes = nil
	rawPlainDoctor, err := json.Marshal(plainDoctor)
	if err != nil || strings.Contains(string(rawPlainDoctor), `"fixes"`) {
		t.Errorf("plain host_doctor = %s (%v), want fixes omitted", rawPlainDoctor, err)
	}
	if err := schema.Validate("host_doctor", rawPlainDoctor); err != nil {
		t.Errorf("plain host_doctor failed validation: %v", err)
	}

	// PolicySnapshot preserves explicit `"lan":false`.
	rawSnap, err := json.Marshal(validFixtures["policy_snapshot"])
	if err != nil || !strings.Contains(string(rawSnap), `"lan":false`) {
		t.Errorf("policy_snapshot = %s (%v), want \"lan\":false", rawSnap, err)
	}

	// HostTestResult remains v1 and accepts both minimal and extended payloads.
	extendedHostTest := schema.HostTestResult{
		V:           schema.Version,
		Host:        "my-vps",
		ConnectMS:   12,
		RoundTripMS: 3,
		Path: &schema.LinkPath{
			Kind:      "tailnet",
			Summary:   "tailnet (relayed via fra)",
			Hostname:  "my-vps.example-tailnet.ts.net",
			Tailscale: &schema.TailscalePath{Mode: "relayed", Relay: "fra", Peer: "my-vps.example-tailnet.ts.net"},
		},
		Samples: &schema.LinkSamples{
			Sent: 5, Received: 5, Lost: 0, LossPct: 0,
			MinMS: 2, MedianMS: 3, P95MS: 5, MaxMS: 6, JitterMS: 2,
		},
		Upload: &schema.LinkSpeed{
			Bytes: 4 << 20, DurationMS: 400, Mbps: 83.9, MiBPerSec: 10.0,
		},
		Verdict: &schema.LinkVerdict{
			Status: "warn", Summary: "relayed via fra",
			Try: "check that UDP is open so Tailscale can connect directly",
		},
	}
	rawExtHostTest, err := json.Marshal(extendedHostTest)
	if err != nil {
		t.Fatalf("marshal extended host_test: %v", err)
	}
	if err := schema.ValidateCLIOutput("host_test", rawExtHostTest); err != nil {
		t.Errorf("extended host_test failed validation: %v\n%s", err, rawExtHostTest)
	}

	// Session and HostSessions accept both non-zero and explicit zero cpu_percent.
	cpuZero := 0.0
	cpuBusy := 42.5
	sessWithCPU := validFixtures["session"].(schema.Session)
	sessWithCPU.CPUPercent = &cpuZero
	rawSessZero, err := json.Marshal(sessWithCPU)
	if err != nil || !strings.Contains(string(rawSessZero), `"cpu_percent":0`) {
		t.Errorf("session with zero cpu_percent = %s (%v), want \"cpu_percent\":0", rawSessZero, err)
	}
	if err := schema.ValidateCLIOutput("session", rawSessZero); err != nil {
		t.Errorf("session with zero cpu_percent failed validation: %v", err)
	}
	lsWithCPU := []schema.HostSessions{{
		V:    schema.Version,
		Host: "my-vps",
		Sessions: []schema.SessionEntry{
			{ID: "a1", Name: "busy", Agent: "claude", Alive: true, Cols: 80, Rows: 24, CPUPercent: &cpuBusy},
			{ID: "a2", Name: "idle", Agent: "claude", Alive: true, Cols: 80, Rows: 24, CPUPercent: &cpuZero},
		},
	}}
	rawLSCPU, err := json.Marshal(lsWithCPU)
	if err != nil {
		t.Fatalf("marshal host_sessions with cpu_percent: %v", err)
	}
	if err := schema.ValidateCLIOutput("host_sessions", rawLSCPU); err != nil {
		t.Errorf("host_sessions with cpu_percent failed validation: %v\n%s", err, rawLSCPU)
	}

	// Extra unknown keys added in future releases must remain valid.
	future := []byte(`{"v":1,"helper":"0.3.0","protocol":"1.0","version":"0.3.0","build_commit":"abc123"}`)
	if err := schema.Validate("version", future); err != nil {
		t.Errorf("additive unknown key rejected: %v", err)
	}

	// Wrong version, wrong type, missing required fields and null arrays must fail.
	invalidCases := []struct {
		name string
		raw  string
	}{
		{"version", `{"v":2,"helper":"0.2.0","protocol":"1.0","version":"0.2.0"}`},
		{"version", `{"v":1,"helper":"0.2.0","protocol":1,"version":"0.2.0"}`},
		{"version", `{"v":1,"helper":"0.2.0"}`},
		{"ports", `{"v":1,"host":"box","id":"1","session":"app","ports":null}`},
		{"session", `{"v":1,"host":"box","id":"1","alive":"yes","cols":80,"rows":24}`},
		{"policy_log", `{"v":1,"time":"2026-11-29T10:00:00Z","event":"egress","session":"abcd2345","detail":"raw string"}`},
		{"policy_log", `{"v":1,"time":"2026-11-29T10:00:00Z","event":"egress","session":"abcd2345","detail":null}`},
		{"session_log", `{"v":1,"source":"holder","message":"ok","fields":null}`},
		{"session_log", `{"v":1,"message":"missing source"}`},
		{"host_test", `{"v":1,"host":"box","connect_ms":10,"round_trip_ms":2,"samples":null}`},
		{"session", `{"v":1,"address":"box/1","host":"box","id":"1","alive":true,"cols":80,"rows":24,"cpu_percent":null}`},
		{"host_doctor", `{"v":1,"hostname":"box","os":"linux","arch":"amd64","cpus":2,"mem_total":1,"disk_free":1,"version":"0.2.0","user":"dev","agents":{},"checks":[],"memory_max":1,"fixes":null}`},
		{"provider_job", `{"action":"start","host":{"name":"box","ssh":"box"}}`},
		{"provider_job", `{"v":2,"action":"start","host":{"name":"box","ssh":"box"}}`},
		{"provider_job", `{"v":1,"action":"start","host":{"name":"box","ssh":"box","labels":null}}`},
		{"provider_job", `{"v":1,"action":"start"}`},
		{"alert_event", `{"event":"failed","host":"box","session":{"id":"1","name":"a","agent":"claude","dir":"/w"},"time":"2026-11-29T10:00:00Z","summary":"s"}`},
		{"alert_event", `{"v":2,"event":"failed","host":"box","session":{"id":"1","name":"a","agent":"claude","dir":"/w"},"time":"2026-11-29T10:00:00Z","summary":"s"}`},
		{"alert_event", `{"v":1,"event":"failed","host":"box","session":{"id":"1","name":"a","agent":"claude","dir":"/w"},"time":"2026-11-29T10:00:00Z","exit_code":null,"summary":"s"}`},
		{"alert_event", `{"v":1,"event":"failed","host":"box","time":"2026-11-29T10:00:00Z","summary":"s"}`},
		{"pull", `{"v":2,"host":"box","id":"1","address":"box/1","mode":"branch"}`},
		{"pull", `{"v":1,"host":"box","id":"1","address":"box/1","mode":"branch","stat":null}`},
		{"cp", `{"v":1,"direction":"from_session","host":"box","id":"1","address":"box/1","source":"a","destination":"b","files":1,"size_bytes":10,"skipped":null}`},
		{"rm", `{"v":1,"host":"box","id":"1","address":"box/1","deleted":"yes"}`},
		{"rename", `{"v":1,"host":"box","id":"1","address":"box/1"}`},
		{"ssh_config", `{"v":2,"action":"written"}`},
		{"agent_install", `{"v":1,"host":"box","agent":"claude","title":"Claude Code","installed":true,"started":false,"check":null}`},
		{"debug_start", `{"v":1,"host":"box","id":"1","address":"box/1","categories":null}`},
		{"debug_stop", `{"v":1,"host":"box","id":"1","address":"box/1"}`},
		{"debug_save", `{"v":1,"host":"box","id":"1","address":"box/1","path":"/tmp/t"}`},
		{"debug_profile", `{"v":1,"host":"box","id":"1","address":"box/1","kind":"cpu","path":"/tmp/p"}`},
		{"debug_bundle", `{"v":1,"path":"/tmp/b.tar.gz","size_bytes":10,"files":null,"replaced":[]}`},
		{"doctor_terminal", `{"v":1,"xtversion":false,"capabilities":null}`},
		{"doctor_key", `{"v":1,"kind":"key","quoted":"\"a\""}`},
		{"config_path", `{"v":1,"dir":"/tmp"}`},
		{"host_add", `{"v":1,"host":"box","target":"box","trusted":false,"helper":"0.2.0","helper_outcome":"installed","steps":null}`},
		{"host_create", `{"v":1,"host":"box","provider":"lima","id":"m1","trusted":true,"helper":"0.2.0","helper_outcome":"installed","duration_ms":10,"machine":{"provider":"lima","id":"m1"},"steps":null}`},
		{"host_rekey", `{"v":1,"host":"box","replaced":true,"new_fingerprints":null,"trusted":false}`},
		{"host_rm", `{"v":1,"host":"box","action":"forgot"}`},
		{"host_set", `{"v":1,"host":"box","changes":null,"trusted":false}`},
		{"host_start", `{"v":1,"host":"box"}`},
		{"host_stop", `{"v":1,"host":"box"}`},
		{"host_alerts_set", `{"v":1,"host":"box","added":false}`},
		{"host_alerts_off", `{"v":1,"host":"box"}`},
		{"host_alerts_test", `{"v":1,"host":"box","event":"test","ok":true,"failed":0,"results":null}`},
		{"upgrade", `{"v":1,"current_version":"0.1.3","target_version":"0.2.0","target_tag":"v0.2.0","action":"upgraded","hosts":null}`},
		{"upgrade", `{"v":2,"current_version":"0.1.3","target_version":"0.2.0","target_tag":"v0.2.0","action":"upgraded","hosts":[]}`},
		{"api_discover", `{"v":2,"version":"0.2.0","protocol":"1.0","api_level":1,"api_compatible":1,"experimental":true,"methods":[],"schemas":{}}`},
		{"api_discover", `{"v":1,"version":"0.2.0","protocol":"1.0","api_level":1,"api_compatible":1,"experimental":true,"methods":null,"schemas":{}}`},
		{"api_hosts", `{"v":1,"hosts":null}`},
		{"api_sessions", `{"v":1,"hosts":null}`},
		{"api_session_peek", `{"v":1,"address":"box/1","host":"box","id":"1","cols":80,"rows":24,"lines":null,"untrusted":true}`},
		{"api_events_unwatch", `{"v":1,"subscription_id":"sub-1"}`},
	}
	for _, tc := range invalidCases {
		if err := schema.Validate(tc.name, []byte(tc.raw)); err == nil {
			t.Errorf("%s: expected error for invalid payload %s", tc.name, tc.raw)
		}
	}
}

func TestValidateCLIOutputEnforcesTopLevelShape(t *testing.T) {
	// Object and stream schemas must reject top-level arrays (including []).
	if err := schema.ValidateCLIOutput("session", []byte(`[]`)); err == nil {
		t.Error("ValidateCLIOutput(session, []) succeeded, want top-level shape error")
	}
	if err := schema.ValidateCLIOutput("doctor_key", []byte(`[]`)); err == nil {
		t.Error("ValidateCLIOutput(doctor_key, []) succeeded, want top-level shape error")
	}
	// Array schemas must reject a single top-level object.
	singleHost := `{"v":1,"host":"my-vps","sessions":[]}`
	if err := schema.ValidateCLIOutput("host_sessions", []byte(singleHost)); err == nil {
		t.Error("ValidateCLIOutput(host_sessions, object) succeeded, want top-level array error")
	}
	if err := schema.ValidateCLIOutput("host_sessions", []byte(`[`+singleHost+`]`)); err != nil {
		t.Errorf("ValidateCLIOutput(host_sessions, array) failed: %v", err)
	}
	// Array-or-stream schemas accept both arrays and single/multi-line NDJSON streams.
	singleEvent := `{"v":1,"event":"state_changed","host":"my-vps","session":"abcd2345","time":"2026-11-29T10:00:00Z"}`
	if err := schema.ValidateCLIOutput("event", []byte(singleEvent)); err != nil {
		t.Errorf("ValidateCLIOutput(event, object) failed: %v", err)
	}
	if err := schema.ValidateCLIOutput("event", []byte(`[`+singleEvent+`]`)); err != nil {
		t.Errorf("ValidateCLIOutput(event, array) failed: %v", err)
	}
	if err := schema.ValidateCLIOutput("event", []byte(singleEvent+"\n"+singleEvent+"\n")); err != nil {
		t.Errorf("ValidateCLIOutput(event, multi-line stream) failed: %v", err)
	}
	// Stream schemas accept multi-line JSON Lines and reject pretty-printed single objects.
	keyLine1 := `{"v":1,"kind":"key","text":"a","hex":"61","quoted":"\"a\""}`
	keyLine2 := `{"v":1,"kind":"key","text":"b","hex":"62","quoted":"\"b\""}`
	if err := schema.ValidateCLIOutput("doctor_key", []byte(keyLine1+"\n"+keyLine2+"\n")); err != nil {
		t.Errorf("ValidateCLIOutput(doctor_key, multi-line stream) failed: %v", err)
	}
	prettyKey := "{\n  \"v\": 1,\n  \"kind\": \"key\",\n  \"text\": \"a\",\n  \"hex\": \"61\",\n  \"quoted\": \"\\\"a\\\"\"\n}\n"
	if err := schema.ValidateCLIOutput("doctor_key", []byte(prettyKey)); err == nil {
		t.Error("ValidateCLIOutput(doctor_key, pretty-printed object) succeeded, want NDJSON line error")
	}
	if err := schema.ValidateCLIOutput("doctor_key", []byte(keyLine1+"\n[]\n")); err == nil {
		t.Error("ValidateCLIOutput(doctor_key, array line) succeeded, want stream shape error")
	}
	if err := schema.ValidateCLIOutput("doctor_key", []byte("   \n\n")); err == nil {
		t.Error("ValidateCLIOutput(doctor_key, empty stream) succeeded, want error")
	}
}

func TestIsFalseSchema(t *testing.T) {
	if !schema.IsFalseSchema(&jsonschema.Schema{Not: &jsonschema.Schema{}}) {
		t.Error("IsFalseSchema({not:{}}) = false, want true")
	}
	if schema.IsFalseSchema(&jsonschema.Schema{Not: &jsonschema.Schema{Type: "string"}}) {
		t.Error("IsFalseSchema({not:{type:string}}) = true, want false")
	}
	if schema.IsFalseSchema(&jsonschema.Schema{Not: &jsonschema.Schema{}, Enum: []any{"a"}}) {
		t.Error("IsFalseSchema({not:{},enum:[a]}) = true, want false")
	}
	if schema.IsFalseSchema(&jsonschema.Schema{Type: "string"}) {
		t.Error("IsFalseSchema({type:string}) = true, want false")
	}
	if schema.IsFalseSchema(nil) {
		t.Error("IsFalseSchema(nil) = true, want false")
	}
}
