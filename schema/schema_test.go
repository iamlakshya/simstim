package schema_test

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/schema"
)

var snakeKeyRE = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func TestRegistryGeneratesValidSchemas(t *testing.T) {
	reg := schema.Registry()
	if len(reg) < 20 {
		t.Fatalf("registry has only %d entries", len(reg))
	}
	seen := map[string]bool{}
	for _, entry := range reg {
		if seen[entry.Name] {
			t.Errorf("duplicate schema name %q", entry.Name)
		}
		seen[entry.Name] = true
		if !snakeKeyRE.MatchString(entry.Name) {
			t.Errorf("schema name %q is not snake_case", entry.Name)
		}
		if entry.Version != schema.Version {
			t.Errorf("%s: version = %d, want %d", entry.Name, entry.Version, schema.Version)
		}
		if entry.Tier != schema.TierStable && entry.Tier != schema.TierExperimental {
			t.Errorf("%s: unexpected tier %q", entry.Name, entry.Tier)
		}
		if len(entry.Commands) == 0 || entry.Summary == "" {
			t.Errorf("%s: missing commands or summary", entry.Name)
		}

		s, err := schema.Generate(entry.Name)
		if err != nil {
			t.Fatalf("Generate(%q): %v", entry.Name, err)
		}
		if s.Schema != schema.Draft202012 {
			t.Errorf("%s: $schema = %q, want %q", entry.Name, s.Schema, schema.Draft202012)
		}
		wantID := "https://" + brand.Name + ".dev/schemas/v1/" + entry.Name + ".schema.json"
		if s.ID != wantID {
			t.Errorf("%s: $id = %q, want %q", entry.Name, s.ID, wantID)
		}
		if s.Type != "object" {
			t.Errorf("%s: root type = %q, want object", entry.Name, s.Type)
		}
		vProp, ok := s.Properties["v"]
		if !ok || vProp.Const == nil || *vProp.Const != 1 {
			t.Errorf("%s: missing const 1 on property v: %+v", entry.Name, vProp)
		}
		if _, err := s.Resolve(nil); err != nil {
			t.Errorf("%s: Resolve failed: %v", entry.Name, err)
		}
		checkSchemaNode(t, entry.Name, s)
		raw, err := schema.Marshal(s)
		if err != nil || !json.Valid(raw) {
			t.Errorf("%s: Marshal failed: %v", entry.Name, err)
		}
	}
}

func checkSchemaNode(t *testing.T, path string, s *jsonschema.Schema) {
	t.Helper()
	if s == nil {
		return
	}
	if s.Type == "null" {
		t.Errorf("%s: schema allows null type", path)
	}
	for _, typ := range s.Types {
		if typ == "null" {
			t.Errorf("%s: schema union includes null: %v", path, s.Types)
		}
	}
	if len(s.Properties) > 0 && s.AdditionalProperties != nil && s.AdditionalProperties.Not != nil {
		t.Errorf("%s: struct schema forbids additionalProperties (breaks additive rule)", path)
	}
	for k, prop := range s.Properties {
		if !snakeKeyRE.MatchString(k) {
			t.Errorf("%s: property %q is not snake_case", path, k)
		}
		checkSchemaNode(t, path+"."+k, prop)
	}
	checkSchemaNode(t, path+"[]", s.Items)
	checkSchemaNode(t, path+".*", s.AdditionalProperties)
	for k, def := range s.Defs {
		checkSchemaNode(t, path+"/$defs/"+k, def)
	}
}

func TestValidateAcceptsAndRejectsPayloads(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	lanFalse := false
	emptyFixes := []schema.Fix{}
	validFixtures := map[string]any{
		"error": schema.ErrorLine{
			V: schema.Version,
			Error: schema.Error{
				Code: "host_not_found", Kind: "not_found",
				Message: "no host named \"box\"", Try: "host add box", Exit: 3,
			},
		},
		"warning": schema.WarningLine{
			V:       schema.Version,
			Warning: schema.Warning{Code: "old_keys", Message: "deprecated"},
		},
		"session": schema.Session{
			V: schema.Version, Address: "my-vps/abcd2345", Host: "my-vps", ID: "abcd2345",
			Name: "app", Agent: "claude", Alive: true, Cols: 120, Rows: 36,
			CreatedAt: &now, Since: &now, State: "working", ForkOf: "src12345", ForkOfName: "main",
			PlacedBy: "auto", PlaceReason: "awake, most room",
		},
		"host_sessions": []schema.HostSessions{{
			V: schema.Version, Host: "my-vps", Sessions: []schema.SessionEntry{},
		}},
		"count_error": []schema.CountError{{
			V: schema.Version, Name: "app-2",
			Error: schema.Error{Code: "no_room", Kind: "failed", Message: "out of room", Exit: 1},
		}},
		"place_dry_run": schema.PlaceDryRun{
			V:      schema.Version,
			Need:   schema.PlaceNeed{Memory: 4 << 30, CPUs: 2, MinLevel: "microvm"},
			Chosen: "my-vps",
			Reason: "awake, most room",
			Candidates: []schema.PlaceCandidate{{
				Host: "my-vps", Level: "microvm", RoomBytes: 16 << 30, RTTMs: 12,
				Wake: "awake", Verdict: "fit", Reason: "awake, most room",
			}},
		},
		"fork": schema.ForkResult{
			V: schema.Version, Host: "my-vps", Parent: "src12345",
			Children: []schema.SessionItem{{
				Address: "my-vps/abcd2345", Host: "my-vps", ID: "abcd2345",
				Name: "app-1", Alive: true, Cols: 80, Rows: 24, ForkOf: "src12345",
			}},
			Failures: []schema.ForkFailure{},
		},
		"rewind_list": schema.RewindList{
			V: schema.Version, Host: "my-vps", ID: "abcd2345",
			Checkpoints: []schema.Checkpoint{{
				Index: 1, Name: "20261129T100000.000Z", CreatedAt: now,
				Refs: map[string]string{"main": "0123456789abcdef0123456789abcdef01234567"},
			}},
			CurrentRefs: map[string]string{"main": "fedcba9876543210fedcba9876543210fedcba98"},
		},
		"rewind": schema.RewindResult{
			V: schema.Version, Host: "my-vps", ID: "abcd2345",
			Checkpoint: "20261129T100000.000Z",
			Session: schema.SessionItem{
				Address: "my-vps/abcd2345", Host: "my-vps", ID: "abcd2345",
				Name: "app", Alive: true, Cols: 80, Rows: 24,
			},
		},
		"prune_host": []schema.PruneHostResult{{
			V: schema.Version, Host: "my-vps", DryRun: true, Sessions: []schema.PruneSession{},
		}},
		"event": []schema.Event{{
			V: schema.Version, Event: "state_changed", Host: "my-vps", Session: "abcd2345",
			Time: now, State: "working",
		}},
		"session_log": []schema.SessionLogEntry{{
			V: schema.Version, Time: now.Format(time.RFC3339), Source: "holder",
			Level: "warn", Message: "snapshot failed", Fields: map[string]string{"err": "timeout"},
		}},
		"ports": schema.PortsResult{
			V: schema.Version, Host: "my-vps", ID: "abcd2345", Session: "app", Ports: []schema.Port{},
		},
		"pull": schema.PullResult{
			V: schema.Version, Host: "my-vps", ID: "abcd2345", Address: "my-vps/abcd2345",
			Session: "app", Mode: "branch", Branch: "feature", Into: "review/app",
			Head: "0123456789abcdef0123456789abcdef01234567", Commits: 1, Ahead: 1,
			Stat: &schema.PullDiffStat{Files: 1, Insertions: 4, Deletions: 2},
			Conversation: &schema.PullConversationResult{
				Agent: "claude", Target: "~/.claude/projects/app", Files: 1, SizeBytes: 512, Found: true,
			},
		},
		"cp": schema.CopyResult{
			V: schema.Version, Direction: "from_session", Host: "my-vps", ID: "abcd2345",
			Address: "my-vps/abcd2345", Session: "app", Source: "my-vps/app:notes.md",
			Destination: ".", Files: 1, SizeBytes: 128,
		},
		"rm": schema.RemoveResult{
			V: schema.Version, Host: "my-vps", ID: "abcd2345", Address: "my-vps/abcd2345",
			Name: "app", Deleted: true,
			Sessions: []schema.RemovedSession{{ID: "abcd2345", Name: "app", Address: "my-vps/abcd2345"}},
		},
		"rename": schema.RenameResult{
			V: schema.Version, Host: "my-vps", ID: "abcd2345", Address: "my-vps/abcd2345",
			OldName: "app", Name: "login-fix",
		},
		"ssh_config": schema.SSHConfigResult{
			V: schema.Version, Action: "written", ConfigPath: "/home/dev/.ssh/app/config",
			KnownHostsPath: "/home/dev/.ssh/app/known_hosts", UserConfigPath: "/home/dev/.ssh/config",
			IncludeLine: "Include ~/.ssh/app/config", IncludeAdded: true, IncludePresent: true,
		},
		"policy_snapshot": schema.PolicySnapshot{
			V: schema.Version, Revision: 1, Preset: "open", Unknown: "deny", LAN: &lanFalse,
			Rules: []schema.PolicyRule{{
				ID: "gabcdef", Action: "allow", Door: "net", Target: "api.example.com", Layer: "all",
			}},
		},
		"policy_rule": schema.PolicyRuleResult{
			V: schema.Version, DryRun: true,
			Rule: schema.PolicyRule{
				ID: "gabcdef", Action: "allow", Door: "net", Target: "api.example.com", Layer: "all",
			},
		},
		"policy_remove": schema.PolicyRemoveResult{
			V: schema.Version, DryRun: true, Target: "api.example.com", Layer: "all",
		},
		"policy_decision": schema.PolicyDecision{
			V: schema.Version, Action: "deny", Door: "net", Target: "example.com",
			Layer: "all", Reason: "denied by rule", Note: "offline check",
		},
		"policy_log": []schema.PolicyLogEntry{{
			V: schema.Version, Time: now.Format(time.RFC3339), Event: "egress",
			Door: "net", Session: "abcd2345",
			Detail: &schema.PolicyLogDetail{
				Decision: "allow", Kind: "net", Host: "api.example.com", Port: 443,
				Mode: "splice", Method: "CONNECT", Status: 200, Rule: "preset:open",
				UpBytes: 1877, DownBytes: 6467,
			},
		}},
		"image": schema.ImageRecord{
			V: schema.Version, Ref: "ghcr.io/acme/dev:1", Digest: "sha256:aaa",
			PlatformDigest: "sha256:bbb", Arch: "amd64", RootHash: "ccc",
			DataBlocks: 100, Size: 409600, ConvertedAt: now, UsedAt: now,
		},
		"image_save": schema.ImageSaveResult{
			V: schema.Version, Ref: "devtools", Host: "my-vps", Session: "abcd2345",
			Digest: "sha256:aaa", PlatformDigest: "sha256:aaa", Arch: "amd64",
			RootHash: "ccc", DataBlocks: 100, Size: 409600,
			Flagged: []schema.ImageSaveFlagged{{Path: "/usr/local/bin/tool", Category: "path", Reason: "file in PATH"}},
			Skipped: []schema.ImageSaveSkipped{{Path: "/work", Reason: "session workspace"}},
		},
		"doctor": schema.DoctorResult{
			V: schema.Version, Checks: []schema.Check{{ID: "ssh", Name: "ssh", OK: true}}, Fixes: []schema.Fix{},
		},
		"doctor_terminal": schema.DoctorTerminalResult{
			V: schema.Version, Terminal: "TestTerm 1.2", XTVersion: true, Term: "xterm-256color",
			Colorterm: "truecolor", Background: "rgb:1e1e/1e1e/2e2e",
			Capabilities: []schema.TerminalCapability{{ID: "kitty_keyboard", Name: "kitty keyboard protocol", OK: true, Detail: "supported"}},
		},
		"doctor_key": schema.DoctorKeyEvent{
			V: schema.Version, Kind: "key", Quoted: `"a"`, Hex: "61", Text: "a",
		},
		"debug_start": schema.DebugStartResult{
			V: schema.Version, Host: "my-vps", ID: "abcd2345", Address: "my-vps/abcd2345",
			Session: "app", Categories: []string{"attach", "memory"}, UntilAt: &now, File: "~/.local/state/debug.jsonl",
		},
		"debug_stop": schema.DebugStopResult{
			V: schema.Version, Host: "my-vps", ID: "abcd2345", Address: "my-vps/abcd2345",
			Session: "app", Stopped: true, File: "~/.local/state/debug.jsonl",
		},
		"debug_save": schema.DebugSaveResult{
			V: schema.Version, Host: "my-vps", ID: "abcd2345", Address: "my-vps/abcd2345",
			Session: "app", Path: "~/.local/state/trace.out", SizeBytes: 4096,
		},
		"debug_profile": schema.DebugProfileResult{
			V: schema.Version, Host: "my-vps", ID: "abcd2345", Address: "my-vps/abcd2345",
			Session: "app", Kind: "cpu", DurationS: 30, Path: "~/.local/state/cpu.pprof", SizeBytes: 8192,
		},
		"debug_bundle": schema.DebugBundleResult{
			V: schema.Version, Path: "/tmp/debug-bundle.tar.gz", SizeBytes: 12345,
			Files:    []schema.DebugBundleFile{{Name: "README.txt", SizeBytes: 256}},
			Replaced: []schema.DebugBundleCount{{Kind: "host", Count: 2}},
		},
		"host": []schema.Host{{
			V: schema.Version, Name: "my-vps", SSH: "my-vps", WallFloor: "process",
		}},
		"host_add": schema.HostAddResult{
			V: schema.Version, Host: "my-vps", Target: "my-vps", SSH: "my-vps",
			Trusted: false, Helper: "0.2.0", HelperOutcome: "installed",
			OS: "linux", Arch: "amd64", WallFloor: "process",
			Steps: []schema.Check{{Name: "terminfo", OK: true}},
		},
		"host_create": schema.HostCreateResult{
			V: schema.Version, Host: "lima", Provider: "lima", ID: brand.Name + "-lima",
			Trusted: true, Helper: "0.2.0", HelperOutcome: "installed",
			OS: "linux", Arch: "arm64", RootStep: "print", RootStepScript: brand.Name + "-root-lima.sh",
			DurationMS: 1200,
			Machine:    schema.HostMachine{Provider: "lima", ID: brand.Name + "-lima"},
			Steps:      []schema.Check{{Name: "terminfo", OK: true}},
		},
		"host_rekey": schema.HostRekeyResult{
			V: schema.Version, Host: "my-vps", Replaced: true,
			OldFingerprints: []string{"SHA256:old"},
			NewFingerprints: []string{"SHA256:new"},
			Trusted:         false, ResetTrusted: true,
		},
		"host_rm": schema.HostRmResult{
			V: schema.Version, Host: "my-vps", Action: "forgot", Forgot: true,
		},
		"host_set": schema.HostSetResult{
			V: schema.Version, Host: "my-vps", Trusted: false, WallFloor: "process",
			Changes: []schema.HostSetChange{{Key: "floor", Old: "none", New: "process"}},
		},
		"host_show": schema.HostShow{
			V: schema.Version, Name: "my-vps", Reachable: true, Trusted: false,
		},
		"host_default": schema.HostDefaultResult{
			V: schema.Version, DefaultHost: "my-vps", Source: "config",
		},
		"host_test": schema.HostTestResult{
			V: schema.Version, Host: "my-vps", ConnectMS: 12, RoundTripMS: 3,
		},
		"host_upgrade": schema.HostUpgradeResult{
			V: schema.Version, Host: "my-vps", Helper: "0.2.0", Outcome: "unchanged",
		},
		"host_doctor": schema.HostDoctorResult{
			V: schema.Version,
			HostInfo: schema.HostInfo{
				Hostname: "my-vps", OS: "linux", Arch: "amd64",
				CPUs: 4, MemTotal: 8 << 30, DiskFree: 20 << 30, Version: "0.2.0", User: "dev",
				Agents: map[string]string{}, Checks: []schema.Check{}, MemoryMax: 4 << 30,
			},
			Fixes: &emptyFixes,
		},
		"host_restore": schema.HostRestoreResult{
			V: schema.Version, Host: "my-vps", Results: []schema.RestoreItem{},
		},
		"host_start": schema.HostStartResult{
			V: schema.Version, Host: "lima", Action: "start", State: "running", Provider: "lima", ID: "dev",
		},
		"host_stop": schema.HostStopResult{
			V: schema.Version, Host: "lima", Action: "stop", State: "stopped", Provider: "lima", ID: "dev",
		},
		"host_status": schema.HostStatusResult{
			V: schema.Version, Host: "my-vps", State: "running", Provider: "lima", ID: "dev",
		},
		"host_alerts": schema.HostAlertsResult{
			V: schema.Version, Alerts: schema.AlertsInfo{Path: "/etc/alerts.toml", Exists: false},
			Log: []schema.AlertLogEntry{},
		},
		"host_alerts_set": schema.HostAlertsSetResult{
			V: schema.Version, Host: "my-vps", Added: false,
			Alerts: schema.AlertsInfo{Path: "/etc/alerts.toml", Exists: true},
		},
		"host_alerts_off": schema.HostAlertsOffResult{
			V: schema.Version, Host: "my-vps", Removed: true,
		},
		"host_alerts_test": schema.HostAlertsTestResult{
			V: schema.Version, Host: "my-vps", Event: "test", OK: true, Failed: 0,
			Results: []schema.AlertTestDelivery{{Type: "command", Target: "true", OK: true, MS: 5}},
		},
		"alert_log": []schema.AlertLogItem{{
			V:             schema.Version,
			AlertLogEntry: schema.AlertLogEntry{Time: now, Event: "needs_input", OK: true},
		}},
		"agent": []schema.Agent{{
			V: schema.Version, Kind: "shell", Title: "Shell",
			Binaries: []string{"sh"}, Launch: []string{"sh"}, IDCapture: "none", Support: "first-class",
		}},
		"agent_install": schema.AgentInstallResult{
			V: schema.Version, Host: "my-vps", Agent: "claude", Title: "Claude Code",
			Installed: true, Started: false,
			Check: &schema.AgentCheck{Kind: "claude", Title: "Claude Code", Support: "first-class", Installed: true, OnPath: true, Login: "yes"},
		},
		"keymap": []schema.KeymapEntry{{
			V: schema.Version, Command: "session: new", Keys: []string{"n"},
		}},
		"config_path": schema.ConfigPathResult{
			V: schema.Version, Dir: "/home/dev/.config/app",
			Config: "/home/dev/.config/app/config.toml", Hosts: "/home/dev/.config/app/hosts.toml",
		},
		"config_check": schema.ConfigCheckResult{
			V: schema.Version, OK: true, Files: []schema.ConfigFile{}, Findings: []schema.ConfigFinding{},
			Layers: []string{},
		},
		"secret_set": schema.SecretSetResult{
			V: schema.Version, Name: "GITHUB_TOKEN", Backend: "secret-service",
			Service: brand.Name, Account: "GITHUB_TOKEN",
			Command:  "secret-tool lookup service " + brand.Name + " account GITHUB_TOKEN",
			Config:   "~/.config/" + brand.Name + "/config.toml",
			ConfigOK: true,
		},
		"version": schema.VersionResult{
			V: schema.Version, Version: "0.2.0", Protocol: "1.0", Helper: "0.2.0",
		},
		"upgrade": schema.UpgradeResult{
			V:              schema.Version,
			DryRun:         true,
			CurrentVersion: "0.1.3",
			TargetVersion:  "0.2.0",
			TargetTag:      "v0.2.0",
			Action:         "upgrade_available",
			BinaryPath:     "/home/dev/.local/bin/app",
			Verified:       false,
			Hosts: []schema.UpgradeHost{{
				Host: "my-vps", Installed: "0.1.3-abcd1234", Wanted: "0.2.0",
				Status: "outdated", Command: "app host upgrade my-vps",
			}},
		},
		"policy_apply": schema.PolicyApplyResult{
			V: schema.Version, DryRun: true,
			Changes: []schema.PolicyDiff{{
				Host: "my-vps", SessionID: "abcd2345", Session: "auth-fix",
				ChangedLayers: []string{"all"}, LiveChanges: []string{"deny bad.example"},
			}},
		},
		"policy_lockdown": schema.PolicyLockdownResult{
			V: schema.Version, Enabled: true,
			Hosts: []schema.LockdownHostResult{{Host: "my-vps", Updated: []string{"abcd2345"}}},
		},
		"policy_learn": schema.PolicyLearnResult{
			V: schema.Version, Session: "my-vps/abcd2345", Layer: "all", DryRun: true,
			Proposals: []schema.LearnedRule{{Target: "api.example.com", Count: 3, Sources: []string{"allow-unknown"}}},
		},
		"schema_list": schema.Catalog(),
		"provider_job": schema.ProviderJob{
			V:      schema.Version,
			Action: "start",
			Host: schema.ProviderJobHost{
				Name:   "my-vps",
				SSH:    "my-vps",
				Labels: map[string]string{"zone": "europe-west2-b"},
			},
		},
		"alert_event": schema.AlertEvent{
			V:     schema.Version,
			Event: "failed",
			Host:  "my-vps",
			Session: schema.AlertEventSession{
				ID: "q3k7mz2a", Name: "api-tests", Agent: "codex", Dir: "/home/me/src/api",
			},
			Time:       now,
			Detail:     "Proceed?",
			DetailFrom: "guest",
			Reason:     "max_run",
			Summary:    "api-tests on my-vps failed (exit 2)",
		},
		"api_discover": schema.APIDiscoverResult{
			V: schema.Version, Version: "0.2.0", Protocol: "1.0",
			APILevel: schema.StdioAPILevel, APICompatible: schema.StdioAPICompatible,
			Experimental: true,
			Methods: []schema.APIDiscoverMethod{{
				Name: "api.discover", Summary: "Describe supported methods.",
				Tier: schema.TierExperimental, Experimental: true, Kind: "read",
				ResultSchema: "api_discover", ResultSchemaID: schema.SchemaID("api_discover", schema.Version),
			}},
			Schemas: map[string]int{"session": 1, "api_discover": 1},
		},
		"api_progress": schema.APIProgressNotification{
			V: schema.Version, RequestID: json.RawMessage(`1`),
			ID: "session.start", State: "running", Message: "Starting session",
			Detail: map[string]any{"host": "my-vps"},
		},
		"api_event": schema.APIEventNotification{
			V: schema.Version, SubscriptionID: "sub-1",
			Event: schema.Event{
				V: schema.Version, Event: "state_changed", Host: "my-vps",
				Session: "abcd2345", Time: now, State: "idle",
			},
		},
		"api_events_closed": schema.APIEventClosedNotification{
			V: schema.Version, SubscriptionID: "sub-1",
			Error: &schema.Error{
				Code: "ssh_failed", Kind: "unreachable", Message: "connection lost",
				Try: "check the host connection", Exit: 1,
			},
		},
		"api_hosts": schema.APIHostListResult{
			V:     schema.Version,
			Hosts: []schema.Host{{V: schema.Version, Name: "my-vps", SSH: "my-vps"}},
		},
		"api_sessions": schema.APISessionListResult{
			V:     schema.Version,
			Hosts: []schema.HostSessions{{V: schema.Version, Host: "my-vps", Sessions: []schema.SessionEntry{}}},
		},
		"api_session_peek": schema.APISessionPeekResult{
			V: schema.Version, Address: "my-vps/abcd2345", Host: "my-vps", ID: "abcd2345",
			Name: "app", Cols: 80, Rows: 24, Lines: []string{"$ echo ok", "ok"}, Untrusted: true,
		},
		"api_events_watch": schema.APIEventsWatchResult{
			V: schema.Version, Following: true, SubscriptionID: "sub-1",
		},
		"api_events_unwatch": schema.APIEventsUnwatchResult{
			V: schema.Version, SubscriptionID: "sub-1", Stopped: true,
		},
	}
	for _, entry := range schema.Registry() {
		if _, ok := validFixtures[entry.Name]; !ok {
			t.Errorf("schema %q has no validation fixture in TestValidateAcceptsAndRejectsPayloads", entry.Name)
		}
	}
	for name, fixture := range validFixtures {
		raw, err := json.Marshal(fixture)
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		if err := schema.ValidateCLIOutput(name, raw); err != nil {
			t.Errorf("%s: valid fixture failed validation: %v\n%s", name, err, raw)
		}
	}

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

func TestLookupLocalRefCanonicalIDAndSchemaListTopLevelDoc(t *testing.T) {
	root := &jsonschema.Schema{
		Defs:        map[string]*jsonschema.Schema{"a/b~c": {Type: "string"}},
		Definitions: map[string]*jsonschema.Schema{"legacy": {Type: "integer"}},
	}
	if got := schema.LookupLocalRef(root, "#/$defs/a~1b~0c"); got == nil || got.Type != "string" {
		t.Fatalf("LookupLocalRef($defs) = %+v, want string", got)
	}
	if got := schema.LookupLocalRef(root, "#/definitions/legacy"); got == nil || got.Type != "integer" {
		t.Fatalf("LookupLocalRef(definitions) = %+v, want integer", got)
	}
	if got := schema.LookupLocalRef(root, "#/$defs/missing"); got != nil {
		t.Fatalf("LookupLocalRef(missing) = %+v, want nil", got)
	}

	kPlain, ok1 := schema.CanonicalJSONRPCID(json.RawMessage(`"a"`))
	kEsc, ok2 := schema.CanonicalJSONRPCID(json.RawMessage(`"\u0061"`))
	if !ok1 || !ok2 || kPlain != kEsc {
		t.Fatalf("string ID canonicalisation mismatch: %q (%v) vs %q (%v)", kPlain, ok1, kEsc, ok2)
	}
	kHTML, ok3 := schema.CanonicalJSONRPCID(json.RawMessage(`"a<b"`))
	kHTMLEsc, ok4 := schema.CanonicalJSONRPCID(json.RawMessage(`"a\u003cb"`))
	if !ok3 || !ok4 || kHTML != kHTMLEsc {
		t.Fatalf("HTML-escaped string ID mismatch: %q (%v) vs %q (%v)", kHTML, ok3, kHTMLEsc, ok4)
	}
	kNum, okNum := schema.CanonicalJSONRPCID(json.RawMessage(`1`))
	kStrNum, okStrNum := schema.CanonicalJSONRPCID(json.RawMessage(`"1"`))
	if !okNum || !okStrNum || kNum == kStrNum {
		t.Fatalf("number vs string ID collision: %q (%v) vs %q (%v)", kNum, okNum, kStrNum, okStrNum)
	}
	if _, ok := schema.CanonicalJSONRPCID(json.RawMessage(`null`)); ok {
		t.Error("CanonicalJSONRPCID(null) returned ok=true, want false")
	}

	s, err := schema.Generate("schema_list")
	if err != nil {
		t.Fatalf("Generate(schema_list): %v", err)
	}
	desc := s.Properties["schemas"].Items.Properties["top_level"].Description
	if !strings.Contains(desc, "stream,") && !strings.Contains(desc, "stream ") {
		t.Errorf("schema_list schemas[].top_level description = %q, want standalone stream listed", desc)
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

func TestAPIMethodParamsForResolvesRefsTimeAndErrors(t *testing.T) {
	type nestedFilter struct {
		Host string `json:"host" jsonschema:"Host filter."`
	}
	type sampleParams struct {
		Since  time.Time    `json:"since" jsonschema:"Cutoff timestamp."`
		Filter nestedFilter `json:"filter" jsonschema:"Nested filter object."`
	}
	params, err := schema.APIMethodParamsForErr[sampleParams]()
	if err != nil {
		t.Fatalf("APIMethodParamsForErr[sampleParams]: %v", err)
	}
	byName := map[string]schema.APIMethodParam{}
	for _, p := range params {
		byName[p.Name] = p
	}
	if got := byName["since"].Type; got != "string" {
		t.Errorf("since.Type = %q, want string", got)
	}
	if got := byName["filter"].Type; got != "object" {
		t.Errorf("filter.Type = %q, want object (not any)", got)
	}

	type badParams struct {
		Callback func() `json:"callback"`
	}
	if _, err := schema.APIMethodParamsForErr[badParams](); err == nil {
		t.Error("APIMethodParamsForErr[badParams] succeeded, want inference error")
	}
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_ = schema.APIMethodParamsFor[badParams]()
	}()
	if !panicked {
		t.Error("APIMethodParamsFor[badParams] did not panic on inference error")
	}
}

func TestSchemaPackageHasLeafImportsOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, imp := range parsed.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(p, "/internal/") && !strings.HasSuffix(p, "/internal/brand") {
				t.Errorf("%s imports forbidden internal package %q", file, p)
			}
			for _, bad := range []string{"github.com/spf13/", "charm.land/", "golang.org/x/term"} {
				if strings.HasPrefix(p, bad) {
					t.Errorf("%s imports forbidden UI/CLI package %q", file, p)
				}
			}
		}
	}
}
