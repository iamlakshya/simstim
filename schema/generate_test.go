package schema_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/schema"
)

func validSchemaFixtures() map[string]any {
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
	return validFixtures
}

func TestValidateAcceptsValidPayloads(t *testing.T) {
	validFixtures := validSchemaFixtures()
	for _, entry := range schema.Registry() {
		if _, ok := validFixtures[entry.Name]; !ok {
			t.Errorf("schema %q has no validation fixture in TestValidateAcceptsValidPayloads", entry.Name)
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

}
