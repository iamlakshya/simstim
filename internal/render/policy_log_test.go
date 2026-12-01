package render

import (
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

func TestPolicyLogParseDoorAndFormatAllDoors(t *testing.T) {
	exit0 := 0
	exit137 := 137
	cases := []struct {
		name        string
		entry       api.PolicyLogEntry
		wantDoor    string
		wantAction  string
		wantWarn    bool
		wantSummary []string
		checkDetail func(t *testing.T, d *api.PolicyLogDetail)
	}{
		{
			name: "net allow CONNECT splice",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:24.18Z", Event: "egress", Session: "s1",
				Detail: `{"v":1,"t":"2026-11-29T00:00:24.18Z","kind":"net","host":"example.com","port":443,"mode":"splice","method":"CONNECT","status":200,"up":1877,"down":6467,"rule":"preset:open","decision":"allow"}`,
			},
			wantDoor:    "net",
			wantAction:  "allow",
			wantSummary: []string{"example.com:443", "CONNECT", "(preset:open)"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Decision != "allow" || d.Host != "example.com" || d.Port != 443 || d.UpBytes != 1877 || d.DownBytes != 6467 || d.Rule != "preset:open" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "net deny RFC 3927 metadata",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:24.20Z", Event: "egress", Session: "s1",
				Detail: `{"v":1,"t":"2026-11-29T00:00:24.20Z","kind":"net","host":"169.254.169.254","port":80,"mode":"http","method":"GET","path":"/","status":403,"rule":"range","decision":"deny","why":"link-local and cloud metadata (RFC 3927)"}`,
			},
			wantDoor:    "net",
			wantAction:  "deny",
			wantWarn:    true,
			wantSummary: []string{"169.254.169.254:80", "GET /", "link-local and cloud metadata (RFC 3927)"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Decision != "deny" || d.Reason != "link-local and cloud metadata (RFC 3927)" || d.Rule != "range" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "net dns query",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:25Z", Event: "egress", Session: "s1",
				Detail: `{"v":1,"kind":"dns","host":"example.com","mode":"synthetic","rule":"preset:open","decision":"allow","why":"synthetic"}`,
			},
			wantDoor:    "net",
			wantAction:  "allow",
			wantSummary: []string{"dns example.com", "(preset:open)"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Kind != "dns" || d.Host != "example.com" || d.Mode != "synthetic" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "net upload budget deny",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:26Z", Event: "egress", Session: "s1",
				Detail: `{"v":1,"kind":"net","host":"api.example.com","port":443,"mode":"intercept","method":"POST","path":"/upload","status":403,"rule":"upload_budget","decision":"deny","why":"upload budget reached (100 MiB of 100 MiB)","budget_used":104857600,"budget_limit":104857600}`,
			},
			wantDoor:    "net",
			wantAction:  "deny",
			wantWarn:    true,
			wantSummary: []string{"api.example.com:443", "POST /upload", "upload budget reached", "(upload_budget)"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.BudgetUsedBytes != 104857600 || d.BudgetLimitBytes != 104857600 || d.BudgetUsedTokens != 0 {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "model gateway allow with tokens",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:27Z", Event: "egress", Session: "s1",
				Detail: `{"v":1,"kind":"net","host":"api.anthropic.com","port":443,"mode":"gateway","method":"POST","path":"/v1/messages","status":200,"rule":"agent:claude","secret":"ANTHROPIC_API_KEY","decision":"allow","tokens":{"model":"claude-sonnet-4-5","input_tokens":1000,"output_tokens":250,"total_tokens":1250},"usage":"reported"}`,
			},
			wantDoor:    "model",
			wantAction:  "allow",
			wantSummary: []string{"api.anthropic.com:443", "POST /v1/messages", "200", "1250 tokens", "secret=ANTHROPIC_API_KEY", "(agent:claude)"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Tokens == nil || d.Tokens.TotalTokens != 1250 || d.UsageKind != "reported" || d.Secret != "ANTHROPIC_API_KEY" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "model budget deny",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:28Z", Event: "egress", Session: "s1",
				Detail: `{"v":1,"kind":"net","host":"api.anthropic.com","port":443,"mode":"gateway","method":"POST","path":"/v1/messages","status":429,"rule":"model_budget","decision":"deny","why":"model budget reached (2000000/2000000 tokens)","budget_used":2000000,"budget_limit":2000000}`,
			},
			wantDoor:    "model",
			wantAction:  "deny",
			wantWarn:    true,
			wantSummary: []string{"api.anthropic.com:443", "POST /v1/messages", "model budget reached", "(model_budget)"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.BudgetUsedTokens != 2000000 || d.BudgetLimitTokens != 2000000 || d.BudgetUsedBytes != 0 {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "push receive-pack deny",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:29Z", Event: "egress", Session: "s1",
				Detail: `{"v":1,"kind":"net","host":"github.com","port":443,"mode":"intercept","method":"POST","path":"/acme/api.git/git-receive-pack","status":403,"rule":"service:receive_pack","decision":"deny","why":"pushing ref \"refs/heads/main\" is not allowed"}`,
			},
			wantDoor:    "push",
			wantAction:  "deny",
			wantWarn:    true,
			wantSummary: []string{"github.com:443", "POST /acme/api.git/git-receive-pack", "refs/heads/main", "(service:receive_pack)"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Rule != "service:receive_pack" || d.Decision != "deny" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "push policy allow rule",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:30Z", Event: "policy_allow", Session: "s1",
				Detail: "push:github.com/acme/api",
			},
			wantDoor:    "push",
			wantAction:  "allow",
			wantSummary: []string{"github.com/acme/api", "(session rule)"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Decision != "allow" || d.Target != "github.com/acme/api" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "pull bundle and stopped mode",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:31Z", Event: "pull", Session: "s1",
				Detail: "stopped-sandbox empty=false size=14336 head=a1b2c3d4e5f6",
			},
			wantDoor:    "pull",
			wantAction:  "pull",
			wantSummary: []string{"stopped", "14 KiB", "head a1b2c3d4e5f6"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Mode != "stopped" || d.Empty == nil || *d.Empty || d.SizeBytes != 14336 || d.Head != "a1b2c3d4e5f6" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "pulled repos",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:32Z", Event: "pulled", Session: "s1",
				Detail: "acme/api,acme/web",
			},
			wantDoor:    "pull",
			wantAction:  "pulled",
			wantSummary: []string{"acme/api, acme/web"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || len(d.Repos) != 2 || d.Repos[0] != "acme/api" || d.Repos[1] != "acme/web" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "port refused",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:33Z", Event: "port_refused", Session: "s1",
				Detail: "port 8080 peer inside session",
			},
			wantDoor:    "port",
			wantAction:  "refuse",
			wantWarn:    true,
			wantSummary: []string{"port 8080", "peer inside session"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Port != 8080 || d.Decision != "refuse" || d.Reason != "peer inside session" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "ssh sign JSON",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:34Z", Event: "ssh_sign", Session: "s1",
				Detail: `{"key":"deploy","fingerprint":"SHA256:abc","algorithm":"ssh-ed25519","host_key":"SHA256:xyz","host_key_type":"ssh-ed25519"}`,
			},
			wantDoor:    "ssh",
			wantAction:  "sign",
			wantSummary: []string{"deploy", "ssh-ed25519", "host SHA256:xyz"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Key != "deploy" || d.Fingerprint != "SHA256:abc" || d.Algorithm != "ssh-ed25519" || d.HostKey != "SHA256:xyz" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "ssh open",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:34.1Z", Event: "ssh_open", Session: "s1",
			},
			wantDoor:   "ssh",
			wantAction: "open",
		},
		{
			name: "ssh close",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:34.2Z", Event: "ssh_close", Session: "s1",
			},
			wantDoor:   "ssh",
			wantAction: "close",
		},
		{
			name: "secret minted",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:35Z", Event: "egress", Session: "s1",
				Detail: `{"v":1,"kind":"net","host":"api.github.com","port":443,"mode":"intercept","method":"POST","path":"/repos/acme/api/tokens","status":201,"rule":"secret_minted","secret":"GITHUB_TOKEN","decision":"allow","minted":1}`,
			},
			wantDoor:    "secret",
			wantAction:  "minted",
			wantWarn:    true,
			wantSummary: []string{"1 token redacted", "api.github.com:443", "POST /repos/acme/api/tokens", "secret=GITHUB_TOKEN"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Minted != 1 || d.Rule != "secret_minted" || d.Secret != "GITHUB_TOKEN" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "secret exposed and armed",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:36Z", Event: "secret_exposed", Session: "s1",
				Detail: "OPENAI_API_KEY, ANTHROPIC_API_KEY",
			},
			wantDoor:    "secret",
			wantAction:  "exposed",
			wantWarn:    true,
			wantSummary: []string{"OPENAI_API_KEY, ANTHROPIC_API_KEY"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || len(d.Secrets) != 2 || d.Secrets[0] != "OPENAI_API_KEY" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "exec and sftp upload",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:37Z", Event: "exec", Session: "s1",
				Detail: "pytest",
			},
			wantDoor:    "exec",
			wantAction:  "run",
			wantSummary: []string{"pytest"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d == nil || d.Command != "pytest" {
					t.Fatalf("detail = %+v", d)
				}
			},
		},
		{
			name: "wall start and guest_end and link_error oom",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:38Z", Event: "link_error", Session: "s1",
				ExitCode: &exit137, Signal: "SIGKILL", OOM: true,
			},
			wantDoor:    "wall",
			wantAction:  "error",
			wantWarn:    true,
			wantSummary: []string{"signal SIGKILL", "exit 137", "oom"},
			checkDetail: func(t *testing.T, d *api.PolicyLogDetail) {
				t.Helper()
				if d != nil {
					t.Fatalf("expected nil detail when wire detail empty, got %+v", d)
				}
			},
		},
		{
			name: "wall guest_end clean exit",
			entry: api.PolicyLogEntry{
				Time: "2026-11-29T00:00:39Z", Event: "guest_end", Session: "s1",
				ExitCode: &exit0,
			},
			wantDoor:    "wall",
			wantAction:  "exited",
			wantSummary: []string{"exit 0"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := api.PolicyLogEntryDoor(tc.entry); got != tc.wantDoor {
				t.Errorf("api.PolicyLogEntryDoor = %q, want %q", got, tc.wantDoor)
			}
			d := api.ParsePolicyLogDetail(tc.entry)
			if tc.checkDetail != nil {
				tc.checkDetail(t, d)
			}
			f := FormatPolicyLog(tc.entry)
			if f.Door != tc.wantDoor || f.Action != tc.wantAction || f.Warn != tc.wantWarn {
				t.Errorf("FormatPolicyLog = %+v, want door=%q action=%q warn=%v", f, tc.wantDoor, tc.wantAction, tc.wantWarn)
			}
			for _, want := range tc.wantSummary {
				if !strings.Contains(f.Summary, want) {
					t.Errorf("summary %q missing %q", f.Summary, want)
				}
			}
			line := FormatPolicyLogLine(tc.entry, time.UTC)
			if strings.Contains(line, `{"`) {
				t.Errorf("formatted line leaked raw JSON: %s", line)
			}
		})
	}

	// Hostile control bytes in egress JSON are stripped from human output and
	// unknown JSON fallback never puts raw JSON inside detail.Message.
	evil := api.PolicyLogEntry{
		Time: "2026-11-29T00:00:40Z", Event: "egress", Session: "s1",
		Detail: `{"v":1,"kind":"net","host":"evil.example","port":443,"method":"CONNECT","decision":"deny","why":"blocked\u001b[31m\u202e\u0007"}`,
	}
	line := FormatPolicyLogLine(evil, time.UTC)
	for _, bad := range []string{"\x1b", "\u202e", "\x07"} {
		if strings.Contains(line, bad) {
			t.Errorf("FormatPolicyLogLine leaked control char %q: %q", bad, line)
		}
	}
	if d := api.ParsePolicyLogDetail(api.PolicyLogEntry{Event: "future_event", Detail: `{"opaque":123}`}); d != nil {
		t.Errorf("opaque JSON fallback should not put raw JSON in Message: %+v", d)
	}
}
