package cli

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/egress"
)

func TestPolicyLearnAndSessionDryRunValidateWithoutMutating(t *testing.T) {
	h1 := newLiveTestHost("box")
	registerMultiLiveHosts(t, h1)
	writeConfigFiles(t, "[sandbox]\npreset = \"locked\"\n[network]\nunknown = \"allow\"\n[lock.network]\ndeny = [\"locked.example\"]\n", "")
	s, err := client.LoadSettingsRawStrict()
	if err != nil {
		t.Fatal(err)
	}
	layers, _, _, err := client.BuildConfigLayers(s, &client.Host{Name: "box"}, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	sb := h1.addSandbox(t, "k2m4", "live-sess", layers, 0)
	mkEv := func(ev egress.AuditEvent) api.PolicyLogEntry {
		b, _ := json.Marshal(ev)
		return api.PolicyLogEntry{Time: time.Now().UTC().Format(time.RFC3339), Event: "egress", Door: "net", Session: "k2m4", Detail: string(b)}
	}
	sb.logs = []api.PolicyLogEntry{
		mkEv(egress.AuditEvent{Kind: "net", Host: "api.first.example", Port: 443, Decision: "allow-unknown", Rule: "unknown:allow"}),
	}

	// 1. policy learn --dry-run must NOT drain pending policy/lockdown state.
	en := true
	if err := client.MarkPolicyPending([]string{"box"}, true, &en); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := mainRun(t, "policy", "learn", "box/live-sess", "--all", "--dry-run")
	if code != 0 {
		t.Fatalf("policy learn --dry-run: code=%d out=%q err=%q", code, out, errOut)
	}
	h1.mu.Lock()
	lockOps := h1.lockOps
	h1.mu.Unlock()
	if lockOps != 0 || h1.lockdown.Load() {
		t.Fatalf("policy learn --dry-run drained lockdown (lockOps=%d, lockdown=%v)", lockOps, h1.lockdown.Load())
	}
	if pf, err := client.LoadPolicyPending(); err != nil || pf.Hosts["box"].Host == "" {
		t.Fatalf("policy learn --dry-run cleared policy-pending.json (err=%v, hosts=%v)", err, pf.Hosts)
	}

	// 2. policy rm --in --dry-run rejects missing host/session and missing session rules.
	_, errOut, code = mainRun(t, "policy", "rm", "missing.example", "--in", "no-such-host/no-such-sess", "--dry-run")
	if code == 0 {
		t.Fatalf("policy rm missing host --dry-run succeeded unexpectedly: err=%q", errOut)
	}
	_, errOut, code = mainRun(t, "policy", "rm", "missing.example", "--in", "box/live-sess", "--dry-run")
	if code != 3 || !strings.Contains(errOut, "no session rule matching") {
		t.Fatalf("policy rm missing session rule --dry-run: code=%d err=%q, want exit 3 rule_not_found", code, errOut)
	}
	// Locking rule cannot be removed in dry-run either.
	_, errOut, code = mainRun(t, "policy", "rm", "locked.example", "--in", "box/live-sess", "--dry-run")
	if code != 5 || !strings.Contains(errOut, "lock") {
		t.Fatalf("policy rm locked rule --dry-run: code=%d err=%q, want exit 5 policy_locked", code, errOut)
	}

	// 3. policy allow --in --dry-run enforces host-trust gate and locks without draining or adding.
	privateIP := netip.AddrFrom4([4]byte{10, 0, 0, 1}).String()
	_, errOut, code = mainRun(t, "policy", "allow", privateIP, "--in", "box/live-sess", "--dry-run")
	if code != 5 {
		t.Fatalf("policy allow %s on untrusted host --dry-run: code=%d err=%q, want exit 5 grant_refused", privateIP, code, errOut)
	}
	_, errOut, code = mainRun(t, "policy", "allow", "locked.example", "--in", "box/live-sess", "--dry-run")
	if code != 5 || !strings.Contains(errOut, "lock") {
		t.Fatalf("policy allow locked target --dry-run: code=%d err=%q, want exit 5 policy_locked", code, errOut)
	}
	if pf, err := client.LoadPolicyPending(); err != nil || pf.Hosts["box"].Host == "" {
		t.Fatalf("session --dry-run commands cleared policy-pending.json (err=%v, hosts=%v)", err, pf.Hosts)
	}

	// 4. Clear pending lockdown, add a real session rule, and preview rm --dry-run without removing it.
	if err := client.ClearPolicyPending("box", true, true); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := mainRun(t, "policy", "allow", "ok.example.com", "--in", "box/live-sess"); code != 0 {
		t.Fatalf("policy allow ok.example.com --in: code=%d err=%q", code, errOut)
	}
	_, errOut, code = mainRun(t, "policy", "rm", "ok.example.com", "--in", "box/live-sess", "--dry-run")
	if code != 0 || !strings.Contains(errOut, "Would remove ok.example.com") {
		t.Fatalf("policy rm existing session rule --dry-run: code=%d err=%q", code, errOut)
	}
	lsOut, lsErr, lsCode := mainRun(t, "policy", "ls", "--in", "box/live-sess", "--json")
	if lsCode != 0 || !strings.Contains(lsOut, `"ok.example.com"`) {
		t.Fatalf("policy rm --dry-run mutated the session rule: code=%d err=%q out=%s", lsCode, lsErr, lsOut)
	}

	// 5. Session dry-run rule matcher normalises HTTP method and host while preserving path case,
	// matches push rules canonically, and prints host/ID in the not-found Try hint.
	snap := api.PolicySnapshot{
		Rules: []api.PolicyRule{
			{ID: "g123456", Action: "allow", Door: "net", Target: "GET example.com/Report", Layer: "session"},
			{ID: "g234567", Action: "allow", Door: "push", Target: "github.com/org/repo", Layer: "session"},
		},
	}
	if got, err := matchSessionPolicyRuleRemoval(snap, "box", "dead2345", "live-sess", "get EXAMPLE.COM/Report"); err != nil || got != "GET example.com/Report" {
		t.Fatalf("matchSessionPolicyRuleRemoval(method+host case) = (%q, %v), want GET example.com/Report", got, err)
	}
	if _, err := matchSessionPolicyRuleRemoval(snap, "box", "dead2345", "live-sess", "GET example.com/report"); err == nil {
		t.Fatal("matchSessionPolicyRuleRemoval wrongly matched lower-case path /report against /Report")
	} else {
		var ue *client.UserError
		if !errors.As(err, &ue) || !strings.Contains(ue.Hint, "box/dead2345") {
			t.Fatalf("rule_not_found err = %#v, want UserError with hint box/dead2345", err)
		}
	}
	if got, err := matchSessionPolicyRuleRemoval(snap, "box", "dead2345", "live-sess", "https://github.com/org/repo.git"); err != nil || got != "github.com/org/repo" {
		t.Fatalf("matchSessionPolicyRuleRemoval(push URL) = (%q, %v), want github.com/org/repo", got, err)
	}
}
