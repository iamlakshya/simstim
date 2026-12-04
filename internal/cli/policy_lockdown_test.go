package cli

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/egress"
)

func TestPolicyLockdownUnreachedPendingDrainAndConfirmOff(t *testing.T) {
	hOK := newLiveTestHost("box-ok")
	hDown := newLiveTestHost("box-down")
	hDown.blocked.Store(true)
	registerMultiLiveHosts(t, hOK, hDown)

	writeConfigFiles(t, "[sandbox]\npreset = \"open\"\n[network]\nallow = [\"broad.example.com\"]\nunknown = \"allow\"\n", "")
	s, _ := client.LoadSettingsRawStrict()
	mkLayers := func(name string) []api.Layer {
		ls, _, _, _ := client.BuildConfigLayers(s, &client.Host{Name: name}, "", "", nil)
		return append(ls, api.Layer{
			Kind: api.LayerSession,
			Network: &api.LayerNetwork{
				Allow: []string{"sess-allow.example.com"},
				Deny:  []string{"broad.example.com"},
			},
		})
	}
	sbOK := hOK.addSandbox(t, "a2b3", "ok-app", mkLayers("box-ok"), 0)
	sbDown := hDown.addSandbox(t, "c4d5", "down-app", mkLayers("box-down"), 0)

	// 1. With box-down blocked, policy lockdown fails with policy_unreached naming box-down.
	got, code := lineErr(t, "policy", "lockdown")
	if code != 1 || !strings.Contains(got, "box-down") {
		t.Fatalf("policy lockdown with blocked host: code=%d out=%q", code, got)
	}
	// Verify JSON error code is policy_unreached.
	_, jerr, jcode := mainRun(t, "policy", "lockdown", "--json")
	if jcode != 1 || !strings.Contains(jerr, `"policy_unreached"`) || !strings.Contains(jerr, "box-down") {
		t.Fatalf("policy lockdown --json error: code=%d err=%q", jcode, jerr)
	}
	// box-ok is locked down immediately: unknown denied, session allow paused, session deny holds!
	if dec := sbOK.srv.Engine.Decide(egress.Request{Host: "random.example.org", Port: 443}); dec.Action != egress.ActionDeny {
		t.Errorf("box-ok unknown during lockdown = %+v, want deny", dec)
	}
	if dec := sbOK.srv.Engine.Decide(egress.Request{Host: "sess-allow.example.com", Port: 443}); dec.Action != egress.ActionDeny {
		t.Errorf("box-ok session allow during lockdown = %+v, want deny (paused)", dec)
	}
	if dec := sbOK.srv.Engine.Decide(egress.Request{Host: "broad.example.com", Port: 443}); dec.Action != egress.ActionDeny {
		t.Errorf("box-ok session deny on broad allow during lockdown = %+v, want deny", dec)
	}

	// 2. Lift the SSH block on box-down: next `ls` applies the lock layer there!
	hDown.blocked.Store(false)
	_, _, code = mainRun(t, "ls")
	if code != 0 {
		t.Fatalf("ls after unblocking box-down failed: code=%d", code)
	}
	if !hDown.lockdown.Load() {
		t.Fatal("next ls did not apply host lockdown on box-down")
	}
	if dec := sbDown.srv.Engine.Decide(egress.Request{Host: "random.example.org", Port: 443}); dec.Action != egress.ActionDeny {
		t.Errorf("box-down unknown after pending ls drain = %+v, want deny", dec)
	}

	// 3. policy lockdown --off without terminal or --confirm fails with lockdown_confirm (exit 4).
	_, jerr, jcode = mainRun(t, "policy", "lockdown", "--off", "--json")
	if jcode != 4 || !strings.Contains(jerr, `"lockdown_confirm"`) || !strings.Contains(jerr, "--confirm=lockdown") {
		t.Fatalf("policy lockdown --off --json: code=%d err=%q", jcode, jerr)
	}
	// Host-scoped lockdown --off hints must preserve --host <host> so users do not lift globally.
	_, jerr, jcode = mainRun(t, "policy", "lockdown", "--host", "box-ok", "--off", "--json")
	if jcode != 4 || !strings.Contains(jerr, "--host box-ok --off --confirm=lockdown") {
		t.Fatalf("policy lockdown --host box-ok --off --json: code=%d err=%q", jcode, jerr)
	}
	if got, code := lineErr(t, "policy", "lockdown", "--host", "box-ok", "--off", "--confirm=wrong"); code != 2 || !strings.Contains(got, "--host box-ok --off --confirm=lockdown") {
		t.Fatalf("policy lockdown --host box-ok --off --confirm=wrong: code=%d err=%q", code, got)
	}

	// 4. policy lockdown --off --confirm=lockdown lifts lockdown everywhere and restores session allows.
	_, errOut, code := mainRun(t, "policy", "lockdown", "--off", "--confirm=lockdown")
	if code != 0 || !strings.Contains(errOut, "Lockdown lifted") {
		t.Fatalf("policy lockdown --off --confirm=lockdown: code=%d err=%q", code, errOut)
	}
	if client.LaptopLockdownEnabled("box-ok") || hOK.lockdown.Load() || hDown.lockdown.Load() {
		t.Fatal("lockdown still active after --off --confirm=lockdown")
	}
	if dec := sbOK.srv.Engine.Decide(egress.Request{Host: "sess-allow.example.com", Port: 443}); dec.Action != egress.ActionAllow {
		t.Errorf("session allow after lifting lockdown = %+v, want allow", dec)
	}
}
