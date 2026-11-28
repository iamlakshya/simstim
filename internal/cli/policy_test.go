package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestPolicyConfigLayerCommandsAndGuards(t *testing.T) {
	hosttest.New(t)
	t.Setenv("NO_COLOR", "1")

	// Missing layer fails with layer_missing (exit 4, KindNeedsAnswer).
	if got, code := lineErr(t, "policy", "allow", "api.example.com"); code != 4 || !strings.Contains(got, "say where the rule goes") {
		t.Fatalf("policy allow without layer: code=%d out=%q", code, got)
	}

	// Shared-suffix wildcard fails with grant_wildcard (exit 5).
	if got, code := lineErr(t, "policy", "allow", "*.vercel.app", "--all"); code != 5 || !strings.Contains(got, "covers sites of many owners") {
		t.Fatalf("policy allow *.vercel.app: code=%d out=%q", code, got)
	}

	// Non-ASCII IDN fails without --idn with grant_idn (exit 5) and prints ASCII form.
	if got, code := lineErr(t, "policy", "allow", "gіthub.com", "--all"); code != 5 || !strings.Contains(got, "xn--") || !strings.Contains(got, "--idn") {
		t.Fatalf("policy allow cyrillic IDN: code=%d out=%q", code, got)
	}

	// --once without --in fails with exit 2.
	if got, code := lineErr(t, "policy", "allow", "api.example.com", "--all", "--once"); code != 2 || !strings.Contains(got, "--once applies only to a running session") {
		t.Fatalf("policy allow --all --once: code=%d out=%q", code, got)
	}

	// --dry-run does not write config.toml.
	out, errOut, code := mainRun(t, "policy", "allow", "dry.example.com", "--all", "--dry-run", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"dry_run": true`) {
		t.Fatalf("policy allow --dry-run: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(client.SettingsPath()); err == nil {
		t.Fatal("--dry-run unexpectedly created config.toml")
	}

	// policy allow --all, --repo, --profile, and --idn write to config.toml.
	out, errOut, code = mainRun(t, "policy", "allow", "api.example.com", "--all")
	if code != 0 || !strings.Contains(errOut, "Allowed api.example.com") {
		t.Fatalf("policy allow --all: code=%d out=%q err=%q", code, out, errOut)
	}
	out, errOut, code = mainRun(t, "policy", "allow", "münchen.de", "--all", "--idn")
	if code != 0 || !strings.Contains(errOut, "xn--mnchen-3ya.de") {
		t.Fatalf("policy allow --idn: code=%d out=%q err=%q", code, out, errOut)
	}
	out, errOut, code = mainRun(t, "policy", "allow", "api.stripe.com", "--repo", "github.com/acme/api")
	if code != 0 || !strings.Contains(errOut, "repo:github.com/acme/api") {
		t.Fatalf("policy allow --repo: code=%d out=%q err=%q", code, out, errOut)
	}
	out, errOut, code = mainRun(t, "policy", "allow", "docs.internal.example", "--profile", "web")
	if code != 0 || !strings.Contains(errOut, "profile:web") {
		t.Fatalf("policy allow --profile: code=%d out=%q err=%q", code, out, errOut)
	}
	// policy deny permits shared-suffix wildcards.
	out, errOut, code = mainRun(t, "policy", "deny", "*.vercel.app", "--all")
	if code != 0 || !strings.Contains(errOut, "Denied *.vercel.app") {
		t.Fatalf("policy deny *.vercel.app: code=%d out=%q err=%q", code, out, errOut)
	}

	// config check passes cleanly on the generated config.toml.
	_, errOut, code = mainRun(t, "config", "check")
	if code != 0 || errOut != "" {
		raw, _ := os.ReadFile(client.SettingsPath())
		t.Fatalf("config check failed after policy writes: code=%d err=%q\nconfig.toml:\n%s", code, errOut, raw)
	}

	// policy ls merges all, --repo and --profile layers.
	jout, jerr, jcode := mainRun(t, "policy", "ls", "--repo", "github.com/acme/api", "--profile", "web", "--json")
	if jcode != 0 || jerr != "" {
		t.Fatalf("policy ls --json: code=%d err=%q", jcode, jerr)
	}
	var snap struct {
		V     int `json:"v"`
		Rules []struct {
			ID     string `json:"id"`
			Action string `json:"action"`
			Target string `json:"target"`
			Layer  string `json:"layer"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(jout), &snap); err != nil {
		t.Fatalf("unmarshal policy ls JSON: %v\n%s", err, jout)
	}
	if snap.V != 1 || len(snap.Rules) < 5 {
		t.Fatalf("unexpected policy ls snapshot: %+v", snap)
	}

	// policy rm removes by target and by rule ID.
	var stripeID string
	for _, r := range snap.Rules {
		if r.Target == "api.stripe.com" {
			stripeID = r.ID
		}
	}
	if stripeID == "" {
		t.Fatalf("missing rule ID for api.stripe.com in %+v", snap.Rules)
	}
	_, errOut, code = mainRun(t, "policy", "rm", stripeID, "--repo", "github.com/acme/api")
	if code != 0 || !strings.Contains(errOut, "Removed api.stripe.com") {
		t.Fatalf("policy rm by ID: code=%d err=%q", code, errOut)
	}
	_, errOut, code = mainRun(t, "policy", "rm", "*.vercel.app", "--all")
	if code != 0 || !strings.Contains(errOut, "Removed *.vercel.app") {
		t.Fatalf("policy rm by target: code=%d err=%q", code, errOut)
	}

	// policy refuse without --in fails with exit 4 (layer_missing).
	if got, code := lineErr(t, "policy", "refuse", "h1"); code != 4 || !strings.Contains(got, "say which session holds this request") {
		t.Fatalf("policy refuse without --in: code=%d out=%q", code, got)
	}
}

func TestConfigCheckPolicyNetworkFields(t *testing.T) {
	hosttest.New(t)
	writeConfigFiles(t, `
[sandbox]
preset = "invalid"

[network]
unknown = "maybe"
hold = "0s"
ask_open = "0s"
allow = ["*.vercel.app"]
`, "")
	out, _, code := runConfigCheckMain(t, "config", "check")
	if code != 1 {
		t.Fatalf("expected config check to fail, got code=%d out=%q", code, out)
	}
	for _, want := range []string{
		`sandbox.preset is "invalid"`,
		`network.unknown is "maybe"`,
		`network.hold is "0s"`,
		`network.ask_open is "0s"`,
		`*.vercel.app`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("config check missing %q in:\n%s", want, out)
		}
	}
}
