package cli

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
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

func TestPolicyPushDoorAndModelToolsCLI(t *testing.T) {
	hosttest.New(t)
	t.Setenv("NO_COLOR", "1")

	origCheck := checkPushGrant
	origTok := resolveForgeToken
	t.Cleanup(func() {
		checkPushGrant = origCheck
		resolveForgeToken = origTok
	})
	resolveForgeToken = func(context.Context, client.Settings, string, bool) string { return "tok" }
	checkPushGrant = func(_ context.Context, rawTarget string, opts client.PushCheckOptions) (client.PushCheckResult, error) {
		pt, err := client.ParsePushTarget(rawTarget)
		if err != nil {
			return client.PushCheckResult{}, err
		}
		if strings.Contains(pt.Path, "public") && !opts.Public {
			return client.PushCheckResult{}, &client.UserError{
				Msg:  pt.Path + " is a public repository, so each push publishes",
				Hint: brand.Name + " policy allow push " + pt.Canonical + " " + opts.ScopeHint + " --public",
				Code: "grant_public",
				Kind: client.KindRefused,
			}
		}
		return client.PushCheckResult{Target: pt, Public: opts.Public, Verified: !opts.Public}, nil
	}

	// Flag conflicts fail with exit 2.
	if got, code := lineErr(t, "policy", "allow", "api.example.com", "--all", "--public"); code != 2 || !strings.Contains(got, "--public applies only to the push door") {
		t.Fatalf("policy allow net --public: code=%d out=%q", code, got)
	}
	if got, code := lineErr(t, "policy", "allow", "push", "github.com/acme/private", "--in", "box/s", "--once"); code != 2 || !strings.Contains(got, "--once applies only to plain net allow rules") || !strings.Contains(got, "only plain net allow rules") {
		t.Fatalf("policy allow push --once: code=%d out=%q", code, got)
	}
	if got, code := lineErr(t, "policy", "allow", "port", "8767", "--in", "box/s", "--for", "10m"); code != 2 || !strings.Contains(got, "--for applies only to plain net allow rules") || !strings.Contains(got, "only plain net allow rules") || strings.Contains(got, "for push or --tools") {
		t.Fatalf("policy allow port --for: code=%d out=%q", code, got)
	}
	if got, code := lineErr(t, "policy", "allow", "port", "8767", "--in", "box/s", "--once"); code != 2 || !strings.Contains(got, "--once applies only to plain net allow rules") || !strings.Contains(got, "only plain net allow rules") {
		t.Fatalf("policy allow port --once: code=%d out=%q", code, got)
	}
	if got, code := lineErr(t, "policy", "allow", "api.anthropic.com", "--tools", "web_fetch", "--all"); code != 2 || !strings.Contains(got, "--tools applies only to a running session") {
		t.Fatalf("policy allow --tools --all: code=%d out=%q", code, got)
	}
	if got, code := lineErr(t, "policy", "allow", "api.anthropic.com", "--tools", "bogus", "--in", "box/s"); code != 2 || !strings.Contains(got, "unknown model tool grant") {
		t.Fatalf("policy allow --tools bogus: code=%d out=%q", code, got)
	}

	// --tools dry-run works for a running session layer (resolving the live host and session).
	hTools := newLiveTestHost("box")
	registerMultiLiveHosts(t, hTools)
	_ = hTools.addSandbox(t, "t2v4", "s", nil, 0)
	out, errOut, code := mainRun(t, "policy", "allow", "api.anthropic.com", "--tools", "web_fetch,web_search", "--in", "box/s", "--dry-run", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"web_fetch"`) || !strings.Contains(out, `"web_search"`) {
		t.Fatalf("policy allow --tools --dry-run: code=%d out=%q err=%q", code, out, errOut)
	}

	// Public repo fails with exit 5 (grant_public) and Try: --public hint.
	if got, code := lineErr(t, "policy", "allow", "push", "github.com/acme/public", "--all"); code != 5 || !strings.Contains(got, "--all --public") {
		t.Fatalf("policy allow push public without --public: code=%d out=%q", code, got)
	}

	// Confirming --public writes network.push to config.toml.
	_, errOut, code = mainRun(t, "policy", "allow", "push", "github.com/acme/public", "--all", "--public")
	if code != 0 || !strings.Contains(errOut, "Allowed push github.com/acme/public") {
		t.Fatalf("policy allow push --public: code=%d err=%q", code, errOut)
	}

	// Private repo succeeds without --public and normalises URL form.
	_, errOut, code = mainRun(t, "policy", "allow", "push", "https://github.com/acme/private.git", "--repo", "github.com/acme/private")
	if code != 0 || !strings.Contains(errOut, "Allowed push github.com/acme/private") {
		t.Fatalf("policy allow push private: code=%d err=%q", code, errOut)
	}

	// policy ls shows Rules (push): and JSON includes door="push".
	lsOut, lsErr, lsCode := mainRun(t, "policy", "ls", "--repo", "github.com/acme/private")
	if lsCode != 0 || lsErr != "" || !strings.Contains(lsOut, "Rules (push):") || !strings.Contains(lsOut, "github.com/acme/public") {
		t.Fatalf("policy ls human: code=%d err=%q out:\n%s", lsCode, lsErr, lsOut)
	}
	jout, jerr, jcode := mainRun(t, "policy", "ls", "--repo", "github.com/acme/private", "--json")
	if jcode != 0 || jerr != "" {
		t.Fatalf("policy ls --json: code=%d err=%q", jcode, jerr)
	}
	var snap struct {
		Rules []struct {
			ID     string `json:"id"`
			Door   string `json:"door"`
			Target string `json:"target"`
			Layer  string `json:"layer"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(jout), &snap); err != nil {
		t.Fatalf("decode policy ls json: %v\n%s", err, jout)
	}
	var pubID string
	for _, r := range snap.Rules {
		if r.Door == "push" && r.Target == "github.com/acme/public" {
			pubID = r.ID
		}
	}
	if pubID == "" {
		t.Fatalf("missing push rule in policy ls JSON: %+v", snap.Rules)
	}

	// config check passes cleanly on generated push config.
	if cout, cerr, ccode := mainRun(t, "config", "check"); ccode != 0 || cerr != "" {
		t.Fatalf("config check failed after push writes: code=%d out=%q err=%q", ccode, cout, cerr)
	}

	// policy rm removes push rule by ID.
	if _, rmErr, rmCode := mainRun(t, "policy", "rm", pubID, "--all"); rmCode != 0 || !strings.Contains(rmErr, "Removed github.com/acme/public") {
		t.Fatalf("policy rm push by ID: code=%d err=%q", rmCode, rmErr)
	}
}

func TestConfigCheckPushAndModelToolsValidation(t *testing.T) {
	hosttest.New(t)
	writeConfigFiles(t, `
[network]
push = ["github.com/acme/app", "https://gitlab.com/team/sub/repo.git"]

[network.model_tools]
"api.anthropic.com" = ["web_fetch", "web_search"]
anthropic = ["files"]

[profiles.dev.network]
push = ["github.com/acme/dev-repo"]

[profiles.dev.network.model_tools]
"api.openai.com" = ["code_execution"]
`, "")
	if out, _, code := runConfigCheckMain(t, "config", "check"); code != 0 {
		t.Fatalf("config check valid push+model_tools failed: code=%d out:\n%s", code, out)
	}

	writeConfigFiles(t, `
[network]
push = ["github.com/acme/*"]

[network.model_tools]
"api.anthropic.com" = ["web_ftch"]
`, "")
	out, _, code := runConfigCheckMain(t, "config", "check")
	if code != 1 {
		t.Fatalf("config check invalid push+model_tools = %d, want 1\n%s", code, out)
	}
	for _, want := range []string{`github.com/acme/*`, `unknown model tool grant "web_ftch"`, `Did you mean "web_fetch"?`} {
		if !strings.Contains(out, want) {
			t.Errorf("config check output missing %q:\n%s", want, out)
		}
	}
}

func TestPrintPolicyRulesGroupsPortDoor(t *testing.T) {
	var buf strings.Builder
	printPolicyRules(&buf, []api.PolicyRule{
		{ID: "g111111", Action: "allow", Door: "net", Target: "api.example.com", Layer: "session"},
		{ID: "g222222", Action: "allow", Door: "port", Target: "8768", Layer: "session"},
	}, true)
	got := buf.String()
	for _, want := range []string{"Rules (net):", "api.example.com", "Rules (port):", "g222222", "8768"} {
		if !strings.Contains(got, want) {
			t.Errorf("printPolicyRules missing %q:\n%s", want, got)
		}
	}
}
