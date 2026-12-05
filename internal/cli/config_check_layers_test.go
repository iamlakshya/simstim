package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/host/hosttest"
)

func TestConfigCheckHostsDefault(t *testing.T) {
	hosttest.New(t)
	writeConfigFiles(t, "", "default = \"box\"\n[[host]]\nname = \"box\"\nssh = \"dev@box\"\n")
	out, errOut, code := runConfigCheckMain(t, "config", "check")
	if code != 0 || errOut != "" || !strings.Contains(out, "hosts.toml: no problems") {
		t.Fatalf("valid hosts.toml default: code=%d out=%q err=%q", code, out, errOut)
	}

	// Retired default_host in config.toml is rejected as an unknown key.
	writeConfigFiles(t, "default_host = \"box\"\n", "[[host]]\nname = \"box\"\nssh = \"dev@box\"\n")
	jout, _, code := runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("removed default_host code=%d, want 1\n%s", code, jout)
	}

	// Shared host as default in hosts.toml is rejected.
	writeConfigFiles(t, "\n", "default = \"lab\"\n[[host]]\nname = \"lab\"\nssh = \"dev@lab\"\n[host.labels]\ntier = \"shared\"\n")
	jout, _, code = runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("shared default code=%d, want 1\n%s", code, jout)
	}
	var rep configReport
	if err := json.Unmarshal([]byte(jout), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Code != "bad_value" ||
		!strings.Contains(rep.Findings[0].Message, `default host "lab" is a shared host`) {
		t.Fatalf("unexpected shared default findings: %+v", rep.Findings)
	}

	// `default = "auto"` in hosts.toml is valid (H13).
	writeConfigFiles(t, "\n", "default = \"auto\"\n")
	jout, _, code = runConfigCheckMain(t, "config", "check", "--json")
	if code != 0 {
		t.Fatalf("auto default code=%d, want 0\n%s", code, jout)
	}

	// Invalid host name as default in hosts.toml is rejected.
	writeConfigFiles(t, "\n", "default = \"-bad\"\n")
	jout, _, code = runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("invalid default code=%d, want 1\n%s", code, jout)
	}
	rep = configReport{}
	if err := json.Unmarshal([]byte(jout), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Code != "bad_value" || rep.Findings[0].Line != 1 ||
		!strings.Contains(rep.Findings[0].Message, `default "-bad" cannot name a host`) {
		t.Fatalf("unexpected findings: %+v", rep.Findings)
	}
}

func TestConfigCheckPackageManagerSettings(t *testing.T) {
	hosttest.New(t)
	writeConfigFiles(t, "[sandbox]\npackage_managers = \"on\"\n\n[network]\nmin_release_age = \"90m\"\n", "")

	out, _, code := runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("code = %d, want 1\n%s", code, out)
	}
	checkJSON(t, "config check --json package errors", out, false)
	var rep configReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	if rep.OK {
		t.Fatalf("expected OK=false: %+v", rep)
	}
	var sawLevel, sawAge bool
	for _, f := range rep.Findings {
		if f.Code == "package_level_invalid" && f.Line == 2 {
			sawLevel = true
		}
		if f.Code == "release_age_invalid" && f.Line == 5 {
			sawAge = true
		}
	}
	if !sawLevel || !sawAge {
		t.Fatalf("findings = %+v, want package_level_invalid (line 2) and release_age_invalid (line 5)", rep.Findings)
	}

	writeConfigFiles(t, "[sandbox]\npackage_managers = \"strict\"\npull_max = \"1G\"\ncp_max = \"512M\"\n\n[sandbox.env]\nGOPROXY = \"https://corp.example/go\"\n\n[network]\nmin_release_age = \"7d\"\nmodel_budget = 2000000\nupload_budget = \"16M\"\n", "")
	out, _, code = runConfigCheckMain(t, "config", "check", "--json")
	if code != 0 {
		t.Fatalf("valid package/budget config failed: code=%d\n%s", code, out)
	}

	writeConfigFiles(t, "[sandbox]\npull_max = \"nope\"\ncp_max = \"nope\"\n\n[network]\nmodel_budget = -50\nupload_budget = \"nope\"\n", "")
	out, _, code = runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("invalid budget config code = %d, want 1\n%s", code, out)
	}
	var budgetRep configReport
	if err := json.Unmarshal([]byte(out), &budgetRep); err != nil {
		t.Fatalf("decode budget report: %v\n%s", err, out)
	}
	var sawModel, sawUpload, sawPullMax, sawCPMax bool
	for _, f := range budgetRep.Findings {
		if f.Code == "pull_max_invalid" && f.Line == 2 {
			sawPullMax = true
		}
		if f.Code == "cp_max_invalid" && f.Line == 3 {
			sawCPMax = true
		}
		if f.Code == "model_budget_invalid" && f.Line == 6 {
			sawModel = true
		}
		if f.Code == "upload_budget_invalid" && f.Line == 7 {
			sawUpload = true
		}
	}
	if !sawPullMax || !sawCPMax || !sawModel || !sawUpload {
		t.Fatalf("budget findings = %+v, want pull_max_invalid (line 2), cp_max_invalid (line 3), model_budget_invalid (line 6) and upload_budget_invalid (line 7)", budgetRep.Findings)
	}
}

func TestConfigCheckBudgetAndStricterTargetLayers(t *testing.T) {
	hosttest.New(t)
	// Valid method/path rules and shared-suffix specific hosts pass across all layers.
	validCfg := `
[network]
allow = ["app.vercel.app", "my-svc.a.run.app", "GET api.example.com/v1/*"]
upload_budget = "16M"

[profiles.web.network]
allow = ["POST app.vercel.app:8443/api/**"]
upload_budget = "8M"
model_budget = 100000
min_release_age = "7d"

[repos."github.com/acme/api".network]
allow = ["GET api.stripe.com/v1/*"]
upload_budget = "0"

[lock.network]
upload_budget = "16M"
min_release_age = "7d"
`
	validHosts := `
[[host]]
name = "box"
ssh = "box"

[host.network]
allow = ["GET api.example.com/v1/*"]
upload_budget = "32M"
min_release_age = "14d"

[host.lock.network]
upload_budget = "16M"
`
	writeConfigFiles(t, validCfg, validHosts)
	if out, _, code := runConfigCheckMain(t, "config", "check", "--json"); code != 0 {
		t.Fatalf("valid layered budget/target config failed: code=%d\n%s", code, out)
	}

	// PSL wildcard rules and invalid layered budgets fail with specific error codes.
	badCfg := `
[network]
allow = ["*.run.app", "GET *.vercel.app/v1/*"]

[profiles.web.network]
upload_budget = "bogus"
model_budget = -1

[repos."github.com/acme/api".network]
upload_budget = "nope"
min_release_age = "90m"

[lock.network]
upload_budget = "bad"
`
	badHosts := `
[[host]]
name = "box"
ssh = "box"

[host.network]
upload_budget = "bad"

[host.lock.network]
upload_budget = "bad"
`
	writeConfigFiles(t, badCfg, badHosts)
	out, _, code := runConfigCheckMain(t, "config", "check", "--json")
	if code != 1 {
		t.Fatalf("invalid layered budget/target config code = %d, want 1\n%s", code, out)
	}
	var rep configReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("decode report: %v\n%s", err, out)
	}
	counts := map[string]int{}
	for _, f := range rep.Findings {
		counts[f.Code]++
	}
	if counts["grant_wildcard"] != 2 {
		t.Errorf("grant_wildcard count = %d, want 2 (findings=%+v)", counts["grant_wildcard"], rep.Findings)
	}
	if counts["upload_budget_invalid"] != 5 {
		t.Errorf("upload_budget_invalid count = %d, want 5 (findings=%+v)", counts["upload_budget_invalid"], rep.Findings)
	}
	if counts["model_budget_invalid"] != 1 {
		t.Errorf("model_budget_invalid count = %d, want 1 (findings=%+v)", counts["model_budget_invalid"], rep.Findings)
	}
	if counts["release_age_invalid"] != 1 {
		t.Errorf("release_age_invalid count = %d, want 1 (findings=%+v)", counts["release_age_invalid"], rep.Findings)
	}
}
