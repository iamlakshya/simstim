package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/sandbox"
)

func newConfigTestEngine(t *testing.T) (*Engine, string) {
	t.Helper()
	root := t.TempDir()
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := client.NewStore(client.Roots{
		ConfigDir: cfgDir,
		CacheDir:  filepath.Join(root, "cache"),
		StateDir:  filepath.Join(root, "state"),
		HomeDir:   root,
	})
	return New(Deps{Store: store}), cfgDir
}

func TestCheckConfigIsolatedStoreAndRules(t *testing.T) {
	eng, cfgDir := newConfigTestEngine(t)

	// Missing files report OK with Exists=false and Store-abbreviated paths.
	rep := eng.CheckConfig(context.Background(), CheckConfigRequest{})
	if !rep.OK || len(rep.Files) != 2 || rep.Files[0].Exists || rep.Files[1].Exists {
		t.Fatalf("missing files report = %+v", rep)
	}
	if !strings.HasPrefix(rep.Files[0].Path, "~/config/") {
		t.Fatalf("expected store-abbreviated path, got %q", rep.Files[0].Path)
	}

	// Unknown key with typo suggestion + bad value + old keymap warning + bad hosts default.
	cfgTOML := `[ui]
motoin = "off"
motion = "turbo"

[keymap]
"session: preview" = "space"
"session: nope" = "ctrl+nothing"
`
	hostsTOML := `default = "missing"

[[host]]
name = "box"
ssh = "box"
wall_floor = "iron"
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "hosts.toml"), []byte(hostsTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	rep = eng.CheckConfig(context.Background(), CheckConfigRequest{})
	if rep.OK {
		t.Fatalf("expected invalid config report, got OK: %+v", rep)
	}

	var hasUnknown, hasOldWarn, hasBadMotion, hasBadWall, hasBadDefault bool
	for _, f := range rep.Findings {
		switch {
		case f.Code == "unknown_key" && strings.Contains(f.Message, "motoin") && len(f.Suggestions) == 1 && f.Suggestions[0] == "motion":
			hasUnknown = true
		case f.Code == "old_name" && f.Severity == "warning" && strings.Contains(f.Message, "session: preview"):
			hasOldWarn = true
		case f.Code == "bad_value" && strings.Contains(f.Message, "ui.motion"):
			hasBadMotion = true
		case f.Code == "bad_value" && strings.Contains(f.Message, "wall_floor"):
			hasBadWall = true
		case f.Code == "bad_value" && strings.Contains(f.Message, `default host "missing"`):
			hasBadDefault = true
		}
	}
	if !hasUnknown || !hasOldWarn || !hasBadMotion || !hasBadWall || !hasBadDefault {
		t.Fatalf("missing expected findings: unknown=%v old=%v motion=%v wall=%v default=%v\nfindings=%+v",
			hasUnknown, hasOldWarn, hasBadMotion, hasBadWall, hasBadDefault, rep.Findings)
	}
}

func TestCheckConfigWarningOnlyIsOKAndReportsLayers(t *testing.T) {
	eng, cfgDir := newConfigTestEngine(t)
	cfgTOML := `[keymap]
"session: preview" = "space"

[profiles.strict.sandbox]
preset = "locked"

[sandbox]
profile = "strict"
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := eng.CheckConfig(context.Background(), CheckConfigRequest{WorkDir: t.TempDir()})
	if !rep.OK {
		t.Fatalf("warning-only config should be OK: %+v", rep)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Severity != "warning" || rep.Findings[0].Code != "old_name" {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	wantLayers := "built-in -> all -> profile:strict"
	if got := strings.Join(rep.Layers, " -> "); got != wantLayers {
		t.Fatalf("layers = %q, want %q", got, wantLayers)
	}
}

func TestLoadSettingsCheckedUsesSharedValueRules(t *testing.T) {
	eng, cfgDir := newConfigTestEngine(t)
	cfgPath := filepath.Join(cfgDir, "config.toml")

	// Unknown key alone does not discard settings (cli-spec 13.4).
	if err := os.WriteFile(cfgPath, []byte("[ui]\nmotion = \"off\"\nmotoin = \"on\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, warn := eng.LoadSettingsChecked()
	if warn != "" || s.UI.Motion != "off" {
		t.Fatalf("unknown key: s.UI.Motion=%q warn=%q", s.UI.Motion, warn)
	}

	// Retired keymap name warning does not discard settings.
	if err := os.WriteFile(cfgPath, []byte("[ui]\nmotion = \"on\"\n[keymap]\n\"session: preview\" = \"space\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, warn = eng.LoadSettingsChecked()
	if warn != "" || s.UI.Motion != "on" {
		t.Fatalf("warning only: s.UI.Motion=%q warn=%q", s.UI.Motion, warn)
	}

	// Invalid value caught by shared engine rules returns defaults and warns.
	if err := os.WriteFile(cfgPath, []byte("[ui]\nmotion = \"turbo\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, warn = eng.LoadSettingsChecked()
	if s.UI.Motion != "auto" || !strings.Contains(warn, "line 2") || !strings.Contains(warn, "ui.motion") {
		t.Fatalf("invalid value: s.UI.Motion=%q warn=%q", s.UI.Motion, warn)
	}

	// Syntax error keeps exact loader warning wording.
	if err := os.WriteFile(cfgPath, []byte("[ui]\nmotion = \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, warn = eng.LoadSettingsChecked()
	if s.UI.Motion != "auto" || !strings.Contains(warn, "config.toml has an error on line 2, so its settings are not used") {
		t.Fatalf("syntax error: s.UI.Motion=%q warn=%q", s.UI.Motion, warn)
	}
}

func TestCheckConfigUnifiedLayerValidators(t *testing.T) {
	eng, cfgDir := newConfigTestEngine(t)

	cfgTOML := `[secrets]
API_TOKEN = "echo tok"

[profiles.p1.sandbox]
system = "forever"
pull_max = "nope"
copy_max = "bad"
seed_max = "bad"
cpus = -2
keep = [".bashrc"]
caches = ["../escape"]
ssh_keys = ["API_TOKEN"]

[profiles.p1.sandbox.env]
API_TOKEN = "leak"

[lock.sandbox]
system = "forever"
paste = "nope"
package_managers = "wild"

[lock.classifier]
timeout = "999h"
endpoint = "http://example.com/v1"
`
	hostsTOML := `[[host]]
name = "box"
ssh = "box"

[host.sandbox]
package_managers = "wild"
system = "forever"
pull_max = "nope"
paste = "nope"
copy_max = "bad"
seed_max = "bad"
profile = "missing_profile"
keep = [".bashrc"]

[host.classifier]
timeout = "999h"
rate = -5
endpoint = "http://example.com/v1"

[host.lock.sandbox]
system = "forever"
paste = "nope"
package_managers = "wild"

[host.lock.classifier]
judge = "bogus"
timeout = "999h"
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "hosts.toml"), []byte(hostsTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := eng.CheckConfig(context.Background(), CheckConfigRequest{})
	if rep.OK {
		t.Fatalf("expected invalid config, got OK: %+v", rep)
	}

	counts := map[string]int{}
	for _, f := range rep.Findings {
		if f.Severity == "error" {
			counts[f.Code]++
		}
	}
	wantMin := map[string]int{
		"system_invalid":              4, // profile, lock, host, host.lock
		"package_level_invalid":       3, // lock, host, host.lock
		"pull_max_invalid":            2, // profile, host
		"keep_refused":                2, // profile, host
		"cache_path_invalid":          1, // profile
		"ssh_key_kind":                1, // profile
		"classifier_timeout_invalid":  3, // lock, host, host.lock
		"classifier_endpoint_invalid": 2, // lock, host
		"classifier_rate_invalid":     1, // host
		"classifier_judge_invalid":    1, // host.lock
	}
	for code, minN := range wantMin {
		if counts[code] < minN {
			t.Errorf("code %q count = %d, want >= %d\nfindings = %+v", code, counts[code], minN, rep.Findings)
		}
	}
	var hasHostProfileErr, hasProfileEnvSecretErr bool
	for _, f := range rep.Findings {
		if f.Code == "bad_value" && strings.Contains(f.Message, `unknown profile "missing_profile"`) {
			hasHostProfileErr = true
		}
		if f.Code == "bad_value" && strings.Contains(f.Message, `"API_TOKEN" is in [secrets]`) {
			hasProfileEnvSecretErr = true
		}
	}
	if !hasHostProfileErr || !hasProfileEnvSecretErr {
		t.Fatalf("missing host profile (%v) or profile env secret (%v) findings: %+v",
			hasHostProfileErr, hasProfileEnvSecretErr, rep.Findings)
	}
}

func TestCheckConfigRepoSandboxFileValidatesTypesAndValues(t *testing.T) {
	eng, _ := newConfigTestEngine(t)

	writeRepoFile := func(t *testing.T, body string) string {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, sandbox.RepoFileRel())
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	// Wrong type in repo sandbox.toml (sandbox.wall = 123, network.lan = "yes").
	for _, body := range []string{
		"[sandbox]\nwall = 123\n",
		"[network]\nlan = \"yes\"\n",
	} {
		rep := eng.CheckConfig(context.Background(), CheckConfigRequest{WorkDir: writeRepoFile(t, body)})
		if rep.OK {
			t.Fatalf("body %q: expected OK=false", body)
		}
		var sawWrongType bool
		for _, f := range rep.Findings {
			if f.Code == "wrong_type" && f.Line == 2 {
				sawWrongType = true
			}
		}
		if !sawWrongType {
			t.Fatalf("body %q: findings = %+v, want wrong_type on line 2", body, rep.Findings)
		}
	}

	// Invalid enum and rule values in repo sandbox.toml.
	badValues := `[sandbox]
wall = "bogus"
preset = "invalid"

[network]
unknown = "maybe"
allow = ["not a host!!!"]
deny = ["also invalid!!!"]
`
	rep := eng.CheckConfig(context.Background(), CheckConfigRequest{WorkDir: writeRepoFile(t, badValues)})
	if rep.OK {
		t.Fatalf("invalid repo values should fail: %+v", rep)
	}
	codes := map[string]int{}
	for _, f := range rep.Findings {
		codes[f.Code]++
	}
	if codes["bad_value"] < 3 || codes["sandbox_preset_invalid"] != 1 || codes["network_unknown_invalid"] != 1 {
		t.Fatalf("repo value findings = %+v (codes=%v)", rep.Findings, codes)
	}

	// Valid repo sandbox.toml passes cleanly.
	good := `[sandbox]
wall = "gvisor"
preset = "balanced"

[network]
unknown = "deny"
lan = false
allow = ["api.github.com"]
deny = ["evil.example"]
`
	rep = eng.CheckConfig(context.Background(), CheckConfigRequest{WorkDir: writeRepoFile(t, good)})
	if !rep.OK || len(rep.Findings) != 0 {
		t.Fatalf("valid repo sandbox.toml = %+v, want OK with 0 findings", rep)
	}
}

func TestCheckConfigTypedSecretConfigErrors(t *testing.T) {
	eng, cfgDir := newConfigTestEngine(t)
	cfgTOML := `[secrets.BAD_KIND]
run = "echo ok"
kind = "bogus"

[secrets.BAD_KEY]
run = "echo ok"
extra = "nope"

[secrets.BAD_TYPE]
run = 123
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := eng.CheckConfig(context.Background(), CheckConfigRequest{})
	if rep.OK {
		t.Fatalf("expected invalid secrets, got OK")
	}
	got := map[string]string{}
	for _, f := range rep.Findings {
		switch {
		case strings.Contains(f.Message, "BAD_KIND"):
			got["BAD_KIND"] = f.Code
		case strings.Contains(f.Message, "BAD_KEY"):
			got["BAD_KEY"] = f.Code
		case strings.Contains(f.Message, "BAD_TYPE"):
			got["BAD_TYPE"] = f.Code
		}
	}
	if got["BAD_KIND"] != "bad_value" || got["BAD_KEY"] != "unknown_key" || got["BAD_TYPE"] != "wrong_type" {
		t.Fatalf("secret finding codes = %v, want BAD_KIND=bad_value BAD_KEY=unknown_key BAD_TYPE=wrong_type\nfindings=%+v", got, rep.Findings)
	}
}
