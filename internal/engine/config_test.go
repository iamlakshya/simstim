package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/client"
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
