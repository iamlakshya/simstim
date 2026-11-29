package client

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func TestClassifierConfigLayersAndValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	cfgDir := filepath.Join(dir, brand.Name)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	tomlText := `
[sandbox]
preset = "locked"

[network]
unknown = "classify"

[classifier]
judge = "model"
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5:7b"
unsure = "ask"
max_scope = "once"
timeout = "5s"
rate = 20
rdap = false

[profiles.strict.classifier]
unsure = "deny"
max_scope = "session"

[repos."github.com/acme/*".network]
unknown = "classify"

[repos."github.com/acme/*".classifier]
judge = "model"
key = "ORG_JUDGE_KEY"
unsure = "ask"

[repos."github.com/acme/app".network]
unknown = "classify"

[repos."github.com/acme/app".classifier]
judge = "model"
key = "REPO_JUDGE_KEY"
`
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(tomlText), 0o600); err != nil {
		t.Fatalf("write config.toml: %v", err)
	}

	s, warn := LoadSettingsChecked()
	if warn != "" {
		t.Fatalf("LoadSettingsChecked warning: %s", warn)
	}
	if s.Network.Unknown != "classify" || s.Classifier.Judge != "model" || s.Classifier.Model != "qwen2.5:7b" {
		t.Fatalf("unexpected settings: unknown=%q cls=%+v", s.Network.Unknown, s.Classifier)
	}

	// Exact + wildcard repo matching works for canonical, SSH and HTTPS git clone origins.
	for _, origin := range []string{
		"github.com/acme/app",
		"git@github.com:acme/app.git",
		"https://github.com/acme/app.git",
	} {
		effUnknown, effCls := ResolveEffectiveClassifier(s, "", origin)
		if effUnknown != "classify" || effCls.Judge != "model" || effCls.Key != "REPO_JUDGE_KEY" || effCls.Unsure != "ask" || effCls.Model != "qwen2.5:7b" {
			t.Fatalf("exact+wildcard ResolveEffectiveClassifier(%q) = %q %+v", origin, effUnknown, effCls)
		}
	}
	for _, origin := range []string{
		"git@github.com:acme/other.git",
		"https://github.com/acme/other.git",
	} {
		effUnknown, effCls := ResolveEffectiveClassifier(s, "", origin)
		if effUnknown != "classify" || effCls.Judge != "model" || effCls.Key != "ORG_JUDGE_KEY" || effCls.Unsure != "ask" || effCls.Model != "qwen2.5:7b" {
			t.Fatalf("wildcard ResolveEffectiveClassifier(%q) = %q %+v", origin, effUnknown, effCls)
		}
	}

	resolved, err := applyPolicyLayers(NewArgs{Wall: "process", Profile: "strict"}, s)
	if err != nil {
		t.Fatalf("applyPolicyLayers: %v", err)
	}
	if resolved.NetworkUnknown != "classify" || resolved.Classifier == nil {
		t.Fatalf("expected resolved classifier config, got %+v", resolved)
	}
	if resolved.Classifier.Unsure != "deny" || resolved.Classifier.MaxScope != "session" || resolved.Classifier.Model != "qwen2.5:7b" {
		t.Fatalf("profile classifier merge failed: %+v", resolved.Classifier)
	}

	// Non-loopback http:// endpoint must be rejected.
	if _, err := CheckClassifierConfig(api.ClassifierConfig{
		Judge:    "model",
		Endpoint: "http://api.openai.com/v1",
		Model:    "gpt-4o-mini",
	}, true); err == nil {
		t.Fatal("expected error for non-loopback http:// classifier.endpoint")
	} else {
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "classifier_invalid" {
			t.Fatalf("unexpected error type: %v", err)
		}
	}
}
