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
		effUnknown, effCls, err := ResolveEffectiveClassifierForHost(s, nil, "", origin, nil)
		if err != nil {
			t.Fatalf("ResolveEffectiveClassifierForHost(%q): %v", origin, err)
		}
		if effUnknown != "classify" || effCls.Judge != "model" || effCls.Key != "REPO_JUDGE_KEY" || effCls.Unsure != "ask" || effCls.Model != "qwen2.5:7b" {
			t.Fatalf("exact+wildcard ResolveEffectiveClassifierForHost(%q) = %q %+v", origin, effUnknown, effCls)
		}
	}
	for _, origin := range []string{
		"git@github.com:acme/other.git",
		"https://github.com/acme/other.git",
	} {
		effUnknown, effCls, err := ResolveEffectiveClassifierForHost(s, nil, "", origin, nil)
		if err != nil {
			t.Fatalf("ResolveEffectiveClassifierForHost(%q): %v", origin, err)
		}
		if effUnknown != "classify" || effCls.Judge != "model" || effCls.Key != "ORG_JUDGE_KEY" || effCls.Unsure != "ask" || effCls.Model != "qwen2.5:7b" {
			t.Fatalf("wildcard ResolveEffectiveClassifierForHost(%q) = %q %+v", origin, effUnknown, effCls)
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

func TestResolveEffectiveClassifierForHostRespectsHostLocksAndSetOverrides(t *testing.T) {
	// 1. Host override turns off classify or swaps the judge key.
	base := Settings{
		Classifier: ClassifierSettings{
			Judge:    "model",
			Endpoint: "http://127.0.0.1:11434/v1",
			Model:    "qwen2.5:7b",
			Key:      "GLOBAL_KEY",
		},
	}
	base.Network.Unknown = "classify"

	hostDeny := &Host{
		Name:    "strict-box",
		Network: &PolicyNetwork{Unknown: "deny"},
	}
	unknown, cls, err := ResolveEffectiveClassifierForHost(base, hostDeny, "", "", nil)
	if err != nil {
		t.Fatalf("ResolveEffectiveClassifierForHost(hostDeny): %v", err)
	}
	if unknown != "deny" {
		t.Fatalf("unknown = %q, want deny from [host.network]", unknown)
	}

	hostOverride := &Host{
		Name:       "gpu-box",
		Classifier: &ClassifierSettings{Key: "HOST_KEY"},
	}
	unknown, cls, err = ResolveEffectiveClassifierForHost(base, hostOverride, "", "", nil)
	if err != nil {
		t.Fatalf("ResolveEffectiveClassifierForHost(hostOverride): %v", err)
	}
	if unknown != "classify" || cls.Key != "HOST_KEY" {
		t.Fatalf("hostOverride = (%q, %+v), want (classify, Key=HOST_KEY)", unknown, cls)
	}

	// 2. --set overrides apply on top of host/config.
	unknown, cls, err = ResolveEffectiveClassifierForHost(base, hostOverride, "", "", []string{"classifier.key=CLI_KEY", "network.unknown=ask"})
	if err != nil {
		t.Fatalf("ResolveEffectiveClassifierForHost(sets): %v", err)
	}
	if unknown != "ask" || cls.Key != "CLI_KEY" {
		t.Fatalf("sets = (%q, %+v), want (ask, Key=CLI_KEY)", unknown, cls)
	}

	// 3. [lock] and [host.lock] enforce locked classifier and unknown settings.
	locked := Settings{
		Lock: &LockSettings{
			Network:    &LockNetworkSettings{Unknown: "deny"},
			Classifier: &ClassifierSettings{Judge: "none"},
		},
	}
	unknown, cls, err = ResolveEffectiveClassifierForHost(locked, nil, "", "", nil)
	if err != nil {
		t.Fatalf("ResolveEffectiveClassifierForHost(locked): %v", err)
	}
	if unknown != "deny" || cls.Judge != "none" {
		t.Fatalf("locked = (%q, %+v), want (deny, Judge=none)", unknown, cls)
	}
	_, _, err = ResolveEffectiveClassifierForHost(locked, nil, "", "", []string{"network.unknown=classify"})
	var ue *UserError
	if !errors.As(err, &ue) || ue.Code != "policy_locked" {
		t.Fatalf("conflicting --set against [lock] = %v, want policy_locked", err)
	}

	// 4. normalizeNetworkPush canonicalises and deduplicates repo path case.
	gotPush, err := normalizeNetworkPush([]string{"github.com/Acme/App", "https://GITHUB.COM/acme/app.git", "github.com/Acme/Other"})
	if err != nil {
		t.Fatalf("normalizeNetworkPush: %v", err)
	}
	if len(gotPush) != 2 || gotPush[0] != "github.com/acme/app" || gotPush[1] != "github.com/acme/other" {
		t.Fatalf("normalizeNetworkPush = %v, want 2 canonical lowercase deduplicated entries", gotPush)
	}
}
