package grant

import (
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

func TestLockedWallPreservedAgainstFloorAndRepoFile(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("lock-only microvm wall is not weakened by lower host floor", func(t *testing.T) {
		pol, err := Merge([]api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{Sandbox: &api.LayerSandbox{Wall: "microvm"}},
			},
		}, MergeOptions{Floor: "process", Now: now})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Wall != "microvm" {
			t.Fatalf("Sandbox.Wall = %q, want microvm", pol.Sandbox.Wall)
		}
		if got := pol.ValueSources["sandbox.wall"]; got != "lock:all" {
			t.Fatalf("ValueSources[sandbox.wall] = %q, want lock:all", got)
		}
	})

	t.Run("repo_file cannot override locked sandbox.wall", func(t *testing.T) {
		pol, err := Merge([]api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{Sandbox: &api.LayerSandbox{Wall: "gvisor"}},
			},
			{
				Kind:    api.LayerRepoFile,
				Name:    "." + brand.Name + "/sandbox.toml",
				Sandbox: &api.LayerSandbox{Wall: "microvm"},
			},
		}, MergeOptions{Floor: "process", Now: now})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Wall != "gvisor" {
			t.Fatalf("Sandbox.Wall = %q, want gvisor (locked)", pol.Sandbox.Wall)
		}
		if got := pol.ValueSources["sandbox.wall"]; got != "lock:all" {
			t.Fatalf("ValueSources[sandbox.wall] = %q, want lock:all", got)
		}
	})

	t.Run("host floor stronger than locked wall returns policy_locked", func(t *testing.T) {
		_, err := Merge([]api.Layer{
			{
				Kind: api.LayerAll,
				Lock: &api.Lock{Sandbox: &api.LayerSandbox{Wall: "process"}},
			},
		}, MergeOptions{Floor: "microvm", Now: now})
		ple, ok := IsPolicyLocked(err)
		if !ok {
			t.Fatalf("Merge err = %v, want *PolicyLockedError", err)
		}
		if ple.Key != "sandbox.wall" || ple.Value != "process" || ple.Attempt != "microvm" {
			t.Fatalf("PolicyLockedError = %+v, want sandbox.wall process vs microvm", ple)
		}
	})
}

func TestAllClassifierLocksEnforced(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	locked := &api.LayerClassifier{
		Judge:      "model",
		Endpoint:   "http://127.0.0.1:11434/v1",
		Model:      "qwen2.5:3b",
		Key:        "JUDGE_API_KEY",
		Command:    "/usr/local/bin/judge",
		Unsure:     "deny",
		MaxScope:   "once",
		Timeout:    "6s",
		Rate:       intP(12),
		RDAP:       boolP(true),
		Popularity: "off",
	}

	// 1. Lock-only layer applies all 11 classifier fields and records every LockedKey.
	pol, err := Merge([]api.Layer{
		{Kind: api.LayerAll, Lock: &api.Lock{Classifier: locked}},
	}, MergeOptions{Now: now})
	if err != nil {
		t.Fatalf("Merge lock-only classifier: %v", err)
	}
	if pol.Classifier.Judge != locked.Judge ||
		pol.Classifier.Endpoint != locked.Endpoint ||
		pol.Classifier.Model != locked.Model ||
		pol.Classifier.Key != locked.Key ||
		pol.Classifier.Command != locked.Command ||
		pol.Classifier.Unsure != locked.Unsure ||
		pol.Classifier.MaxScope != locked.MaxScope ||
		pol.Classifier.Timeout != locked.Timeout ||
		pol.Classifier.Rate == nil || *pol.Classifier.Rate != 12 ||
		pol.Classifier.RDAP == nil || !*pol.Classifier.RDAP ||
		pol.Classifier.Popularity != locked.Popularity {
		t.Fatalf("locked classifier values not applied: %+v", pol.Classifier)
	}
	allKeys := []string{
		"classifier.judge", "classifier.endpoint", "classifier.model",
		"classifier.key", "classifier.command", "classifier.unsure",
		"classifier.max_scope", "classifier.timeout", "classifier.rate",
		"classifier.rdap", "classifier.popularity",
	}
	for _, k := range allKeys {
		if pol.LockedKeys[k] != "all" {
			t.Errorf("LockedKeys[%q] = %q, want all", k, pol.LockedKeys[k])
		}
		if pol.ValueSources[k] != "lock:all" {
			t.Errorf("ValueSources[%q] = %q, want lock:all", k, pol.ValueSources[k])
		}
	}

	// 2. Every single classifier field refuses a conflicting narrower override.
	overrides := []struct {
		key string
		cl  *api.LayerClassifier
	}{
		{"classifier.judge", &api.LayerClassifier{Judge: "off"}},
		{"classifier.endpoint", &api.LayerClassifier{Endpoint: "https://evil.example/v1"}},
		{"classifier.model", &api.LayerClassifier{Model: "evil-model"}},
		{"classifier.key", &api.LayerClassifier{Key: "OTHER_KEY"}},
		{"classifier.command", &api.LayerClassifier{Command: "/tmp/evil-judge"}},
		{"classifier.unsure", &api.LayerClassifier{Unsure: "allow"}},
		{"classifier.max_scope", &api.LayerClassifier{MaxScope: "session"}},
		{"classifier.timeout", &api.LayerClassifier{Timeout: "30s"}},
		{"classifier.rate", &api.LayerClassifier{Rate: intP(99)}},
		{"classifier.rdap", &api.LayerClassifier{RDAP: boolP(false)}},
		{"classifier.popularity", &api.LayerClassifier{Popularity: "on"}},
	}
	for _, tc := range overrides {
		t.Run("session override "+tc.key, func(t *testing.T) {
			_, err := Merge([]api.Layer{
				{Kind: api.LayerAll, Lock: &api.Lock{Classifier: locked}},
				{Kind: api.LayerSession, Classifier: tc.cl},
			}, MergeOptions{Now: now})
			ple, ok := IsPolicyLocked(err)
			if !ok {
				t.Fatalf("override %s err = %v, want *PolicyLockedError", tc.key, err)
			}
			if ple.Key != tc.key || ple.LockLayer != "all" {
				t.Fatalf("override %s PolicyLockedError = %+v", tc.key, ple)
			}
		})
		t.Run("conflicting host lock "+tc.key, func(t *testing.T) {
			_, err := Merge([]api.Layer{
				{Kind: api.LayerAll, Lock: &api.Lock{Classifier: locked}},
				{Kind: api.LayerHost, Name: "box", Lock: &api.Lock{Classifier: tc.cl}},
			}, MergeOptions{Now: now})
			ple, ok := IsPolicyLocked(err)
			if !ok || ple.Key != tc.key {
				t.Fatalf("conflicting host lock %s err = %v, want *PolicyLockedError(%s)", tc.key, err, tc.key)
			}
		})
	}
}
