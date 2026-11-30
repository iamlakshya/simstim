package grant

import (
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
)

func boolPtr(v bool) *bool { return &v }

func TestMergeLayersDecoysDecision0045(t *testing.T) {
	t.Run("default enabled when unset across layers", func(t *testing.T) {
		pol, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Preset: "balanced"}},
		}, MergeOptions{})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Decoys == nil || !*pol.Sandbox.Decoys {
			t.Fatalf("Sandbox.Decoys = %v, want true by default", pol.Sandbox.Decoys)
		}
	})

	t.Run("no lock: earlier false cannot be revived by later true", func(t *testing.T) {
		pol, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Decoys: boolPtr(false)}},
			{Kind: api.LayerHost, Name: "my-vps", Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}},
			{Kind: api.LayerProfile, Name: "dev", Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}},
			{Kind: api.LayerSession, Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}},
		}, MergeOptions{})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Decoys == nil || *pol.Sandbox.Decoys {
			t.Fatalf("Sandbox.Decoys = %v, want false (later true must not revive earlier false)", pol.Sandbox.Decoys)
		}
	})

	t.Run("no lock: earlier true then later false disables decoys", func(t *testing.T) {
		pol, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}},
			{Kind: api.LayerProfile, Name: "quiet", Sandbox: &api.LayerSandbox{Decoys: boolPtr(false)}},
		}, MergeOptions{})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Decoys == nil || *pol.Sandbox.Decoys {
			t.Fatalf("Sandbox.Decoys = %v, want false", pol.Sandbox.Decoys)
		}
		if got := pol.ValueSources["sandbox.decoys"]; got != "profile:quiet" {
			t.Fatalf("ValueSources[sandbox.decoys] = %q, want profile:quiet", got)
		}
	})

	t.Run("lock true refuses false in any layer with policy_locked", func(t *testing.T) {
		_, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}}},
			{Kind: api.LayerSession, Sandbox: &api.LayerSandbox{Decoys: boolPtr(false)}},
		}, MergeOptions{})
		ple, ok := IsPolicyLocked(err)
		if !ok {
			t.Fatalf("err = %v, want PolicyLockedError", err)
		}
		if ple.Key != "sandbox.decoys" || ple.Value != "true" {
			t.Fatalf("ple = %+v, want Key=sandbox.decoys Value=true", ple)
		}
	})

	t.Run("lock true allows unset and explicit true", func(t *testing.T) {
		pol, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}}},
			{Kind: api.LayerHost, Name: "my-vps", Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}},
		}, MergeOptions{})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Decoys == nil || !*pol.Sandbox.Decoys {
			t.Fatalf("Sandbox.Decoys = %v, want true", pol.Sandbox.Decoys)
		}
		if got := pol.LockedKeys["sandbox.decoys"]; got != "all" {
			t.Fatalf("LockedKeys[sandbox.decoys] = %q, want all", got)
		}
	})

	t.Run("lock false refuses true in any layer with policy_locked", func(t *testing.T) {
		_, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Sandbox: &api.LayerSandbox{Decoys: boolPtr(false)}}},
			{Kind: api.LayerProfile, Name: "work", Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}},
		}, MergeOptions{})
		if _, ok := IsPolicyLocked(err); !ok {
			t.Fatalf("err = %v, want PolicyLockedError", err)
		}
	})

	t.Run("lock false disables decoys even when unset elsewhere", func(t *testing.T) {
		pol, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Sandbox: &api.LayerSandbox{Decoys: boolPtr(false)}}},
		}, MergeOptions{})
		if err != nil {
			t.Fatalf("Merge: %v", err)
		}
		if pol.Sandbox.Decoys == nil || *pol.Sandbox.Decoys {
			t.Fatalf("Sandbox.Decoys = %v, want false", pol.Sandbox.Decoys)
		}
	})

	t.Run("conflicting host lock against global lock refuses with policy_locked", func(t *testing.T) {
		_, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Lock: &api.Lock{Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}}},
			{Kind: api.LayerHost, Name: "my-vps", Lock: &api.Lock{Sandbox: &api.LayerSandbox{Decoys: boolPtr(false)}}},
		}, MergeOptions{})
		if _, ok := IsPolicyLocked(err); !ok {
			t.Fatalf("err = %v, want PolicyLockedError", err)
		}
	})

	t.Run("host lock checked before earlier global layer value", func(t *testing.T) {
		_, err := Merge([]api.Layer{
			{Kind: api.LayerAll, Sandbox: &api.LayerSandbox{Decoys: boolPtr(false)}},
			{Kind: api.LayerHost, Name: "my-vps", Lock: &api.Lock{Sandbox: &api.LayerSandbox{Decoys: boolPtr(true)}}},
		}, MergeOptions{})
		if _, ok := IsPolicyLocked(err); !ok {
			t.Fatalf("err = %v, want PolicyLockedError", err)
		}
	})
}
