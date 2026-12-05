package engine

import (
	"context"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestIdleKeepMemoryPropagationThroughEngine(t *testing.T) {
	f := false
	tr := true

	// 1. PrepareStartResources copies IdleKeepMemory from Settings.Sandbox, and ApplySizing forwards it to NewArgs.
	e := New(Deps{})
	var settings client.Settings
	settings.Sandbox.IdleKeepMemory = &f
	res, err := e.PrepareStartResources(context.Background(), client.Host{Name: "box"}, settings, StartResourceOptions{}, nil)
	if err != nil {
		t.Fatalf("PrepareStartResources: %v", err)
	}
	defer res.Cleanup()
	if res.IdleKeepMemory == nil || *res.IdleKeepMemory {
		t.Fatalf("res.IdleKeepMemory = %v, want false", res.IdleKeepMemory)
	}
	var args client.NewArgs
	res.ApplySizing(&args)
	if args.IdleKeepMemory == nil || *args.IdleKeepMemory {
		t.Fatalf("args.IdleKeepMemory after ApplySizing = %v, want false", args.IdleKeepMemory)
	}

	// 2. applyMergedSandboxLimits overrides res.IdleKeepMemory from policy layer.
	if err := applyMergedSandboxLimits(res, api.LayerSandbox{IdleKeepMemory: &tr}); err != nil {
		t.Fatalf("applyMergedSandboxLimits: %v", err)
	}
	if res.IdleKeepMemory == nil || !*res.IdleKeepMemory {
		t.Fatalf("res.IdleKeepMemory after merged sandbox limits = %v, want true", res.IdleKeepMemory)
	}

	// 3. applyMergedPolicySandbox fills NewArgs.IdleKeepMemory when unset without clobbering an explicit value.
	var emptyArgs client.NewArgs
	applyMergedPolicySandbox(&emptyArgs, api.LayerSandbox{IdleKeepMemory: &f})
	if emptyArgs.IdleKeepMemory == nil || *emptyArgs.IdleKeepMemory {
		t.Fatalf("emptyArgs.IdleKeepMemory = %v, want false", emptyArgs.IdleKeepMemory)
	}
	applyMergedPolicySandbox(&emptyArgs, api.LayerSandbox{IdleKeepMemory: &tr})
	if emptyArgs.IdleKeepMemory == nil || *emptyArgs.IdleKeepMemory {
		t.Fatalf("applyMergedPolicySandbox overwrote explicit IdleKeepMemory: got %v, want false", *emptyArgs.IdleKeepMemory)
	}
}
