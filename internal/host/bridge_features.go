package host

import (
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
)

// bridgeExtraFeatures are bridge capabilities not tied to one specific
// api.BridgeOps() entry (attach replay, paste uploads, hooks, worktrees,
// tracing, secrets, mkdir, setup trust, memory snapshots, pull bundles,
// SSH keys and continue). Operation features are derived directly from
// api.BridgeOps() in buildBridgeFeatures.
var bridgeExtraFeatures = []string{
	"attach.replay",
	"upload",
	"put",
	"hooks",
	"worktree",
	"trace",
	"secrets",
	"mkdir",
	"setup.trust",
	api.FeatureKeepMemory,
	api.FeaturePullBundle,
	api.FeatureSSHKey,
	api.FeatureContinue,
}

func buildBridgeFeatures() []string {
	seen := make(map[string]bool, len(bridgeExtraFeatures)+32)
	out := make([]string, 0, len(bridgeExtraFeatures)+32)
	add := func(f string) {
		if f == "" || seen[f] {
			return
		}
		seen[f] = true
		out = append(out, f)
	}
	for _, f := range bridgeExtraFeatures {
		add(f)
	}
	for _, spec := range api.BridgeOps() {
		add(spec.Feature)
	}
	return out
}

// Features lists the capabilities this host helper advertises in its hello
// frame. Built explicitly in one place from bridgeExtraFeatures and
// api.BridgeOps() without package init() mutations.
var Features = buildBridgeFeatures()

// BridgeFeatures returns a fresh copy of Features so callers cannot mutate
// the package-level advertisement slice.
func BridgeFeatures() []string {
	return slices.Clone(Features)
}
