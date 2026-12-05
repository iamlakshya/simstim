package host

import (
	"slices"
	"sync"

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

var (
	bridgeFeaturesMu sync.RWMutex
	bridgeFeatures   = buildBridgeFeatures()
)

// BridgeFeatures returns a fresh copy of the capabilities this host helper
// advertises in its hello frame.
func BridgeFeatures() []string {
	bridgeFeaturesMu.RLock()
	defer bridgeFeaturesMu.RUnlock()
	return slices.Clone(bridgeFeatures)
}

// SetBridgeFeaturesForTest replaces the advertised bridge feature list for
// tests and returns a cleanup function that restores the previous list.
func SetBridgeFeaturesForTest(features []string) func() {
	bridgeFeaturesMu.Lock()
	old := bridgeFeatures
	bridgeFeatures = slices.Clone(features)
	bridgeFeaturesMu.Unlock()
	return func() {
		bridgeFeaturesMu.Lock()
		bridgeFeatures = old
		bridgeFeaturesMu.Unlock()
	}
}
