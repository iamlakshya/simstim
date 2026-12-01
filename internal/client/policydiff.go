package client

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
)

// SessionPolicyDiff describes how a running sandbox's config layers differ from
// the current laptop files (for `policy apply` preview and `show`).
type SessionPolicyDiff struct {
	Host          string   `json:"host"`
	SessionID     string   `json:"session_id"`
	Session       string   `json:"session"`
	ChangedLayers []string `json:"changed_layers,omitempty"`
	LiveChanges   []string `json:"live_changes,omitempty"`
	NextStart     []string `json:"next_start,omitempty"`
	MergeError    string   `json:"merge_error,omitempty"`
}

// DiffSessionLayers compares current laptop config layers against the live
// layers reported by a running sandbox's policy snapshot.
func DiffSessionLayers(hostName string, sess Session, localLayers, liveLayers []api.Layer) SessionPolicyDiff {
	diff := SessionPolicyDiff{
		Host:      hostName,
		SessionID: sess.ID,
		Session:   sess.Name,
	}
	diff.ChangedLayers = changedConfigLayerLabels(localLayers, liveLayers)
	nextLayers := localLayers
	if len(liveLayers) > 0 {
		nextLayers = grant.ReplaceConfigLayers(liveLayers, localLayers, nil)
	}
	localPol, lerr := grant.Merge(nextLayers, grant.MergeOptions{})
	if lerr != nil {
		diff.MergeError = lerr.Error()
		return diff
	}
	livePol, rerr := grant.Merge(liveLayers, grant.MergeOptions{})
	if rerr != nil {
		diff.MergeError = rerr.Error()
		return diff
	}
	diff.LiveChanges = diffLivePolicyFields(livePol, localPol)
	runningWall := ""
	if sess.Wall != nil {
		runningWall = sess.Wall.Level
	}
	diff.NextStart = diffNextStartPolicyFields(livePol, localPol, runningWall)
	return diff
}

func changedConfigLayerLabels(localLayers, liveLayers []api.Layer) []string {
	index := func(list []api.Layer) map[string]string {
		m := map[string]string{}
		for _, l := range list {
			if !grant.IsConfigLayer(l.Kind) {
				continue
			}
			label := grant.LayerLabel(l.Kind, l.Name)
			cp := l
			cp.Rules = grant.NormalizeLayerRules(l)
			if cp.Network != nil {
				nw := *cp.Network
				nw.Allow, nw.Deny, nw.Push = nil, nil, nil
				cp.Network = &nw
			}
			b, _ := json.Marshal(cp)
			m[label] = string(b)
		}
		return m
	}
	lm := index(localLayers)
	rm := index(liveLayers)
	seen := map[string]bool{}
	var changed []string
	for k, v := range lm {
		if rm[k] != v {
			changed = append(changed, k)
			seen[k] = true
		}
	}
	for k := range rm {
		if !seen[k] {
			if _, ok := lm[k]; !ok {
				changed = append(changed, k)
			}
		}
	}
	sort.Strings(changed)
	return changed
}

func diffLivePolicyFields(oldPol, newPol *api.Policy) []string {
	var out []string
	if oldPol.Sandbox.Preset != newPol.Sandbox.Preset {
		out = append(out, fmt.Sprintf("sandbox.preset: %s -> %s", oldPol.Sandbox.Preset, newPol.Sandbox.Preset))
	}
	if oldPol.Network.Unknown != newPol.Network.Unknown {
		out = append(out, fmt.Sprintf("network.unknown: %s -> %s", oldPol.Network.Unknown, newPol.Network.Unknown))
	}
	if boolPtrStr(oldPol.Network.LAN) != boolPtrStr(newPol.Network.LAN) {
		out = append(out, fmt.Sprintf("network.lan: %s -> %s", boolPtrStr(oldPol.Network.LAN), boolPtrStr(newPol.Network.LAN)))
	}
	if oldPol.Network.UploadBudget != newPol.Network.UploadBudget {
		out = append(out, fmt.Sprintf("network.upload_budget: %s -> %s", oldPol.Network.UploadBudget, newPol.Network.UploadBudget))
	}
	if oldPol.Network.MinReleaseAge != newPol.Network.MinReleaseAge {
		out = append(out, fmt.Sprintf("network.min_release_age: %s -> %s", oldPol.Network.MinReleaseAge, newPol.Network.MinReleaseAge))
	}
	out = append(out, diffStringSet("network.allow", oldPol.Network.Allow, newPol.Network.Allow)...)
	out = append(out, diffStringSet("network.deny", oldPol.Network.Deny, newPol.Network.Deny)...)
	out = append(out, diffStringSet("network.push", oldPol.Network.Push, newPol.Network.Push)...)
	return out
}

func diffNextStartPolicyFields(oldPol, newPol *api.Policy, runningWall string) []string {
	changes := grant.DiffNextStartChanges(oldPol, newPol, grant.RunningWallState{
		Wall: runningWall,
	})
	if len(changes) == 0 {
		return nil
	}
	out := make([]string, 0, len(changes))
	for _, ch := range changes {
		switch {
		case ch.NewValue == "":
			out = append(out, ch.Field+" (at the next start)")
		case ch.Field == "sandbox.wall" || ch.Field == "sandbox.decoys":
			out = append(out, fmt.Sprintf("%s: %s -> %s (at the next start)", ch.Field, ch.OldValue, ch.NewValue))
		default:
			out = append(out, fmt.Sprintf("%s: %s (at the next start)", ch.Field, ch.NewValue))
		}
	}
	return out
}

func boolPtrStr(b *bool) string {
	if b == nil {
		return "default"
	}
	if *b {
		return "true"
	}
	return "false"
}

func diffStringSet(label string, oldList, newList []string) []string {
	var out []string
	for _, x := range newList {
		if !slices.Contains(oldList, x) {
			out = append(out, "+"+label+" "+x)
		}
	}
	for _, x := range oldList {
		if !slices.Contains(newList, x) {
			out = append(out, "-"+label+" "+x)
		}
	}
	return out
}
