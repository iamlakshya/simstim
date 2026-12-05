package grant

import (
	"slices"
	"sort"
	"strconv"

	"github.com/iamlakshya/simstim/internal/api"
)

// LivePolicyChange describes one merged policy field that applies live to a
// running sandbox via egress.toml (without waiting for the next start).
// For scalar fields Action is "" and OldValue/NewValue hold the formatted
// values. For set/map entries Action is "+" or "-" and Item holds the entry.
type LivePolicyChange struct {
	Field    string
	Action   string
	Item     string
	OldValue string
	NewValue string
}

// DiffLivePolicyChanges returns the ordered list of live egress-visible policy
// fields that differ between oldPol and newPol, sharing the effective egress
// projection used by BuildEgressTOML.
func DiffLivePolicyChanges(oldPol, newPol *api.Policy) []LivePolicyChange {
	if oldPol == nil || newPol == nil {
		return nil
	}
	oldDoc := buildEgressDoc(oldPol, "", "")
	newDoc := buildEgressDoc(newPol, "", "")
	var out []LivePolicyChange
	out = appendLiveScalar(out, "sandbox.preset", oldDoc.Sandbox.Preset, newDoc.Sandbox.Preset)
	out = appendLiveNetworkChanges(out, oldDoc.Network, newDoc.Network)
	out = appendLiveClassifierChanges(out, egressClassifierOrZero(oldDoc.Classifier), egressClassifierOrZero(newDoc.Classifier))
	out = appendLiveSetDiff(out, "lock.network.deny", egressLockNetworkDeny(oldDoc.Lock), egressLockNetworkDeny(newDoc.Lock))
	return out
}

func appendLiveNetworkChanges(out []LivePolicyChange, oldN, newN egressTOMLNetwork) []LivePolicyChange {
	out = appendLiveScalar(out, "network.unknown", oldN.Unknown, newN.Unknown)
	out = appendLiveScalar(out, "network.lan", formatBoolPtr(oldN.LAN), formatBoolPtr(newN.LAN))
	out = appendLiveScalar(out, "network.hold", oldN.Hold, newN.Hold)
	out = appendLiveScalar(out, "network.ask_open", oldN.AskOpen, newN.AskOpen)
	out = appendLiveScalar(out, "network.upload_budget", oldN.UploadBudget, newN.UploadBudget)
	out = appendLiveScalar(out, "network.min_release_age", oldN.MinReleaseAge, newN.MinReleaseAge)
	out = appendLiveScalar(out, "network.model_budget", formatModelBudget(oldN.ModelBudget), formatModelBudget(newN.ModelBudget))
	out = appendLiveSetDiff(out, "network.allow", oldN.Allow, newN.Allow)
	out = appendLiveSetDiff(out, "network.deny", oldN.Deny, newN.Deny)
	out = appendLiveSetDiff(out, "network.push", oldN.Push, newN.Push)
	out = appendLiveModelToolsDiff(out, oldN.ModelTools, newN.ModelTools)
	return out
}

func appendLiveClassifierChanges(out []LivePolicyChange, oldC, newC egressTOMLClassifier) []LivePolicyChange {
	out = appendLiveScalar(out, "classifier.judge", oldC.Judge, newC.Judge)
	out = appendLiveScalar(out, "classifier.endpoint", oldC.Endpoint, newC.Endpoint)
	out = appendLiveScalar(out, "classifier.model", oldC.Model, newC.Model)
	out = appendLiveScalar(out, "classifier.key", oldC.Key, newC.Key)
	out = appendLiveScalar(out, "classifier.command", oldC.Command, newC.Command)
	out = appendLiveScalar(out, "classifier.unsure", oldC.Unsure, newC.Unsure)
	out = appendLiveScalar(out, "classifier.max_scope", oldC.MaxScope, newC.MaxScope)
	out = appendLiveScalar(out, "classifier.timeout", oldC.Timeout, newC.Timeout)
	out = appendLiveScalar(out, "classifier.rate", formatClassifierRate(oldC.Rate), formatClassifierRate(newC.Rate))
	out = appendLiveScalar(out, "classifier.rdap", formatBoolPtr(oldC.RDAP), formatBoolPtr(newC.RDAP))
	out = appendLiveScalar(out, "classifier.popularity", oldC.Popularity, newC.Popularity)
	return out
}

func appendLiveScalar(out []LivePolicyChange, field, oldVal, newVal string) []LivePolicyChange {
	if oldVal == newVal {
		return out
	}
	return append(out, LivePolicyChange{Field: field, OldValue: oldVal, NewValue: newVal})
}

func appendLiveSetDiff(out []LivePolicyChange, field string, oldList, newList []string) []LivePolicyChange {
	oldSet := stringSet(oldList)
	newSet := stringSet(newList)
	seenNew := make(map[string]struct{}, len(newList))
	for _, x := range newList {
		if _, inOld := oldSet[x]; inOld {
			continue
		}
		if _, dup := seenNew[x]; dup {
			continue
		}
		seenNew[x] = struct{}{}
		out = append(out, LivePolicyChange{Field: field, Action: "+", Item: x})
	}
	seenOld := make(map[string]struct{}, len(oldList))
	for _, x := range oldList {
		if _, inNew := newSet[x]; inNew {
			continue
		}
		if _, dup := seenOld[x]; dup {
			continue
		}
		seenOld[x] = struct{}{}
		out = append(out, LivePolicyChange{Field: field, Action: "-", Item: x})
	}
	return out
}

func appendLiveModelToolsDiff(out []LivePolicyChange, oldMap, newMap map[string][]string) []LivePolicyChange {
	hostSet := make(map[string]struct{}, len(oldMap)+len(newMap))
	for h := range oldMap {
		hostSet[h] = struct{}{}
	}
	for h := range newMap {
		hostSet[h] = struct{}{}
	}
	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		oldTools := slices.Clone(oldMap[h])
		newTools := slices.Clone(newMap[h])
		sort.Strings(oldTools)
		sort.Strings(newTools)
		oldSet := stringSet(oldTools)
		newSet := stringSet(newTools)
		for _, tool := range newTools {
			if _, ok := oldSet[tool]; !ok {
				out = append(out, LivePolicyChange{Field: "network.model_tools", Action: "+", Item: h + ":" + tool})
			}
		}
		for _, tool := range oldTools {
			if _, ok := newSet[tool]; !ok {
				out = append(out, LivePolicyChange{Field: "network.model_tools", Action: "-", Item: h + ":" + tool})
			}
		}
	}
	return out
}

func stringSet(list []string) map[string]struct{} {
	set := make(map[string]struct{}, len(list))
	for _, x := range list {
		set[x] = struct{}{}
	}
	return set
}

func formatBoolPtr(b *bool) string {
	if b == nil {
		return "default"
	}
	if *b {
		return "true"
	}
	return "false"
}

func formatModelBudget(n int64) string {
	if n <= 0 {
		return "0"
	}
	return strconv.FormatInt(n, 10)
}

func formatClassifierRate(r int) string {
	if r <= 0 {
		return "default"
	}
	return strconv.Itoa(r)
}
