package engine

import (
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func applyMergedPolicyToNewArgs(a *client.NewArgs, lp *preparedLayers) {
	if a == nil || lp == nil {
		return
	}
	a.Layers = lp.layers
	a.RepoSections = lp.repoSections
	if lp.profile != "" {
		a.Profile = lp.profile
	}
	setIfEmpty(&a.Repo, lp.repoOrigin)
	pol := lp.policy
	if pol == nil {
		return
	}
	applyMergedPolicyNetwork(a, pol.Network)
	applyMergedPolicySandbox(a, pol.Sandbox)
	applyMergedPolicyClassifier(a, pol.Classifier)
}

func applyMergedPolicyClassifier(a *client.NewArgs, cl api.LayerClassifier) {
	if a.Classifier != nil {
		return
	}
	rate := 0
	if cl.Rate != nil {
		rate = *cl.Rate
	}
	cfg := api.ClassifierConfig{
		Judge: cl.Judge, Endpoint: cl.Endpoint, Model: cl.Model, Key: cl.Key,
		Command: cl.Command, Unsure: cl.Unsure, MaxScope: cl.MaxScope,
		Timeout: cl.Timeout, Rate: rate, RDAP: cl.RDAP, Popularity: cl.Popularity,
	}
	if !cfg.IsZero() {
		a.Classifier = &cfg
	}
}

func applyMergedPolicyNetwork(a *client.NewArgs, nw api.LayerNetwork) {
	setIfEmpty(&a.NetworkUnknown, nw.Unknown)
	setIfEmpty(&a.NetworkHold, nw.Hold)
	setIfEmpty(&a.NetworkAskOpen, nw.AskOpen)
	setIfEmpty(&a.MinReleaseAge, nw.MinReleaseAge)
	setIfEmpty(&a.UploadBudget, nw.UploadBudget)
	if a.NetworkLAN == nil && nw.LAN != nil {
		v := *nw.LAN
		a.NetworkLAN = &v
	}
	if a.ModelBudget == 0 && nw.ModelBudget != nil && *nw.ModelBudget > 0 {
		a.ModelBudget = *nw.ModelBudget
	}
	if len(a.NetworkPush) == 0 && len(nw.Push) > 0 {
		a.NetworkPush = slices.Clone(nw.Push)
	}
	if len(a.NetworkModelTools) == 0 && len(nw.ModelTools) > 0 {
		a.NetworkModelTools = make(map[string][]string, len(nw.ModelTools))
		for h, tools := range nw.ModelTools {
			a.NetworkModelTools[h] = slices.Clone(tools)
		}
	}
}

func applyMergedPolicySandbox(a *client.NewArgs, sb api.LayerSandbox) {
	setIfEmpty(&a.Preset, sb.Preset)
	setIfEmpty(&a.PackageManagers, sb.PackageManagers)
	setIfEmpty(&a.Image, sb.Image)
	setIfEmpty(&a.Shell, sb.Shell)
	if !a.KeepSystem && sb.System == "keep" {
		a.KeepSystem = true
	}
	if !a.Docker && sb.Docker != nil && *sb.Docker {
		a.Docker = true
	}
	if !a.Sudo && sb.Sudo != nil && *sb.Sudo {
		a.Sudo = true
	}
	if len(a.Keep) == 0 && len(sb.Keep) > 0 {
		a.Keep = append([]string(nil), sb.Keep...)
	}
	if len(a.Caches) == 0 && len(sb.Caches) > 0 {
		a.Caches = append([]string(nil), sb.Caches...)
	}
	if a.KeepCaches == nil && sb.KeepCaches != nil {
		v := *sb.KeepCaches
		a.KeepCaches = &v
	}
	if a.IdleKeepMemory == nil && sb.IdleKeepMemory != nil {
		v := *sb.IdleKeepMemory
		a.IdleKeepMemory = &v
	}
	if a.Decoys == nil && sb.Decoys != nil {
		v := *sb.Decoys
		a.Decoys = &v
	}
}

func setIfEmpty(dst *string, val string) {
	if *dst == "" && val != "" {
		*dst = val
	}
}
