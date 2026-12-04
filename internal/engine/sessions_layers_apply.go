package engine

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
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
	setIfNonEmpty(&a.Repo, lp.repoOrigin)
	pol := lp.policy
	if pol == nil {
		return
	}
	applyMergedPolicyNetwork(a, pol.Network)
	applyMergedPolicySandbox(a, pol.Sandbox)
	applyMergedPolicyClassifier(a, pol.Classifier)
}

func layerClassifierToConfig(cl api.LayerClassifier) api.ClassifierConfig {
	rate := 0
	if cl.Rate != nil {
		rate = *cl.Rate
	}
	return api.ClassifierConfig{
		Judge: cl.Judge, Endpoint: cl.Endpoint, Model: cl.Model, Key: cl.Key,
		Command: cl.Command, Unsure: cl.Unsure, MaxScope: cl.MaxScope,
		Timeout: cl.Timeout, Rate: rate, RDAP: cloneBoolPtr(cl.RDAP), Popularity: cl.Popularity,
	}
}

func applyMergedPolicyClassifier(a *client.NewArgs, cl api.LayerClassifier) {
	cfg := layerClassifierToConfig(cl)
	if !cfg.IsZero() {
		a.Classifier = &cfg
	}
}

func applyMergedPolicyNetwork(a *client.NewArgs, nw api.LayerNetwork) {
	setIfNonEmpty(&a.NetworkUnknown, nw.Unknown)
	setIfNonEmpty(&a.NetworkHold, nw.Hold)
	setIfNonEmpty(&a.NetworkAskOpen, nw.AskOpen)
	setIfNonEmpty(&a.MinReleaseAge, nw.MinReleaseAge)
	setIfNonEmpty(&a.UploadBudget, nw.UploadBudget)
	if nw.LAN != nil {
		v := *nw.LAN
		a.NetworkLAN = &v
	}
	if nw.ModelBudget != nil {
		a.ModelBudget = *nw.ModelBudget
	}
	if len(nw.Push) > 0 {
		a.NetworkPush = slices.Clone(nw.Push)
	}
	if len(nw.ModelTools) > 0 {
		a.NetworkModelTools = make(map[string][]string, len(nw.ModelTools))
		for h, tools := range nw.ModelTools {
			a.NetworkModelTools[h] = slices.Clone(tools)
		}
	}
}

func applyMergedPolicySandbox(a *client.NewArgs, sb api.LayerSandbox) {
	setIfNonEmpty(&a.Preset, sb.Preset)
	setIfNonEmpty(&a.PackageManagers, sb.PackageManagers)
	setIfNonEmpty(&a.Image, sb.Image)
	setIfNonEmpty(&a.Shell, sb.Shell)
	if sb.System != "" {
		a.KeepSystem = sb.System == "keep"
	}
	if sb.Docker != nil {
		a.Docker = *sb.Docker
	}
	if sb.Sudo != nil {
		a.Sudo = *sb.Sudo
	}
	if len(sb.Keep) > 0 {
		a.Keep = append([]string(nil), sb.Keep...)
	}
	if len(sb.Caches) > 0 {
		a.Caches = append([]string(nil), sb.Caches...)
	}
	if sb.KeepCaches != nil {
		v := *sb.KeepCaches
		a.KeepCaches = &v
	}
	if a.IdleKeepMemory == nil && sb.IdleKeepMemory != nil {
		v := *sb.IdleKeepMemory
		a.IdleKeepMemory = &v
	}
	if sb.Decoys != nil {
		v := *sb.Decoys
		a.Decoys = &v
	}
}

func setIfNonEmpty(dst *string, val string) {
	if val != "" {
		*dst = val
	}
}

func mergeConfigPolicySandbox(
	rawSettings client.Settings,
	h client.Host,
	repoOrigin, profile string,
	sessLayer *api.Layer,
	downgrade bool,
	now time.Time,
) (api.LayerSandbox, error) {
	layers, _, _, err := client.BuildConfigLayers(rawSettings, &h, repoOrigin, profile, sessLayer)
	if err != nil {
		return api.LayerSandbox{}, err
	}
	pol, err := grant.Merge(layers, grant.MergeOptions{
		Floor:     h.WallFloor,
		Downgrade: downgrade,
		Now:       now,
	})
	if err != nil {
		return api.LayerSandbox{}, grantErrToUser(err)
	}
	return pol.Sandbox, nil
}

func parsePolicyCopyMax(raw string) (int64, error) {
	n, err := api.ParseByteSize(raw, 1<<10)
	if err != nil {
		return 0, &client.UserError{
			Msg:  "sandbox.copy_max in policy: " + err.Error(),
			Hint: "Set sandbox.copy_max to a size such as 64M.",
			Code: "bad_config",
			Kind: client.KindUsage,
		}
	}
	return n, nil
}

func (e *Engine) earlyMergedResourceSettings(
	ctx context.Context,
	h client.Host,
	settings, rawSettings client.Settings,
	req StartSessionRequest,
) (client.Settings, client.Host, error) {
	sessLayer, err := buildSessionLayer(h, req)
	if err != nil {
		return settings, h, err
	}
	repoOrigin := ""
	if len(rawSettings.Repos) > 0 && len(req.SeedDirs) > 0 {
		repoOrigin, err = client.ResolveLaptopRepoOrigin(e.clientCtx(ctx), req.SeedDirs, "")
		if err != nil {
			return settings, h, err
		}
	}
	sb, err := mergeConfigPolicySandbox(rawSettings, h, repoOrigin, req.Profile, sessLayer, req.Downgrade, e.Now())
	if err != nil {
		return settings, h, err
	}
	effSettings := settings
	effHost := cloneHost(h)
	if sb.CopyMax != "" {
		effSettings.Sandbox.CopyMax = sb.CopyMax
	}
	if sb.SeedMax != "" {
		effSettings.Sandbox.SeedMax = sb.SeedMax
	}
	if len(sb.CopyIn) > 0 {
		effSettings.Sandbox.CopyIn = slices.Clone(sb.CopyIn)
		if effHost.Sandbox != nil {
			sbCopy := *effHost.Sandbox
			sbCopy.CopyIn = nil
			effHost.Sandbox = &sbCopy
		}
	}
	return effSettings, effHost, nil
}

func applyMergedSandboxCopyAndSeed(res *StartSessionResources, sb api.LayerSandbox, copyFlags []string) error {
	if sb.CopyMax != "" {
		n, err := parsePolicyCopyMax(sb.CopyMax)
		if err != nil {
			return err
		}
		res.CopyMax = n
	}
	if len(sb.CopyIn) > 0 {
		copySpecs := make([]string, 0, len(sb.CopyIn)+len(copyFlags))
		copySpecs = append(copySpecs, sb.CopyIn...)
		copySpecs = append(copySpecs, copyFlags...)
		items, err := client.ParseCopyInSpecs(copySpecs, "")
		if err != nil {
			return err
		}
		if err := client.ValidateCopyIn(items, res.CopyMax, client.DefaultCopyInMaxEntries); err != nil {
			return err
		}
		res.CopyItems = items
	} else if sb.CopyMax != "" && len(res.CopyItems) > 0 {
		if err := client.ValidateCopyIn(res.CopyItems, res.CopyMax, client.DefaultCopyInMaxEntries); err != nil {
			return err
		}
	}
	if sb.SeedMax != "" {
		n, err := api.ParseByteSize(sb.SeedMax, 1<<20)
		if err != nil {
			return &client.UserError{
				Msg:  "sandbox.seed_max in policy: " + err.Error(),
				Hint: "Set sandbox.seed_max to a size such as 512M.",
				Code: "bad_config",
				Kind: client.KindUsage,
			}
		}
		if res.Seeds != nil {
			for _, it := range res.Seeds.Items {
				if it.Size > n {
					return &client.UserError{
						Msg:  fmt.Sprintf("seed bundle for %s is %d bytes, over sandbox.seed_max (%d bytes)", it.Name, it.Size, n),
						Hint: "Raise sandbox.seed_max in config.toml or pass --set sandbox.seed_max=<size>.",
						Code: "seed_too_big",
						Kind: client.KindRefused,
					}
				}
			}
		}
	}
	return nil
}
