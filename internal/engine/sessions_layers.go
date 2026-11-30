package engine

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
)

type preparedLayers struct {
	layers       []api.Layer
	policy       *api.Policy
	profile      string
	repoOrigin   string
	repoSections []string
}

func (e *Engine) resolveSessionLayers(
	ctx context.Context,
	conn *client.Conn,
	h client.Host,
	rawSettings client.Settings,
	req StartSessionRequest,
	res *StartSessionResources,
	effectiveFloor string,
	obs Observer,
) (*preparedLayers, error) {
	if req.In != "" {
		return nil, nil
	}
	repoOrigin := seedRepoOrigin(res)
	if repoOrigin == "" && len(rawSettings.Repos) > 0 && strings.TrimSpace(req.Dir) != "" {
		repoOrigin = resolveRemoteRepoOrigin(ctx, conn, client.RemotePath(req.Dir), req.ResolveRepoOrigin)
	}
	return e.prepareSessionLayers(h, rawSettings, req, repoOrigin, effectiveFloor, obs)
}

func resolveRemoteRepoOrigin(ctx context.Context, conn *client.Conn, dir string, override func(context.Context, *client.Conn, string) string) string {
	if override != nil {
		return override(ctx, conn, dir)
	}
	if conn == nil || strings.TrimSpace(dir) == "" {
		return ""
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var info api.RepoInfo
	if err := conn.Call(rctx, api.OpRepoInfo, api.RepoInfoArgs{Dir: dir, Changes: false}, &info); err != nil {
		return ""
	}
	return api.NormalizeRepoOrigin(info.Origin)
}

func (e *Engine) prepareSessionLayers(
	h client.Host,
	rawSettings client.Settings,
	req StartSessionRequest,
	repoOrigin, effectiveFloor string,
	obs Observer,
) (*preparedLayers, error) {
	sessLayer, err := buildSessionLayer(h, req)
	if err != nil {
		return nil, err
	}
	layers, activeProfile, matchedRepos, err := client.BuildConfigLayers(rawSettings, &h, repoOrigin, req.Profile, sessLayer)
	if err != nil {
		return nil, err
	}
	if client.LaptopLockdownEnabled(h.Name) && !grant.HasLockdownLayer(layers) {
		layers = append(layers, grant.LockdownLayer())
	}
	floor := effectiveFloor
	if floor == "" {
		floor = h.WallFloor
	}
	pol, err := grant.Merge(layers, grant.MergeOptions{
		Floor:     floor,
		Downgrade: req.Downgrade,
		Now:       e.Now(),
	})
	if err != nil {
		return nil, grantErrToUser(err)
	}
	for _, target := range pol.Network.Allow {
		if chk, cerr := grant.CheckHost(target, false, true); cerr == nil {
			if gerr := grant.CheckHostGrantGate(chk, h.Trusted); gerr != nil {
				return nil, grantErrToUser(gerr)
			}
		}
	}
	if len(matchedRepos) > 0 {
		emitSayStep(obs, "session.repo_policy", fmt.Sprintf("Using repository policy: %s.", strings.Join(matchedRepos, ", ")))
	}
	return &preparedLayers{
		layers:       pol.Layers,
		policy:       pol,
		profile:      activeProfile,
		repoOrigin:   repoOrigin,
		repoSections: matchedRepos,
	}, nil
}

func buildSessionLayer(h client.Host, req StartSessionRequest) (*api.Layer, error) {
	sessLayer := &api.Layer{Kind: api.LayerSession}
	for _, expr := range req.Sets {
		if err := client.ApplySetOverride(sessLayer, expr); err != nil {
			return nil, err
		}
	}
	ensureSB := func() *api.LayerSandbox {
		if sessLayer.Sandbox == nil {
			sessLayer.Sandbox = &api.LayerSandbox{}
		}
		return sessLayer.Sandbox
	}
	ensureNW := func() *api.LayerNetwork {
		if sessLayer.Network == nil {
			sessLayer.Network = &api.LayerNetwork{}
		}
		return sessLayer.Network
	}
	if req.Wall != "" {
		ensureSB().Wall = req.Wall
	}
	if req.Preset != "" {
		p := strings.ToLower(strings.TrimSpace(req.Preset))
		if p != "locked" && p != "balanced" && p != "open" {
			return nil, &client.UserError{
				Msg:  fmt.Sprintf("--preset: unknown preset %q", req.Preset),
				Hint: "Pass locked, balanced or open.",
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
		ensureSB().Preset = p
	}
	if len(req.Mounts) > 0 {
		ensureSB().Mounts = append(ensureSB().Mounts, req.Mounts...)
	}
	if len(req.Includes) > 0 {
		ensureSB().Include = append(ensureSB().Include, req.Includes...)
	}
	for _, target := range req.Allow {
		chk, err := grant.CheckHost(target, false, false)
		if err != nil {
			return nil, grantErrToUser(err)
		}
		if err := grant.CheckHostGrantGate(chk, h.Trusted); err != nil {
			return nil, grantErrToUser(err)
		}
		ensureNW().Allow = append(ensureNW().Allow, chk.Canonical)
	}
	for _, target := range req.Deny {
		chk, err := grant.CheckHost(target, true, false)
		if err != nil {
			return nil, grantErrToUser(err)
		}
		ensureNW().Deny = append(ensureNW().Deny, chk.Canonical)
	}
	return sessLayer, nil
}

func (e *Engine) earlyWallFromLayers(h client.Host, rawSettings client.Settings, req StartSessionRequest, res *StartSessionResources) (string, error) {
	if req.In != "" {
		return "", nil
	}
	sessLayer, err := buildSessionLayer(h, req)
	if err != nil {
		return "", err
	}
	layers, _, _, err := client.BuildConfigLayers(rawSettings, &h, seedRepoOrigin(res), req.Profile, sessLayer)
	if err != nil {
		return "", err
	}
	pol, err := grant.Merge(layers, grant.MergeOptions{
		Floor:     h.WallFloor,
		Downgrade: req.Downgrade,
		Now:       e.Now(),
	})
	if err != nil {
		return "", grantErrToUser(err)
	}
	src := pol.ValueSources["sandbox.wall"]
	if req.Wall != "" || pol.Sandbox.Wall == "" || pol.Sandbox.Wall == client.WallAuto || !isNarrowWallSource(src) {
		return "", nil
	}
	return pol.Sandbox.Wall, nil
}

func isNarrowWallSource(src string) bool {
	return strings.HasPrefix(src, "profile:") ||
		strings.HasPrefix(src, "repo:") ||
		strings.HasPrefix(src, "lock:") ||
		src == "session"
}

func (e *Engine) reconcileSessionLayers(
	ctx context.Context,
	conn *client.Conn,
	h *client.Host,
	settings client.Settings,
	req StartSessionRequest,
	wallPlan *client.WallPlan,
	res *StartSessionResources,
	lp *preparedLayers,
	sshKeyNames *[]string,
	values *map[string]api.Secret,
	secretBinds *map[string]api.SecretBind,
	obs Observer,
) error {
	if req.In != "" || lp == nil || lp.policy == nil {
		return nil
	}
	sb := lp.policy.Sandbox
	needResecret := false
	if sb.Wall != "" && sb.Wall != client.WallAuto && sb.Wall != wallPlan.Level {
		nextPlan, err := client.ResolveWallByName(*h, settings, sb.Wall, req.Downgrade, func() (string, error) {
			return probeSessionWallFloor(ctx, conn, req.ProbeWall)
		})
		if err != nil {
			return err
		}
		*wallPlan = nextPlan
		emitWallNoticeSteps(obs, nextPlan)
		needResecret = true
	}
	if err := e.applyMergedSandboxToResources(res, sb, req); err != nil {
		return err
	}
	mergedSecrets := mergeStringListUnique(sb.Secrets, req.Secrets)
	mergedSSHKeys := mergeStringListUnique(sb.SSHKeys, req.SSHKeys)
	if wallPlan.Level != "" && wallPlan.Level != api.LevelNone && lp.policy.Network.Unknown == "classify" &&
		lp.policy.Classifier.Judge == api.ClassifierJudgeModel && lp.policy.Classifier.Key != "" {
		if _, have := (*values)[lp.policy.Classifier.Key]; !have {
			needResecret = true
			if !slices.Contains(mergedSecrets, lp.policy.Classifier.Key) {
				mergedSecrets = append(append([]string(nil), mergedSecrets...), lp.policy.Classifier.Key)
			}
		}
	}
	if needResecret || !slices.Equal(mergedSecrets, req.Secrets) || !slices.Equal(mergedSSHKeys, req.SSHKeys) {
		mergedReq := req
		mergedReq.Secrets = mergedSecrets
		mergedReq.SSHKeys = mergedSSHKeys
		sk, vals, binds, err := e.resolveSessionSecrets(ctx, settings, h, conn, mergedReq, wallPlan.Level, lp.repoOrigin, obs)
		if err != nil {
			return err
		}
		*sshKeyNames, *values, *secretBinds = sk, vals, binds
	}
	return nil
}

func (e *Engine) applyMergedSandboxToResources(res *StartSessionResources, sb api.LayerSandbox, req StartSessionRequest) error {
	if res == nil {
		return nil
	}
	if sb.CPUs != nil && *sb.CPUs > 0 && !req.CPUsSet {
		res.CPUs = *sb.CPUs
	}
	if sb.Memory != "" && !req.MemorySet {
		n, err := api.ParseMemoryMax(sb.Memory)
		if err != nil {
			return &client.UserError{
				Msg:  "sandbox.memory in policy: " + err.Error(),
				Hint: `Set sandbox.memory to "auto" or a size of 256M or more (` + api.MemorySizes + ").",
				Code: "bad_config",
				Kind: client.KindUsage,
			}
		}
		if n == 0 {
			res.MemMax = client.MemoryAuto
		} else {
			res.MemMax = n
		}
	}
	if err := applyMergedSandboxLimits(res, sb); err != nil {
		return err
	}
	if len(sb.Env) > 0 {
		merged := map[string]string{}
		maps.Copy(merged, res.Env)
		maps.Copy(merged, sb.Env)
		if len(req.EnvFiles) > 0 || len(req.EnvFlags) > 0 {
			cliEnv, err := client.ResolveEnv(client.Settings{}, client.Host{}, req.EnvFiles, req.EnvFlags, e.store.LookupEnv)
			if err != nil {
				return err
			}
			maps.Copy(merged, cliEnv)
		}
		res.Env = merged
	}
	return nil
}

func applyMergedSandboxLimits(res *StartSessionResources, sb api.LayerSandbox) error {
	if sb.DiskMax != "" {
		n, err := api.ParseByteSize(sb.DiskMax, 1<<20)
		if err != nil {
			return &client.UserError{
				Msg:  "sandbox.disk_max in policy: " + err.Error(),
				Hint: "Set sandbox.disk_max to a size such as 10G.",
				Code: "bad_config",
				Kind: client.KindUsage,
			}
		}
		res.DiskMax = n
	}
	if sb.Checkpoints != nil {
		if err := api.CheckCheckpoints(*sb.Checkpoints); err != nil {
			return &client.UserError{
				Msg:  "sandbox.checkpoints in policy: " + err.Error(),
				Hint: "Set sandbox.checkpoints to 0 (off) or a positive whole number such as 10.",
				Code: "bad_config",
				Kind: client.KindUsage,
			}
		}
		res.Checkpoints = cloneIntPtr(sb.Checkpoints)
	}
	if sb.IdleStop != "" {
		if err := client.CheckIdleStop(sb.IdleStop); err != nil {
			return &client.UserError{
				Msg:  "sandbox.idle_stop in policy: " + err.Error(),
				Hint: "Set sandbox.idle_stop to a duration of a minute or more (such as 30m or 2h), or never.",
				Code: "bad_config",
				Kind: client.KindUsage,
			}
		}
		res.IdleStop = sb.IdleStop
	}
	if sb.MaxRun != "" {
		d, err := api.ParseRunDuration(sb.MaxRun)
		if err != nil {
			return &client.UserError{
				Msg:  "sandbox.max_run in policy: " + err.Error(),
				Hint: `Set sandbox.max_run to a positive duration such as "4h" or "1m".`,
				Code: "bad_config",
				Kind: client.KindUsage,
			}
		}
		res.MaxRun = d
	}
	return nil
}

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
	if a.Decoys == nil && sb.Decoys != nil {
		v := *sb.Decoys
		a.Decoys = &v
	}
}

func grantErrToUser(err error) error {
	if ple, ok := grant.IsPolicyLocked(err); ok {
		return &client.UserError{
			Msg:  ple.Message,
			Hint: ple.Hint,
			Code: "policy_locked",
			Kind: client.KindRefused,
		}
	}
	if te, ok := grant.IsTargetError(err); ok {
		kind := client.KindUsage
		switch te.Code {
		case "grant_refused", "grant_wildcard", "grant_idn", "grant_public":
			kind = client.KindRefused
		}
		return &client.UserError{
			Msg:  te.Message,
			Hint: te.Hint,
			Code: te.Code,
			Kind: kind,
		}
	}
	return err
}

func setIfEmpty(dst *string, val string) {
	if *dst == "" && val != "" {
		*dst = val
	}
}

func mergeStringListUnique(a, b []string) []string {
	if len(a) == 0 {
		return b
	}
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
