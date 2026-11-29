package cli

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/wall"
)

type preparedNewLayers struct {
	layers       []api.Layer
	policy       *api.Policy
	profile      string
	repoOrigin   string
	repoSections []string
}

// prepareNewLayers builds the full policy layer stack for `new` (all, host,
// matched repo sections, profile, and session flags / --set overrides),
// enforces locks (policy_locked) and RFC 1918 host trust gates, and returns
// the merged policy.
func prepareNewLayers(cmd *cobra.Command, h client.Host, rawSettings client.Settings, o newOpts, repoOrigin, effectiveFloor string) (*preparedNewLayers, error) {
	sessLayer, err := buildSessionLayerFromFlags(h, o)
	if err != nil {
		return nil, err
	}
	layers, activeProfile, matchedRepos, err := client.BuildConfigLayers(rawSettings, &h, repoOrigin, o.profile, sessLayer)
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
		Downgrade: o.downgrade,
		Now:       time.Now(),
	})
	if err != nil {
		return nil, grantErrToUser(err)
	}
	// Check every merged network allow against the host trust gate for RFC 1918 targets.
	for _, target := range pol.Network.Allow {
		if chk, cerr := grant.CheckHost(target, false, true); cerr == nil {
			if gerr := grant.CheckHostGrantGate(chk, h.Trusted); gerr != nil {
				return nil, grantErrToUser(gerr)
			}
		}
	}
	if len(matchedRepos) > 0 && !o.asJSON {
		say(cmd, "Using repository policy: %s.\n", strings.Join(matchedRepos, ", "))
	}
	return &preparedNewLayers{
		layers:       pol.Layers,
		policy:       pol,
		profile:      activeProfile,
		repoOrigin:   repoOrigin,
		repoSections: matchedRepos,
	}, nil
}

func buildSessionLayerFromFlags(h client.Host, o newOpts) (*api.Layer, error) {
	sessLayer := &api.Layer{Kind: api.LayerSession}
	for _, expr := range o.sets {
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
	if o.wallLevel != "" {
		ensureSB().Wall = o.wallLevel
	}
	if o.preset != "" {
		p := strings.ToLower(strings.TrimSpace(o.preset))
		if p != "locked" && p != "balanced" && p != "open" {
			return nil, &client.UserError{
				Msg:  fmt.Sprintf("--preset: unknown preset %q", o.preset),
				Hint: "Pass locked, balanced or open.",
				Code: "bad_value",
				Kind: client.KindUsage,
			}
		}
		ensureSB().Preset = p
	}
	if len(o.mounts) > 0 {
		ensureSB().Mounts = append(ensureSB().Mounts, o.mounts...)
	}
	if len(o.includes) > 0 {
		ensureSB().Include = append(ensureSB().Include, o.includes...)
	}
	for _, target := range o.allow {
		chk, err := grant.CheckHost(target, false, false)
		if err != nil {
			return nil, grantErrToUser(err)
		}
		if err := grant.CheckHostGrantGate(chk, h.Trusted); err != nil {
			return nil, grantErrToUser(err)
		}
		ensureNW().Allow = append(ensureNW().Allow, chk.Canonical)
	}
	for _, target := range o.deny {
		chk, err := grant.CheckHost(target, true, false)
		if err != nil {
			return nil, grantErrToUser(err)
		}
		ensureNW().Deny = append(ensureNW().Deny, chk.Canonical)
	}
	return sessLayer, nil
}

// resolveRemoteRepoOrigin asks the connected host for the git origin of dir via
// bridge `repo.info` with Changes=false (fast, never runs git status or hooks;
// spec 6.1, Q107). Tests may override this variable.
var resolveRemoteRepoOrigin = func(ctx context.Context, conn *client.Conn, dir string) string {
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

func applyMergedPolicyToNewArgs(a *client.NewArgs, lp *preparedNewLayers) {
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
		Judge:      cl.Judge,
		Endpoint:   cl.Endpoint,
		Model:      cl.Model,
		Key:        cl.Key,
		Command:    cl.Command,
		Unsure:     cl.Unsure,
		MaxScope:   cl.MaxScope,
		Timeout:    cl.Timeout,
		Rate:       rate,
		RDAP:       cl.RDAP,
		Popularity: cl.Popularity,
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
}

func setIfEmpty(dst *string, val string) {
	if *dst == "" && val != "" {
		*dst = val
	}
}

// earlyWallFromLayers merges non-remote config layers (all, host, seed repo if
// known, profile, and --set overrides) before dialing so sandbox.wall from a
// profile, [lock] or --set takes effect during wall resolution and lock errors
// fail fast before opening a connection.
func earlyWallFromLayers(h client.Host, rawSettings client.Settings, o newOpts, prep *preparedNewP114) (string, error) {
	if o.in != "" {
		return "", nil
	}
	sessLayer, err := buildSessionLayerFromFlags(h, o)
	if err != nil {
		return "", err
	}
	repoOrigin := ""
	if prep != nil && prep.seeds != nil && len(prep.seeds.Items) == 1 && prep.seeds.Items[0].Origin != "" {
		repoOrigin = api.NormalizeRepoOrigin(prep.seeds.Items[0].Origin)
	}
	layers, _, _, err := client.BuildConfigLayers(rawSettings, &h, repoOrigin, o.profile, sessLayer)
	if err != nil {
		return "", err
	}
	pol, err := grant.Merge(layers, grant.MergeOptions{
		Floor:     h.WallFloor,
		Downgrade: o.downgrade,
		Now:       time.Now(),
	})
	if err != nil {
		return "", grantErrToUser(err)
	}
	src := pol.ValueSources["sandbox.wall"]
	if o.wallLevel != "" || pol.Sandbox.Wall == "" || pol.Sandbox.Wall == "auto" || !isNarrowWallSource(src) {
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

// reconcileNewLayers applies merged sandbox fields (wall, cpus, memory,
// disk_max, idle_stop, max_run, env, secrets, ssh_keys) from profile, repo,
// lock and --set layers onto wallPlan, prep and the fetched secret sets.
func reconcileNewLayers(
	ctx context.Context,
	cmd *cobra.Command,
	conn *client.Conn,
	h *client.Host,
	settings client.Settings,
	o newOpts,
	wallPlan *client.WallPlan,
	prep *preparedNewP114,
	lp *preparedNewLayers,
	sshKeyNames *[]string,
	values *map[string]api.Secret,
	secretBinds *map[string]api.SecretBind,
) error {
	if o.in != "" || lp == nil || lp.policy == nil {
		return nil
	}
	sb := lp.policy.Sandbox
	needResecret := false
	if sb.Wall != "" && sb.Wall != "auto" && sb.Wall != wallPlan.Level {
		nextPlan, err := client.ResolveWall(*h, settings, sb.Wall, o.downgrade, func() (wall.Level, error) {
			return probeConnWallFloor(ctx, conn)
		})
		if err != nil {
			return err
		}
		*wallPlan = nextPlan
		printWallNotices(cmd, nextPlan)
		needResecret = true
	}
	if err := applyMergedSandboxToPrep(cmd, prep, sb, o.p114); err != nil {
		return err
	}
	mergedSecrets := mergeStringListUnique(sb.Secrets, o.secrets)
	mergedSSHKeys := mergeStringListUnique(sb.SSHKeys, o.sshKeys)
	if wallPlan.Level != "" && wallPlan.Level != "none" && lp.policy.Network.Unknown == "classify" &&
		lp.policy.Classifier.Judge == api.ClassifierJudgeModel && lp.policy.Classifier.Key != "" {
		if _, have := (*values)[lp.policy.Classifier.Key]; !have {
			needResecret = true
			if !slices.Contains(mergedSecrets, lp.policy.Classifier.Key) {
				mergedSecrets = append(append([]string(nil), mergedSecrets...), lp.policy.Classifier.Key)
			}
		}
	}
	if needResecret || !slices.Equal(mergedSecrets, o.secrets) || !slices.Equal(mergedSSHKeys, o.sshKeys) {
		mergedO := o
		mergedO.secrets = mergedSecrets
		mergedO.sshKeys = mergedSSHKeys
		sk, vals, binds, err := resolveNewSecrets(ctx, cmd, settings, h, conn, mergedO, wallPlan.Level, lp.repoOrigin)
		if err != nil {
			return err
		}
		*sshKeyNames, *values, *secretBinds = sk, vals, binds
	}
	return nil
}

func applyMergedSandboxToPrep(cmd *cobra.Command, prep *preparedNewP114, sb api.LayerSandbox, p114 newP114Opts) error {
	if prep == nil {
		return nil
	}
	if sb.CPUs != nil && *sb.CPUs > 0 && !cmd.Flags().Changed("cpus") {
		prep.cpus = *sb.CPUs
	}
	if sb.Memory != "" && !cmd.Flags().Changed("memory") && !cmd.Flags().Changed("memory-max") {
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
			prep.memMax = client.MemoryAuto
		} else {
			prep.memMax = n
		}
	}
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
		prep.diskMax = n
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
		prep.checkpoints = cloneIntPtr(sb.Checkpoints)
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
		prep.idleStop = sb.IdleStop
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
		prep.maxRun = d
	}
	if len(sb.Env) > 0 {
		merged := map[string]string{}
		maps.Copy(merged, prep.env)
		maps.Copy(merged, sb.Env)
		if len(p114.envFiles) > 0 || len(p114.envFlags) > 0 {
			cliEnv, err := client.ResolveEnv(client.Settings{}, client.Host{}, p114.envFiles, p114.envFlags, os.LookupEnv)
			if err != nil {
				return err
			}
			maps.Copy(merged, cliEnv)
		}
		prep.env = merged
	}
	return nil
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
