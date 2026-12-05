package engine

import (
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/schema"
)

// MapPolicyRule projects a wire PolicyRule into its public schema type.
func MapPolicyRule(r api.PolicyRule) schema.PolicyRule {
	return schema.PolicyRule{
		ID:        r.ID,
		Action:    r.Action,
		Door:      r.Door,
		Target:    r.Target,
		Layer:     r.Layer,
		Once:      r.Once,
		ExpiresAt: cloneTimePtr(r.ExpiresAt),
		Tools:     slices.Clone(r.Tools),
		Removable: r.Removable,
	}
}

// MapLayerRules projects wire policy layer rules into the public schema slice.
func MapLayerRules(in []api.Rule) []schema.LayerRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]schema.LayerRule, len(in))
	for i, r := range in {
		out[i] = schema.LayerRule{
			ID:        r.ID,
			Action:    r.Action,
			Door:      r.Door,
			Target:    r.Target,
			Mode:      r.Mode,
			Layer:     string(r.Layer),
			LayerName: r.LayerName,
			Locked:    r.Locked,
			Once:      r.Once,
			ExpiresAt: cloneTimePtr(r.ExpiresAt),
			Source:    r.Source,
			Tools:     slices.Clone(r.Tools),
		}
	}
	return out
}

func mapLayerSandbox(s *api.LayerSandbox) *schema.LayerSandbox {
	if s == nil {
		return nil
	}
	return &schema.LayerSandbox{
		Wall:            s.Wall,
		Preset:          s.Preset,
		Profile:         s.Profile,
		System:          s.System,
		Image:           s.Image,
		DiskMax:         s.DiskMax,
		Checkpoints:     cloneIntPtr(s.Checkpoints),
		IdleStop:        s.IdleStop,
		IdleKeepMemory:  cloneBoolPtr(s.IdleKeepMemory),
		Paste:           s.Paste,
		PullMax:         s.PullMax,
		CPMax:           s.CPMax,
		Docker:          cloneBoolPtr(s.Docker),
		Sudo:            cloneBoolPtr(s.Sudo),
		Push:            cloneBoolPtr(s.Push),
		PackageManagers: s.PackageManagers,
		Shell:           s.Shell,
		CPUs:            cloneIntPtr(s.CPUs),
		Memory:          s.Memory,
		CopyMax:         s.CopyMax,
		SeedMax:         s.SeedMax,
		KeepCaches:      cloneBoolPtr(s.KeepCaches),
		Decoys:          cloneBoolPtr(s.Decoys),
		MaxRun:          s.MaxRun,
		Host:            slices.Clone(s.Host),
		Mounts:          slices.Clone(s.Mounts),
		Secrets:         slices.Clone(s.Secrets),
		SSHKeys:         slices.Clone(s.SSHKeys),
		Include:         slices.Clone(s.Include),
		Keep:            slices.Clone(s.Keep),
		CopyIn:          slices.Clone(s.CopyIn),
		Caches:          slices.Clone(s.Caches),
		Env:             cloneStringMap(s.Env),
	}
}

func mapLayerNetwork(n *api.LayerNetwork) *schema.LayerNetwork {
	if n == nil {
		return nil
	}
	return &schema.LayerNetwork{
		Allow:         slices.Clone(n.Allow),
		Deny:          slices.Clone(n.Deny),
		Push:          slices.Clone(n.Push),
		Unknown:       n.Unknown,
		LAN:           cloneBoolPtr(n.LAN),
		Hold:          n.Hold,
		AskOpen:       n.AskOpen,
		UploadBudget:  n.UploadBudget,
		MinReleaseAge: n.MinReleaseAge,
		ModelBudget:   cloneInt64Ptr(n.ModelBudget),
		ModelTools:    cloneStringSliceMap(n.ModelTools),
	}
}

func mapLayerClassifier(c *api.LayerClassifier) *schema.LayerClassifier {
	if c == nil {
		return nil
	}
	return &schema.LayerClassifier{
		Judge:      c.Judge,
		Endpoint:   c.Endpoint,
		Model:      c.Model,
		Key:        c.Key,
		Command:    c.Command,
		Unsure:     c.Unsure,
		MaxScope:   c.MaxScope,
		Timeout:    c.Timeout,
		Rate:       cloneIntPtr(c.Rate),
		RDAP:       cloneBoolPtr(c.RDAP),
		Popularity: c.Popularity,
	}
}

func mapPolicyLayers(in []api.Layer) []schema.PolicyLayer {
	if len(in) == 0 {
		return nil
	}
	out := make([]schema.PolicyLayer, len(in))
	for i, l := range in {
		var lock *schema.LayerLock
		if l.Lock != nil {
			lock = &schema.LayerLock{
				Sandbox:    mapLayerSandbox(l.Lock.Sandbox),
				Network:    mapLayerNetwork(l.Lock.Network),
				Classifier: mapLayerClassifier(l.Lock.Classifier),
				Deny:       slices.Clone(l.Lock.Deny),
			}
		}
		out[i] = schema.PolicyLayer{
			Kind:       string(l.Kind),
			Name:       l.Name,
			Sandbox:    mapLayerSandbox(l.Sandbox),
			Network:    mapLayerNetwork(l.Network),
			Classifier: mapLayerClassifier(l.Classifier),
			Lock:       lock,
			Rules:      MapLayerRules(l.Rules),
		}
	}
	return out
}

func mapMergedPolicy(p *api.Policy) *schema.MergedPolicy {
	if p == nil {
		return nil
	}
	sb := mapLayerSandbox(&p.Sandbox)
	net := mapLayerNetwork(&p.Network)
	cls := mapLayerClassifier(&p.Classifier)
	return &schema.MergedPolicy{
		Sandbox:      *sb,
		Network:      *net,
		Classifier:   *cls,
		Locks:        MapLayerRules(p.Locks),
		Rules:        MapLayerRules(p.Rules),
		ValueSources: cloneStringMap(p.ValueSources),
		LockedKeys:   cloneStringMap(p.LockedKeys),
		WallNotice:   p.WallNotice,
		LayersHash:   p.LayersHash,
		Layers:       mapPolicyLayers(p.Layers),
	}
}

// MapPolicySnapshot projects a wire PolicySnapshot into the public
// schema.PolicySnapshot output type.
func MapPolicySnapshot(snap api.PolicySnapshot) schema.PolicySnapshot {
	out := schema.PolicySnapshot{
		V:            schema.Version,
		Revision:     snap.Revision,
		Session:      snap.Session,
		Agent:        snap.Agent,
		Level:        snap.Level,
		Preset:       snap.Preset,
		Unknown:      snap.Unknown,
		LAN:          cloneBoolPtr(snap.LAN),
		Profile:      snap.Profile,
		Repo:         snap.Repo,
		RepoSections: slices.Clone(snap.RepoSections),
		Hold:         snap.Hold,
		AskOpen:      snap.AskOpen,
		AskPaused:    snap.AskPaused,
		Refusals:     snap.Refusals,
		RefusalLimit: snap.RefusalLimit,
		Locks:        MapLayerRules(snap.Locks),
		ValueSources: cloneStringMap(snap.ValueSources),
		LockedKeys:   cloneStringMap(snap.LockedKeys),
		Layers:       mapPolicyLayers(snap.Layers),
		Policy:       mapMergedPolicy(snap.Policy),
	}
	if len(snap.Held) > 0 {
		out.Held = make([]schema.HeldRequest, len(snap.Held))
		for i, h := range snap.Held {
			out.Held[i] = schema.HeldRequest{
				ID:          h.ID,
				Host:        h.Host,
				Port:        h.Port,
				Waiting:     h.Waiting,
				OpenedAt:    h.OpenedAt,
				ExpiresAt:   h.ExpiresAt,
				Registrable: h.Registrable,
				UnicodeHost: h.UnicodeHost,
			}
		}
	}
	if len(snap.Rules) > 0 {
		out.Rules = make([]schema.PolicyRule, len(snap.Rules))
		for i, r := range snap.Rules {
			out.Rules[i] = MapPolicyRule(r)
		}
	}
	return out
}
