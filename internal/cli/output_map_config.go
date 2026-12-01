package cli

import (
	"maps"
	"slices"
	"sort"

	"github.com/iamlakshya/simstim/internal/agents"
	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keymap"
	"github.com/iamlakshya/simstim/internal/schema"
)

func mapAgentsList(table []agents.Agent) []schema.Agent {
	out := make([]schema.Agent, len(table))
	for i, a := range table {
		out[i] = mapAgent(a)
	}
	return out
}

func mapAgent(a agents.Agent) schema.Agent {
	out := schema.Agent{
		V:            schema.Version,
		Kind:         a.Kind,
		Title:        a.Title,
		Binaries:     nonNilStrings(a.Binaries),
		Launch:       nonNilStrings(a.Launch),
		Resume:       slices.Clone(a.Resume),
		Continue:     slices.Clone(a.Continue),
		IDCapture:    a.IDCapture,
		Hooks:        slices.Clone(a.Hooks),
		IDPattern:    a.IDPattern,
		DangerFlags:  slices.Clone(a.DangerFlags),
		DangerText:   slices.Clone(a.DangerText),
		Support:      string(a.Support),
		Memory:       a.Memory,
		InstallDirs:  slices.Clone(a.InstallDirs),
		StateDirs:    slices.Clone(a.StateDirs),
		ProjectFiles: slices.Clone(a.ProjectFiles),
		Egress:       slices.Clone(a.Egress),
		ProxyEnv:     cloneStringMap(a.ProxyEnv),
		CAEnv:        slices.Clone(a.CAEnv),
	}
	if a.Inline.Has() {
		out.Inline = &schema.AgentInline{
			Args: slices.Clone(a.Inline.Args),
			Env:  cloneStringMap(a.Inline.Env),
		}
	}
	if a.Setup != nil {
		out.Setup = &schema.AgentSetup{
			Install:     a.Setup.Install,
			Source:      a.Setup.Source,
			Paths:       slices.Clone(a.Setup.Paths),
			Login:       a.Setup.Login,
			LoginStatus: slices.Clone(a.Setup.LoginStatus),
			LoginFiles:  slices.Clone(a.Setup.LoginFiles),
			LoginEnv:    slices.Clone(a.Setup.LoginEnv),
		}
	}
	out.Release = mapAgentRelease(a.Release)
	out.Secrets = mapAgentSecrets(a.Secrets)
	out.ModelGateway = mapAgentModelGateway(a.ModelGateway)
	out.ModelGuard = mapAgentModelGuard(a.ModelGuard)
	out.SubscriptionGateway = mapAgentSubscriptionGateway(a.SubscriptionGateway)
	if a.SettingsMirror != nil {
		out.SettingsMirror = &schema.AgentSettingsMirror{
			Files: slices.Clone(a.SettingsMirror.Files),
			Dirs:  slices.Clone(a.SettingsMirror.Dirs),
		}
	}
	if a.Conversations != nil {
		out.Conversations = &schema.AgentConversationMirror{
			Dir:        a.Conversations.Dir,
			Layout:     a.Conversations.Layout,
			FileSuffix: a.Conversations.FileSuffix,
		}
	}
	return out
}

func mapAgentRelease(r *agents.Release) *schema.AgentRelease {
	if r == nil {
		return nil
	}
	out := &schema.AgentRelease{
		Version: r.Version,
		Format:  string(r.Format),
		Binary:  r.Binary,
		Package: r.Package,
	}
	if len(r.Platforms) > 0 {
		keys := slices.Collect(maps.Keys(r.Platforms))
		sort.Strings(keys)
		out.Platforms = make([]schema.AgentReleasePlatform, 0, len(keys))
		for _, k := range keys {
			p := r.Platforms[k]
			out.Platforms = append(out.Platforms, schema.AgentReleasePlatform{
				Platform: k,
				AgentReleaseAsset: schema.AgentReleaseAsset{
					URL:           p.URL,
					SHA256:        p.SHA256,
					Size:          p.Size,
					Integrity:     p.Integrity,
					ArchiveMember: p.ArchiveMember,
					Entrypoint:    p.Entrypoint,
				},
			})
		}
	}
	if r.Tarball != nil {
		out.Tarball = &schema.AgentReleaseAsset{
			URL:           r.Tarball.URL,
			SHA256:        r.Tarball.SHA256,
			Size:          r.Tarball.Size,
			Integrity:     r.Tarball.Integrity,
			ArchiveMember: r.Tarball.ArchiveMember,
			Entrypoint:    r.Tarball.Entrypoint,
		}
	}
	return out
}

func mapAgentSecrets(in []agents.SecretBinding) []schema.AgentSecretBinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]schema.AgentSecretBinding, len(in))
	for i, s := range in {
		out[i] = schema.AgentSecretBinding{
			Env:    s.Env,
			Hosts:  nonNilStrings(s.Hosts),
			Header: s.Header,
			Format: s.Format,
			Source: s.Source,
		}
	}
	return out
}

func mapAgentModelGateway(g *agents.ModelGateway) *schema.AgentModelGateway {
	if g == nil {
		return nil
	}
	return &schema.AgentModelGateway{
		Route:       g.Route,
		Upstream:    g.Upstream,
		BaseURLEnv:  g.BaseURLEnv,
		BaseURLPath: g.BaseURLPath,
		DummyEnv:    g.DummyEnv,
		ConfigFile:  g.ConfigFile,
		ConfigEnv:   g.ConfigEnv,
		ConfigTmpl:  g.ConfigTmpl,
		Source:      g.Source,
	}
}

func mapAgentModelGuard(g *agents.ModelGuard) *schema.AgentModelGuard {
	if g == nil {
		return nil
	}
	return &schema.AgentModelGuard{
		Wire:   g.Wire,
		Hosts:  nonNilStrings(g.Hosts),
		Paths:  nonNilStrings(g.Paths),
		Files:  slices.Clone(g.Files),
		Tools:  nonNilStrings(g.Tools),
		Search: slices.Clone(g.Search),
	}
}

func mapAgentSubscriptionGateway(g *agents.SubscriptionGateway) *schema.AgentSubscriptionGateway {
	if g == nil {
		return nil
	}
	return &schema.AgentSubscriptionGateway{
		Route:         g.Route,
		Upstream:      g.Upstream,
		BaseURLPath:   g.BaseURLPath,
		RootURLPath:   g.RootURLPath,
		SecretEnv:     g.SecretEnv,
		AuthFile:      g.AuthFile,
		AuthFormat:    g.AuthFormat,
		TokenURL:      g.TokenURL,
		ClientID:      g.ClientID,
		AccountHeader: g.AccountHeader,
		ConfigFile:    g.ConfigFile,
		ConfigEnv:     g.ConfigEnv,
		ConfigTmpl:    g.ConfigTmpl,
		Guard:         mapAgentModelGuard(g.Guard),
		Source:        g.Source,
	}
}

func mapKeymapEntries(in []keymap.Entry) []schema.KeymapEntry {
	out := make([]schema.KeymapEntry, len(in))
	for i, e := range in {
		out[i] = schema.KeymapEntry{
			V:       schema.Version,
			Command: e.Command,
			Keys:    nonNilStrings(e.Keys),
		}
	}
	return out
}

func mapConfigReport(rep configReport) schema.ConfigCheckResult {
	return rep.ToSchema()
}

func imageMadeOn(rec api.ImageRecord, hostName string) string {
	return imageMadeOnWithIndex(client.DefaultStore().LoadSavedImageIndex(), rec, hostName)
}

func imageMadeOnWithIndex(idx client.SavedImageIndex, rec api.ImageRecord, hostName string) string {
	if rec.Saved && hostName != "" {
		return hostName
	}
	if origin := idx.Origin(rec.Ref, rec.PlatformDigest); origin != "" {
		return origin
	}
	if rec.Saved {
		return hostName
	}
	return ""
}

func mapImageRecord(rec api.ImageRecord) schema.ImageRecord {
	return mapImageRecordForHost(rec, "")
}

func mapImageRecordForHost(rec api.ImageRecord, hostName string) schema.ImageRecord {
	return mapImageRecordForHostWithIndex(client.DefaultStore().LoadSavedImageIndex(), rec, hostName)
}

func mapImageRecordForHostWithIndex(idx client.SavedImageIndex, rec api.ImageRecord, hostName string) schema.ImageRecord {
	madeOn := imageMadeOnWithIndex(idx, rec, hostName)
	return schema.ImageRecord{
		V:              schema.Version,
		Ref:            rec.Ref,
		Digest:         rec.Digest,
		PlatformDigest: rec.PlatformDigest,
		Arch:           rec.Arch,
		RootHash:       rec.RootHash,
		DataBlocks:     rec.DataBlocks,
		Size:           rec.Size,
		ConvertedAt:    rec.ConvertedAt,
		UsedAt:         rec.UsedAt,
		Saved:          rec.Saved || madeOn != "",
		MadeOn:         madeOn,
	}
}

func mapImageRecordsForHost(in []api.ImageRecord, hostName string) []schema.ImageRecord {
	return mapImageRecordsForHostWithIndex(client.DefaultStore().LoadSavedImageIndex(), in, hostName)
}

func mapImageRecordsForHostWithIndex(idx client.SavedImageIndex, in []api.ImageRecord, hostName string) []schema.ImageRecord {
	out := make([]schema.ImageRecord, len(in))
	for i, rec := range in {
		out[i] = mapImageRecordForHostWithIndex(idx, rec, hostName)
	}
	return out
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return slices.Clone(in)
}
