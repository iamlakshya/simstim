package cli

import (
	"maps"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func mapChecks(in []api.Check) []schema.Check {
	out := make([]schema.Check, len(in))
	for i, c := range in {
		out[i] = schema.Check{ID: api.DefaultCheckID(c), Name: c.Name, OK: c.OK, Detail: c.Detail, Fix: c.Fix}
	}
	return out
}

func mapFixes(in []api.Fix) []schema.Fix {
	out := make([]schema.Fix, len(in))
	for i, f := range in {
		out[i] = schema.Fix{
			ID:      f.ID,
			Problem: f.Problem,
			Action:  f.Action,
			Command: f.Command,
			Manual:  f.Manual,
			Done:    f.Done,
			Error:   f.Error,
			Changed: slices.Clone(f.Changed),
		}
	}
	return out
}

func mapAgentChecks(in []api.AgentCheck) []schema.AgentCheck {
	if len(in) == 0 {
		return nil
	}
	out := make([]schema.AgentCheck, len(in))
	for i, a := range in {
		out[i] = schema.AgentCheck{
			Kind:      a.Kind,
			Title:     a.Title,
			Support:   a.Support,
			Installed: a.Installed,
			Path:      a.Path,
			OnPath:    a.OnPath,
			Login:     a.Login,
			LoginHow:  a.LoginHow,
		}
	}
	return out
}

func mapWallProbes(in []api.WallProbe) []schema.WallProbe {
	if len(in) == 0 {
		return nil
	}
	out := make([]schema.WallProbe, len(in))
	for i, w := range in {
		out[i] = schema.WallProbe{
			Driver:  w.Driver,
			Level:   w.Level,
			OK:      w.OK,
			Reason:  w.Reason,
			Fix:     w.Fix,
			Version: w.Version,
			Facts:   cloneStringMap(w.Facts),
		}
	}
	return out
}

func mapSandboxProbe(p *api.CapProbe) *schema.SandboxProbe {
	if p == nil {
		return nil
	}
	walls := mapWallProbes(p.Walls)
	if walls == nil {
		walls = []schema.WallProbe{}
	}
	var nitro *schema.NitroProbe
	if p.Nitro != nil {
		var pools map[string]int64
		if len(p.Nitro.Pools) > 0 {
			pools = maps.Clone(p.Nitro.Pools)
		}
		nitro = &schema.NitroProbe{
			Present: p.Nitro.Present,
			Usable:  p.Nitro.Usable,
			ACLUser: p.Nitro.ACLUser,
			Pools:   pools,
		}
	}
	return &schema.SandboxProbe{
		OS:          p.OS,
		Arch:        p.Arch,
		Kernel:      p.Kernel,
		Distro:      p.Distro,
		User:        p.User,
		UID:         p.UID,
		Systemd:     p.Systemd,
		UserManager: p.UserManager,
		Linger:      p.Linger,
		CgroupV2:    p.CgroupV2,
		Delegated:   slices.Clone(p.Delegated),
		KVM: schema.KVMProbe{
			Present:        p.KVM.Present,
			Usable:         p.KVM.Usable,
			Mode:           p.KVM.Mode,
			Group:          p.KVM.Group,
			ACLUser:        p.KVM.ACLUser,
			InGroup:        p.KVM.InGroup,
			InGroupNow:     p.KVM.InGroupNow,
			InGroupManager: p.KVM.InGroupManager,
		},
		CPUVirt:          p.CPUVirt,
		Virt:             p.Virt,
		Nitro:            nitro,
		Bwrap:            p.Bwrap,
		BwrapPath:        p.BwrapPath,
		BwrapVersion:     p.BwrapVersion,
		BwrapAppArmor:    p.BwrapAppArmor,
		LandlockABI:      p.LandlockABI,
		Seccomp:          p.Seccomp,
		UserNS:           p.UserNS,
		UserNSRestricted: p.UserNSRestricted,
		IOURingDisabled:  p.IOURingDisabled,
		VsockBlocked:     p.VsockBlocked,
		Subuid:           p.Subuid,
		HasSetfacl:       p.HasSetfacl,
		HasNewuidmap:     p.HasNewuidmap,
		Sudo:             p.Sudo,
		SudoPasswordless: p.SudoPasswordless,
		DiskFree:         p.DiskFree,
		DiskFS:           p.DiskFS,
		Reflink:          p.Reflink,
		MemTotal:         p.MemTotal,
		MemForSessions:   p.MemForSessions,
		RootSteps:        slices.Clone(p.RootSteps),
		Runtimes:         slices.Clone(p.Runtimes),
		ReleaseReachable: cloneBoolPtr(p.ReleaseReachable),
		Started:          p.Started,
		Walls:            walls,
	}
}

func mapKernelBugs(in []api.KernelBugResult) []schema.KernelBug {
	if len(in) == 0 {
		return nil
	}
	out := make([]schema.KernelBug, len(in))
	for i, k := range in {
		out[i] = schema.KernelBug{
			ID:           k.ID,
			Name:         k.Name,
			Status:       k.Status,
			Severity:     k.Severity,
			Detail:       k.Detail,
			Fix:          k.Fix,
			URL:          k.URL,
			FixedVersion: k.FixedVersion,
		}
	}
	return out
}

func mapHealthItems(in []api.Health) []schema.Health {
	if len(in) == 0 {
		return nil
	}
	out := make([]schema.Health, len(in))
	for i, h := range in {
		out[i] = schema.Health{
			ID:       h.ID,
			Severity: h.Severity,
			Text:     h.Text,
			Try:      h.Try,
			Level:    h.Level,
		}
	}
	return out
}

func mapDrainState(d *api.DrainResult) *schema.DrainState {
	if d == nil {
		return nil
	}
	out := &schema.DrainState{
		Draining: d.Draining,
		Reason:   d.Reason,
	}
	if d.Since != nil {
		t := *d.Since
		out.Since = &t
	}
	return out
}

func mapHostInfo(d *client.HostInfo) *schema.HostInfo {
	if d == nil {
		return nil
	}
	agentsMap := map[string]string{}
	if len(d.Agents) > 0 {
		agentsMap = maps.Clone(d.Agents)
	}
	var hostTime *time.Time
	if !d.HostTime.IsZero() {
		t := d.HostTime
		hostTime = &t
	}
	return &schema.HostInfo{
		Hostname:      d.Hostname,
		OS:            d.OS,
		Arch:          d.Arch,
		Kernel:        d.Kernel,
		Distro:        d.Distro,
		CPUs:          d.CPUs,
		MemTotal:      d.MemTotal,
		DiskFree:      d.DiskFree,
		Version:       d.Version,
		User:          d.User,
		Route:         d.Route,
		Agents:        agentsMap,
		Checks:        mapChecks(d.Checks),
		MemoryMax:     d.MemoryMax,
		AgentVersions: cloneStringMap(d.AgentVersions),
		AgentChecks:   mapAgentChecks(d.AgentChecks),
		Walls:         mapWallProbes(d.Walls),
		Sandbox:       mapSandboxProbe(d.Sandbox),
		KernelBugs:    mapKernelBugs(d.KernelBugs),
		HostTime:      hostTime,
		Drain:         mapDrainState(d.Drain),
		Health:        mapHealthItems(d.Health),
	}
}

func mapHostDoctor(d client.HostInfo, fixes []api.Fix, includeFixes bool) schema.HostDoctorResult {
	info := mapHostInfo(&d)
	out := schema.HostDoctorResult{
		V:             schema.Version,
		Hostname:      info.Hostname,
		OS:            info.OS,
		Arch:          info.Arch,
		Kernel:        info.Kernel,
		Distro:        info.Distro,
		CPUs:          info.CPUs,
		MemTotal:      info.MemTotal,
		DiskFree:      info.DiskFree,
		Version:       info.Version,
		User:          info.User,
		Route:         info.Route,
		Agents:        info.Agents,
		Checks:        info.Checks,
		MemoryMax:     info.MemoryMax,
		AgentVersions: info.AgentVersions,
		AgentChecks:   info.AgentChecks,
		Walls:         info.Walls,
		Sandbox:       info.Sandbox,
		KernelBugs:    info.KernelBugs,
		HostTime:      info.HostTime,
		Drain:         info.Drain,
		Health:        info.Health,
	}
	if includeFixes {
		mapped := mapFixes(fixes)
		out.Fixes = &mapped
	}
	return out
}

func mapRestoreItems(in []api.RestoreResult) []schema.RestoreItem {
	out := make([]schema.RestoreItem, len(in))
	for i, r := range in {
		out[i] = schema.RestoreItem{
			ID:     r.ID,
			Name:   r.Name,
			Action: r.Action,
			Why:    r.Why,
			Hint:   r.Hint,
			Argv:   slices.Clone(r.Argv),
		}
	}
	return out
}

func mapHostUpgrade(hostName, helperVer, outcome string, rtRes client.EnsureRuntimeResult, feedRes *api.FeedInstallResult) schema.HostUpgradeResult {
	out := schema.HostUpgradeResult{
		V:       schema.Version,
		Host:    hostName,
		Helper:  helperVer,
		Outcome: outcome,
	}
	if len(rtRes.Installed) > 0 {
		out.RuntimeLabel = rtRes.Runtime
		out.Runtime = make([]schema.RuntimeInstalledFile, len(rtRes.Installed))
		for i, f := range rtRes.Installed {
			out.Runtime[i] = schema.RuntimeInstalledFile{
				Kind:            f.Kind,
				Name:            f.Name,
				SHA256:          f.SHA256,
				Size:            f.Size,
				Path:            f.Path,
				DurationMS:      f.DurationMS,
				AlreadyPresent:  f.AlreadyPresent,
				FSVerityEnabled: f.FSVerityEnabled,
			}
		}
	}
	if feedRes != nil {
		out.Feed = &schema.FeedInstallResult{
			SHA256: feedRes.SHA256,
			Size:   feedRes.Size,
			Count:  feedRes.Count,
			Path:   feedRes.Path,
		}
	}
	return out
}

func mapAlertsInfo(info client.AlertsInfo) schema.AlertsInfo {
	out := schema.AlertsInfo{
		Path:   info.Path,
		Exists: info.Exists,
		Error:  info.Error,
		Hint:   info.Hint,
	}
	if info.Config == nil {
		return out
	}
	cfg := &schema.AlertsConfig{
		Events:          slices.Clone(info.Config.Events),
		Delay:           info.Config.Delay,
		MinTurn:         info.Config.MinTurn,
		Detail:          cloneBoolPtr(info.Config.Detail),
		QuietWhenTyping: cloneBoolPtr(info.Config.QuietWhenTyping),
	}
	if len(info.Config.Destinations) > 0 {
		cfg.Destinations = make([]schema.AlertDestination, len(info.Config.Destinations))
		for i, d := range info.Config.Destinations {
			cfg.Destinations[i] = schema.AlertDestination{
				Type:      d.Type,
				Events:    slices.Clone(d.Events),
				Run:       d.Run,
				URL:       d.URL,
				Token:     d.Token,
				TokenFile: d.TokenFile,
				Priority:  d.Priority,
				Click:     d.Click,
				Format:    d.Format,
				Headers:   cloneStringMap(d.Headers),
			}
		}
	}
	out.Config = cfg
	return out
}

func mapAlertLogEntry(e client.AlertLogEntry) schema.AlertLogEntry {
	return schema.AlertLogEntry{
		Time:    e.Time,
		Event:   e.Event,
		Session: e.Session,
		ID:      e.ID,
		Type:    e.Type,
		Target:  e.Target,
		OK:      e.OK,
		Error:   e.Error,
		Skipped: e.Skipped,
		MS:      e.MS,
		Output:  e.Output,
	}
}

func mapAlertLogEntries(in []client.AlertLogEntry) []schema.AlertLogEntry {
	out := make([]schema.AlertLogEntry, len(in))
	for i, e := range in {
		out[i] = mapAlertLogEntry(e)
	}
	return out
}

func mapAlertLogItems(in []client.AlertLogEntry) []schema.AlertLogItem {
	entries := mapAlertLogEntries(in)
	out := make([]schema.AlertLogItem, len(entries))
	for i, e := range entries {
		out[i] = schema.AlertLogItem{
			V:       schema.Version,
			Time:    e.Time,
			Event:   e.Event,
			Session: e.Session,
			ID:      e.ID,
			Type:    e.Type,
			Target:  e.Target,
			OK:      e.OK,
			Error:   e.Error,
			Skipped: e.Skipped,
			MS:      e.MS,
			Output:  e.Output,
		}
	}
	return out
}
