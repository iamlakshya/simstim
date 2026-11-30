package cli

import (
	"maps"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/schema"
)

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	cp := *t
	return &cp
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func cloneFloat64Ptr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func mapWall(w *api.WallInfo) *schema.Wall {
	if w == nil {
		return nil
	}
	return &schema.Wall{
		Level:             w.Level,
		NextLevel:         w.NextLevel,
		Driver:            w.Driver,
		Version:           w.Version,
		Floor:             w.Floor,
		DowngradedFrom:    w.DowngradedFrom,
		Preset:            w.Preset,
		PackageManagers:   w.PackageManagers,
		MinReleaseAge:     w.MinReleaseAge,
		Image:             w.Image,
		ImageDigest:       w.ImageDigest,
		System:            w.System,
		Docker:            w.Docker,
		Sudo:              w.Sudo,
		GuestHome:         w.GuestHome,
		WorkspaceGuest:    w.WorkspaceGuest,
		Checkpoints:       w.Checkpoints,
		CheckpointsPaused: w.CheckpointsPaused,
		CheckpointsOff:    w.CheckpointsOff,
		MemoryKept:        w.MemoryKept,
	}
}

func mapTokenUsage(u api.TokenUsage) schema.TokenUsage {
	return schema.TokenUsage{
		Model:               u.Model,
		InputTokens:         u.InputTokens,
		CacheCreationTokens: u.CacheCreationTokens,
		CacheReadTokens:     u.CacheReadTokens,
		OutputTokens:        u.OutputTokens,
		ReasoningTokens:     u.ReasoningTokens,
		TotalTokens:         u.TotalTokens,
		WebSearchRequests:   u.WebSearchRequests,
		Estimated:           u.Estimated,
		Requests:            u.Requests,
		EstimatedRequests:   u.EstimatedRequests,
	}
}

func mapSessionUsage(u *api.SessionUsage) *schema.SessionUsage {
	if u == nil {
		return nil
	}
	out := &schema.SessionUsage{
		Total:  mapTokenUsage(u.Total),
		Budget: u.Budget,
	}
	if len(u.ByModel) > 0 {
		out.ByModel = make(map[string]schema.TokenUsage, len(u.ByModel))
		for k, v := range u.ByModel {
			out.ByModel[k] = mapTokenUsage(v)
		}
	}
	return out
}

// sessionObject maps a session to the public schema.Session output type
// (cli-spec 7.1): its host, immutable host/ID address, and every set field.
func sessionObject(host string, s client.Session) schema.Session {
	return schema.Session{
		V:              schema.Version,
		Address:        host + "/" + s.ID,
		Agent:          s.Agent,
		Alive:          s.Alive,
		BoundSecrets:   slices.Clone(s.BoundSecrets),
		Claimed:        s.Claimed,
		Cols:           s.Cols,
		CopiesPending:  s.CopiesPending,
		CPUPercent:     cloneFloat64Ptr(s.CPUPercent),
		CPUs:           s.CPUs,
		CreatedAt:      optTime(s.CreatedAt),
		Cwd:            s.Cwd,
		DebugUntil:     cloneTimePtr(s.DebugUntil),
		DecoyDetail:    s.DecoyDetail,
		DecoyUsed:      s.DecoyUsed,
		DiskMax:        s.DiskMax,
		ExitCode:       cloneIntPtr(s.ExitCode),
		ExposedSecrets: slices.Clone(s.ExposedSecrets),
		ForkOf:         s.ForkOf,
		ForkOfName:     s.ForkOfName,
		FullScreen:     s.FullScreen,
		Held:           slices.Clone(s.Held),
		Host:           host,
		HostVersion:    s.HostVersion,
		ID:             s.ID,
		LastActivityAt: optTime(s.LastActivityAt),
		LastAttachedAt: optTime(s.LastAttachedAt),
		LayersHash:     s.LayersHash,
		LeftOnLaptop:   slices.Clone(s.LeftOnLaptop),
		Lockdown:       s.Lockdown,
		MaxRunSeconds:  s.MaxRunSeconds,
		MemoryCurrent:  s.MemoryCurrent,
		MemoryMax:      s.MemoryMax,
		MissingSecrets: slices.Clone(s.MissingSecrets),
		Name:           s.Name,
		Notes:          slices.Clone(s.Notes),
		OOM:            s.OOM,
		PlaceReason:    s.PlaceReason,
		PlacedBy:       s.PlacedBy,
		Ports:          slices.Clone(s.Ports),
		Profile:        s.Profile,
		Reason:         s.Reason,
		RemoveOnExit:   s.RemoveOnExit,
		Repo:           s.Repo,
		RepoSections:   slices.Clone(s.RepoSections),
		Rows:           s.Rows,
		SandboxOf:      s.SandboxOf,
		Secrets:        slices.Clone(s.Secrets),
		SeedRepos:      slices.Clone(s.SeedRepos),
		Signal:         s.Signal,
		Since:          optTime(s.Since),
		Source:         s.Source,
		SSHKeys:        slices.Clone(s.SSHKeys),
		State:          s.State,
		Task:           s.Task,
		Unit:           s.Unit,
		Unknown:        s.Unknown,
		Usage:          mapSessionUsage(s.Usage),
		Wall:           mapWall(s.Wall),
	}
}

func mapSessionItem(host string, s client.Session) schema.SessionItem {
	full := sessionObject(host, s)
	return schema.SessionItem{
		Address:        full.Address,
		Agent:          full.Agent,
		Alive:          full.Alive,
		BoundSecrets:   full.BoundSecrets,
		Claimed:        full.Claimed,
		Cols:           full.Cols,
		CopiesPending:  full.CopiesPending,
		CPUPercent:     full.CPUPercent,
		CPUs:           full.CPUs,
		CreatedAt:      full.CreatedAt,
		Cwd:            full.Cwd,
		DebugUntil:     full.DebugUntil,
		DecoyDetail:    full.DecoyDetail,
		DecoyUsed:      full.DecoyUsed,
		DiskMax:        full.DiskMax,
		ExitCode:       full.ExitCode,
		ExposedSecrets: full.ExposedSecrets,
		ForkOf:         full.ForkOf,
		ForkOfName:     full.ForkOfName,
		FullScreen:     full.FullScreen,
		Held:           full.Held,
		Host:           full.Host,
		HostVersion:    full.HostVersion,
		ID:             full.ID,
		LastActivityAt: full.LastActivityAt,
		LastAttachedAt: full.LastAttachedAt,
		LayersHash:     full.LayersHash,
		LeftOnLaptop:   full.LeftOnLaptop,
		Lockdown:       full.Lockdown,
		MaxRunSeconds:  full.MaxRunSeconds,
		MemoryCurrent:  full.MemoryCurrent,
		MemoryMax:      full.MemoryMax,
		MissingSecrets: full.MissingSecrets,
		Name:           full.Name,
		Notes:          full.Notes,
		OOM:            full.OOM,
		PlaceReason:    full.PlaceReason,
		PlacedBy:       full.PlacedBy,
		Ports:          full.Ports,
		Profile:        full.Profile,
		Reason:         full.Reason,
		RemoveOnExit:   full.RemoveOnExit,
		Repo:           full.Repo,
		RepoSections:   full.RepoSections,
		Rows:           full.Rows,
		SandboxOf:      full.SandboxOf,
		Secrets:        full.Secrets,
		SeedRepos:      full.SeedRepos,
		Signal:         full.Signal,
		Since:          full.Since,
		Source:         full.Source,
		SSHKeys:        full.SSHKeys,
		State:          full.State,
		Task:           full.Task,
		Unit:           full.Unit,
		Unknown:        full.Unknown,
		Usage:          full.Usage,
		Wall:           full.Wall,
	}
}

func mapSessionEntry(s client.Session) schema.SessionEntry {
	return schema.SessionEntry{
		ID:             s.ID,
		Name:           s.Name,
		Agent:          s.Agent,
		Cwd:            s.Cwd,
		State:          s.State,
		Source:         s.Source,
		Since:          s.Since,
		Reason:         s.Reason,
		ExitCode:       cloneIntPtr(s.ExitCode),
		Signal:         s.Signal,
		OOM:            s.OOM,
		CreatedAt:      s.CreatedAt,
		LastActivityAt: s.LastActivityAt,
		LastAttachedAt: s.LastAttachedAt,
		Alive:          s.Alive,
		Unit:           s.Unit,
		MemoryMax:      s.MemoryMax,
		MemoryCurrent:  s.MemoryCurrent,
		CPUPercent:     cloneFloat64Ptr(s.CPUPercent),
		CPUs:           s.CPUs,
		DiskMax:        s.DiskMax,
		SeedRepos:      slices.Clone(s.SeedRepos),
		CopiesPending:  s.CopiesPending,
		HostVersion:    s.HostVersion,
		Cols:           s.Cols,
		Rows:           s.Rows,
		FullScreen:     s.FullScreen,
		MissingSecrets: slices.Clone(s.MissingSecrets),
		Secrets:        slices.Clone(s.Secrets),
		BoundSecrets:   slices.Clone(s.BoundSecrets),
		ExposedSecrets: slices.Clone(s.ExposedSecrets),
		SSHKeys:        slices.Clone(s.SSHKeys),
		DebugUntil:     cloneTimePtr(s.DebugUntil),
		Wall:           mapWall(s.Wall),
		LayersHash:     s.LayersHash,
		Lockdown:       s.Lockdown,
		Claimed:        s.Claimed,
		Ports:          slices.Clone(s.Ports),
		Usage:          mapSessionUsage(s.Usage),
		SandboxOf:      s.SandboxOf,
		ForkOf:         s.ForkOf,
		ForkOfName:     s.ForkOfName,
		Task:           s.Task,
		MaxRunSeconds:  s.MaxRunSeconds,
		RemoveOnExit:   s.RemoveOnExit,
		Held:           slices.Clone(s.Held),
		Unknown:        s.Unknown,
		Profile:        s.Profile,
		Repo:           s.Repo,
		RepoSections:   slices.Clone(s.RepoSections),
		Notes:          slices.Clone(s.Notes),
		LeftOnLaptop:   slices.Clone(s.LeftOnLaptop),
		PlacedBy:       s.PlacedBy,
		PlaceReason:    s.PlaceReason,
		DecoyUsed:      s.DecoyUsed,
		DecoyDetail:    s.DecoyDetail,
	}
}

func mapHostSessionsList(results []hostSessions) []schema.HostSessions {
	out := make([]schema.HostSessions, len(results))
	for i, r := range results {
		entries := make([]schema.SessionEntry, len(r.Sessions))
		for j, s := range r.Sessions {
			entries[j] = mapSessionEntry(s)
		}
		out[i] = schema.HostSessions{
			V:        schema.Version,
			Host:     r.Host,
			Sessions: entries,
			Error:    r.Error,
		}
	}
	return out
}

func mapPortsResult(host, session, id string, ports []api.Port) schema.PortsResult {
	out := make([]schema.Port, len(ports))
	for i, p := range ports {
		out[i] = schema.Port{
			Port:    p.Port,
			Address: p.Address,
			PID:     p.PID,
			Process: p.Process,
			Claimed: p.Claimed,
			Granted: p.Granted,
			Socket:  p.Socket,
		}
	}
	return schema.PortsResult{
		V:       schema.Version,
		Host:    host,
		ID:      id,
		Ports:   out,
		Session: session,
	}
}

func mapWatchEvent(ev api.WatchEvent) schema.Event {
	return schema.Event{
		V:        schema.Version,
		Event:    ev.Event,
		Host:     ev.Host,
		Session:  ev.Session,
		Name:     ev.Name,
		Agent:    ev.Agent,
		Time:     ev.Time,
		State:    ev.State,
		Prev:     ev.Prev,
		Reason:   ev.Reason,
		Detail:   ev.Detail,
		ExitCode: cloneIntPtr(ev.ExitCode),
		Signal:   ev.Signal,
		OOM:      ev.OOM,
		TurnMS:   ev.TurnMS,
		Target:   ev.Target,
	}
}

func mapSessionLogEntry(e api.SessionLogEntry) schema.SessionLogEntry {
	return schema.SessionLogEntry{
		V:       schema.Version,
		Time:    e.Time,
		Source:  e.Source,
		Level:   e.Level,
		Message: e.Message,
		Fields:  cloneStringMap(e.Fields),
	}
}

func mapPruneHosts(results []pruneHostJSON) []schema.PruneHostResult {
	out := make([]schema.PruneHostResult, len(results))
	for i, r := range results {
		items := make([]schema.PruneSession, len(r.Sessions))
		for j, s := range r.Sessions {
			items[j] = schema.PruneSession{
				ID:              s.ID,
				Name:            s.Name,
				Agent:           s.Agent,
				State:           s.State,
				StoppedAt:       optTime(s.StoppedAt),
				UnpulledCommits: s.UnpulledCommits,
				Action:          s.Action,
				Reason:          s.Reason,
				Error:           s.Error,
			}
		}
		out[i] = schema.PruneHostResult{
			V:             schema.Version,
			Host:          r.Host,
			DryRun:        r.DryRun,
			Sessions:      items,
			RemovedImages: slices.Clone(r.RemovedImages),
			Error:         r.Error,
		}
	}
	return out
}

func cloneStringSliceMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = slices.Clone(v)
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	return maps.Clone(in)
}
