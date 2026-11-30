package cli

import (
	"maps"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/schema"
)

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func cloneIntPtr(p *int) *int {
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

func mapTokenUsage(u api.TokenUsage) schema.TokenUsage {
	return engine.MapTokenUsage(u)
}

// sessionObject maps a session to the public schema.Session output type
// (cli-spec 7.1): its host, immutable host/ID address, and every set field.
func sessionObject(host string, s client.Session) schema.Session {
	return engine.MapSession(host, s)
}

func mapSessionItem(host string, s client.Session) schema.SessionItem {
	return engine.MapSessionItem(host, s)
}

func mapSessionEntry(s client.Session) schema.SessionEntry {
	return engine.MapSessionEntry(s)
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
	return engine.MapWatchEvent(ev)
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

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	return maps.Clone(in)
}
