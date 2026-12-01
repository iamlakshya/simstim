package cli

import (
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/schema"
)

func mapPolicyRule(r api.PolicyRule) schema.PolicyRule { return engine.MapPolicyRule(r) }

func mapPolicySnapshot(snap api.PolicySnapshot) schema.PolicySnapshot {
	return engine.MapPolicySnapshot(snap)
}

func mapPolicyRuleResult(res api.PolicyRuleResult) schema.PolicyRuleResult {
	snap := mapPolicySnapshot(res.Snapshot)
	return schema.PolicyRuleResult{
		V:        schema.Version,
		Rule:     mapPolicyRule(res.Rule),
		When:     res.When,
		Snapshot: &snap,
	}
}

func mapPolicyDecision(d grant.Decision) schema.PolicyDecision {
	return schema.PolicyDecision{
		V:         schema.Version,
		Action:    d.Action,
		Door:      d.Door,
		Target:    d.Target,
		RuleID:    d.RuleID,
		Rule:      d.Rule,
		Layer:     d.Layer,
		Reason:    d.Reason,
		Note:      d.Note,
		Locked:    d.Locked,
		IsUnknown: d.IsUnknown,
	}
}

func mapPolicyLogEntry(e api.PolicyLogEntry) schema.PolicyLogEntry {
	return schema.PolicyLogEntry{
		V:        schema.Version,
		Time:     e.Time,
		Event:    e.Event,
		Door:     api.PolicyLogEntryDoor(e),
		Session:  e.Session,
		Wall:     e.Wall,
		Driver:   e.Driver,
		Detail:   mapPolicyLogDetail(api.ParsePolicyLogDetail(e)),
		ExitCode: cloneIntPtr(e.ExitCode),
		Signal:   e.Signal,
		OOM:      e.OOM,
	}
}

func mapPolicyLogDetail(d *api.PolicyLogDetail) *schema.PolicyLogDetail {
	if d == nil {
		return nil
	}
	out := &schema.PolicyLogDetail{
		Decision:          d.Decision,
		Kind:              d.Kind,
		Host:              d.Host,
		Port:              d.Port,
		Mode:              d.Mode,
		Method:            d.Method,
		Path:              d.Path,
		Status:            d.Status,
		Rule:              d.Rule,
		Reason:            d.Reason,
		Target:            d.Target,
		HoldID:            d.HoldID,
		Secret:            d.Secret,
		Secrets:           slices.Clone(d.Secrets),
		Routes:            d.Routes,
		Route:             d.Route,
		Subscription:      d.Subscription,
		Minted:            d.Minted,
		UpBytes:           d.UpBytes,
		DownBytes:         d.DownBytes,
		UsageKind:         d.UsageKind,
		BudgetUsedBytes:   d.BudgetUsedBytes,
		BudgetLimitBytes:  d.BudgetLimitBytes,
		BudgetUsedTokens:  d.BudgetUsedTokens,
		BudgetLimitTokens: d.BudgetLimitTokens,
		Empty:             cloneBoolPtr(d.Empty),
		SizeBytes:         d.SizeBytes,
		Head:              d.Head,
		Repos:             slices.Clone(d.Repos),
		Key:               d.Key,
		Fingerprint:       d.Fingerprint,
		Algorithm:         d.Algorithm,
		HostKey:           d.HostKey,
		HostKeyType:       d.HostKeyType,
		Command:           d.Command,
		Agent:             d.Agent,
		File:              d.File,
		Children:          slices.Clone(d.Children),
		Name:              d.Name,
		Direction:         d.Direction,
		FrameType:         d.FrameType,
		Message:           d.Message,
	}
	if d.Tokens != nil {
		tok := mapTokenUsage(*d.Tokens)
		out.Tokens = &tok
	}
	return out
}

func mapPolicyPushUpdates(in []client.PolicyPushUpdate) []schema.PolicyPushUpdate {
	if len(in) == 0 {
		return nil
	}
	out := make([]schema.PolicyPushUpdate, len(in))
	for i, u := range in {
		out[i] = schema.PolicyPushUpdate{
			Host:       u.Host,
			SessionID:  u.SessionID,
			Session:    u.Session,
			LayersHash: u.LayersHash,
			NextStart:  slices.Clone(u.NextStart),
		}
	}
	return out
}

func mapPolicyPushFailures(in []client.PolicyPushFailure) []schema.PolicyPushFailure {
	if len(in) == 0 {
		return nil
	}
	out := make([]schema.PolicyPushFailure, len(in))
	for i, f := range in {
		out[i] = schema.PolicyPushFailure{
			Host:      f.Host,
			SessionID: f.SessionID,
			Session:   f.Session,
			Error:     f.Error,
		}
	}
	return out
}

func mapPolicyDiffs(in []client.SessionPolicyDiff) []schema.PolicyDiff {
	out := make([]schema.PolicyDiff, len(in))
	for i, d := range in {
		out[i] = schema.PolicyDiff{
			Host:          d.Host,
			SessionID:     d.SessionID,
			Session:       d.Session,
			ChangedLayers: slices.Clone(d.ChangedLayers),
			LiveChanges:   slices.Clone(d.LiveChanges),
			NextStart:     slices.Clone(d.NextStart),
			MergeError:    d.MergeError,
		}
	}
	return out
}

func mapLockdownHostResults(in []client.LockdownHostResult) []schema.LockdownHostResult {
	out := make([]schema.LockdownHostResult, len(in))
	for i, hr := range in {
		out[i] = schema.LockdownHostResult{
			Host:      hr.Host,
			Updated:   slices.Clone(hr.Updated),
			Failed:    slices.Clone(hr.Failed),
			Unreached: hr.Unreached,
			Error:     hr.Error,
		}
	}
	return out
}

func mapLearnedRules(in []learnedRule) []schema.LearnedRule {
	out := make([]schema.LearnedRule, len(in))
	for i, r := range in {
		out[i] = schema.LearnedRule{
			Target:  r.Target,
			Count:   r.Count,
			Sources: slices.Clone(r.Sources),
		}
	}
	return out
}
