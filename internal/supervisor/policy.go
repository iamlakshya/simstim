package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
)

func (s *Supervisor) enrichPolicySnapshot(snap api.PolicySnapshot) api.PolicySnapshot {
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	return host.EnrichPolicySnapshot(snap, &cp)
}

func (s *Supervisor) handlePolicyList(w *proto.Writer, req proto.Request) {
	if s.egress == nil {
		s.mu.Lock()
		cp := snapshotManifest(s.m)
		s.mu.Unlock()
		if len(cp.Layers) == 0 && cp.Policy == nil {
			_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{
				Code:    "no_egress",
				Message: "this session has no egress process",
				Hint:    "Start a walled session with network egress enabled.",
			}})
			return
		}
		res, _ := json.Marshal(host.PolicySnapshotFromManifest(&cp))
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	snap, err := s.egress.PolicySnapshot(ctx)
	cancel()
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
	}
	res, _ := json.Marshal(s.enrichPolicySnapshot(snap))
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}

func (s *Supervisor) handlePolicyCheck(w *proto.Writer, req proto.Request) {
	var a api.PolicyCheckArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{
			Code: "bad_request", Message: "invalid policy.check request", Hint: "Update the client.",
		}})
		return
	}
	door := strings.ToLower(strings.TrimSpace(a.Door))
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()

	if s.egress == nil || (door != api.DefaultPolicyDoor && door != string(api.DoorPush)) {
		dec := host.CheckPolicyManifest(&cp, a)
		res, _ := json.Marshal(dec)
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	dec, err := s.egress.PolicyCheck(ctx, a)
	cancel()
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
	}
	dec = host.EnrichPolicyDecision(dec, &cp)
	res, _ := json.Marshal(dec)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}

func (s *Supervisor) handlePolicyAdd(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	var a api.PolicyAddArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		fail("bad_request", "invalid policy.add request", "Update the client.")
		return
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "allow"
	}
	door := strings.ToLower(strings.TrimSpace(a.Door))
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	if len(a.Tools) > 0 && (door != api.DefaultPolicyDoor || action != "allow") {
		fail("bad_request", "--tools applies only to net allow rules", "Pass a model host with policy allow <host> --tools <name> --in <session>.")
		return
	}

	// Serialize every policy mutation against policy.replace / policy.lockdown
	// so manifest policy writes and egress reloads never interleave.
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	// Validate and prepare manifest layer persistence (checks locks first).
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	hasLayers := len(cp.Layers) > 0 || s.egress == nil || door == string(api.DoorPort)
	s.mu.Unlock()
	lockedDown := grant.HasLockdownLayer(cp.Layers)

	var manifestRule api.PolicyRule
	var tomlDoc string
	if hasLayers && a.HoldID == "" {
		var merr error
		manifestRule, tomlDoc, merr = host.ApplySessionRuleToManifest(&cp, a)
		if merr != nil {
			failPolicyError(w, req.ID, merr)
			return
		}
	}

	if s.egress == nil {
		if !hasLayers {
			fail("no_egress", "this session has no egress process", "Start a walled session with network egress enabled.")
			return
		}
		s.commitManifestPolicy(&cp)
		s.audit.Record(AuditEntry{Event: "policy_" + action, Session: s.id, Detail: policyAuditDetail(door, a.Target)})
		when := "now"
		if lockedDown && action == "allow" {
			when = "next_start"
		}
		out := api.PolicyRuleResult{
			Rule:     manifestRule,
			When:     when,
			Snapshot: host.PolicySnapshotFromManifest(&cp),
		}
		res, _ := json.Marshal(out)
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
		return
	}

	snap, err := s.applyLockedOrLivePolicyAdd(lockedDown, action, door, tomlDoc, a)
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
	}
	if hasLayers && a.HoldID == "" {
		s.commitManifestPolicy(&cp)
	}
	snap = s.enrichPolicySnapshot(snap)
	s.audit.Record(AuditEntry{Event: "policy_" + action, Session: s.id, Detail: policyAuditDetail(door, a.Target)})
	out := api.PolicyRuleResult{
		Rule:     buildAddedPolicyRule(snap, manifestRule, action, door, a),
		When:     policyAddWhen(lockedDown, action, door),
		Snapshot: snap,
	}
	res, _ := json.Marshal(out)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}

func (s *Supervisor) applyLockedOrLivePolicyAdd(lockedDown bool, action, door, tomlDoc string, a api.PolicyAddArgs) (api.PolicySnapshot, error) {
	if !lockedDown || action != "allow" {
		return s.applyEgressPolicyAdd(action, door, a)
	}
	if a.HoldID != "" {
		return api.PolicySnapshot{}, &proto.Error{
			Code:    "policy_locked",
			Message: "lockdown is active; session allows are paused",
			Hint:    brand.Name + " policy lockdown --off",
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if tomlDoc != "" {
		if err := s.egress.Reload(ctx, tomlDoc); err != nil {
			return api.PolicySnapshot{}, err
		}
	}
	return s.egress.PolicySnapshot(ctx)
}

func buildAddedPolicyRule(snap api.PolicySnapshot, manifestRule api.PolicyRule, action, door string, a api.PolicyAddArgs) api.PolicyRule {
	addedRule := findAddedRule(snap, action, door, a.Target, len(a.Tools) > 0)
	if len(a.Tools) > 0 && len(addedRule.Tools) == 0 {
		addedRule = api.PolicyRule{
			ID:     api.PolicyRuleID("session", "", "allow", door, strings.ToLower(strings.TrimSpace(a.Target)), "tools="+strings.Join(a.Tools, ",")),
			Action: "allow",
			Door:   door,
			Target: strings.TrimSpace(a.Target),
			Layer:  "session",
			Tools:  append([]string(nil), a.Tools...),
		}
	}
	if manifestRule.ID != "" {
		addedRule.ID = manifestRule.ID
		addedRule.Door = manifestRule.Door
		addedRule.ExpiresAt = manifestRule.ExpiresAt
		if len(addedRule.Tools) == 0 && len(manifestRule.Tools) > 0 {
			addedRule.Tools = append([]string(nil), manifestRule.Tools...)
		}
	}
	return addedRule
}

func policyAuditDetail(door, target string) string {
	detail := api.CleanText(target, 200)
	if door != api.DefaultPolicyDoor {
		return door + ":" + detail
	}
	return detail
}

func policyAddWhen(lockedDown bool, action, door string) string {
	if lockedDown && action == "allow" {
		return "next_start"
	}
	if door != string(api.DoorNet) && door != string(api.DoorPush) && door != string(api.DoorPort) {
		return "next_start"
	}
	return "now"
}

func (s *Supervisor) applyEgressPolicyAdd(action, door string, a api.PolicyAddArgs) (api.PolicySnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if door == string(api.DoorPush) {
		switch action {
		case "allow":
			return s.egress.AllowPushWithSnapshot(ctx, a.Target)
		case "deny":
			return s.egress.DenyPushWithSnapshot(ctx, a.Target)
		default:
			return api.PolicySnapshot{}, &proto.Error{Code: "bad_request", Message: fmt.Sprintf("unknown policy action %q", a.Action), Hint: "Use allow or deny."}
		}
	}
	if door != api.DefaultPolicyDoor {
		return s.egress.PolicySnapshot(ctx)
	}
	if len(a.Tools) > 0 {
		return s.egress.AllowToolsWithSnapshot(ctx, a.Target, a.Tools)
	}
	switch action {
	case "allow":
		switch {
		case a.HoldID != "" && a.Once:
			return s.egress.AnswerHold(ctx, a.HoldID, "once")
		case a.HoldID != "":
			return s.egress.AnswerHold(ctx, a.HoldID, "session")
		default:
			return s.egress.AllowWithOptions(ctx, egress.TargetArgs{
				Target:    a.Target,
				Once:      a.Once,
				Count:     a.Count,
				ExpiresAt: a.ExpiresAt,
			})
		}
	case "deny":
		return s.egress.DenyWithSnapshot(ctx, a.Target)
	default:
		return api.PolicySnapshot{}, &proto.Error{Code: "bad_request", Message: fmt.Sprintf("unknown policy action %q", a.Action), Hint: "Use allow or deny."}
	}
}

func (s *Supervisor) handlePolicyRemove(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	var a api.PolicyRemoveArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		fail("bad_request", "invalid policy.rm request", "Update the client.")
		return
	}

	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	s.mu.Lock()
	cp := snapshotManifest(s.m)
	hasLayers := len(cp.Layers) > 0
	s.mu.Unlock()

	if s.egress == nil {
		if !hasLayers {
			fail("no_egress", "this session has no egress process", "Start a walled session with network egress enabled.")
			return
		}
		if _, _, err := host.RemoveSessionRuleFromManifest(&cp, a.Target); err != nil {
			failPolicyError(w, req.ID, err)
			return
		}
		s.commitManifestPolicy(&cp)
		s.audit.Record(AuditEntry{Event: "policy_rm", Session: s.id, Detail: api.CleanText(a.Target, 200)})
		res, _ := json.Marshal(host.PolicySnapshotFromManifest(&cp))
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
		return
	}

	var manifestRemoved bool
	var tomlDoc string
	if hasLayers {
		if _, doc, rerr := host.RemoveSessionRuleFromManifest(&cp, a.Target); rerr == nil {
			manifestRemoved = true
			tomlDoc = doc
		}
	}
	lockedDown := grant.HasLockdownLayer(cp.Layers)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var snap api.PolicySnapshot
	var err error
	if lockedDown && manifestRemoved && tomlDoc != "" {
		err = s.egress.Reload(ctx, tomlDoc)
		if err == nil {
			snap, err = s.egress.PolicySnapshot(ctx)
		}
	} else {
		snap, err = s.egress.RemoveRule(ctx, a.Target)
		if err != nil && manifestRemoved && tomlDoc != "" {
			// Rule came from the session layer persisted in manifest; reload egress.
			if rerr := s.egress.Reload(ctx, tomlDoc); rerr == nil {
				if !lockedDown {
					replayTimedSessionGrants(ctx, s.egress, cp.Layers)
				}
				snap, err = s.egress.PolicySnapshot(ctx)
			}
		}
	}
	cancel()
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
	}
	if manifestRemoved {
		s.commitManifestPolicy(&cp)
	}
	s.audit.Record(AuditEntry{Event: "policy_rm", Session: s.id, Detail: api.CleanText(a.Target, 200)})
	res, _ := json.Marshal(s.enrichPolicySnapshot(snap))
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}

func (s *Supervisor) handlePolicyRefuse(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	if s.egress == nil {
		fail("no_egress", "this session has no egress process", "Start a walled session with network egress enabled.")
		return
	}
	var a api.PolicyRefuseArgs
	if err := json.Unmarshal(req.Args, &a); err != nil || strings.TrimSpace(a.HoldID) == "" {
		fail("bad_request", "a held request ID is required", "List held requests with policy ls.")
		return
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	snap, err := s.egress.RefuseHold(ctx, a.HoldID)
	cancel()
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
	}
	s.audit.Record(AuditEntry{Event: "policy_refuse", Session: s.id, Detail: api.CleanText(a.HoldID, 64)})
	res, _ := json.Marshal(s.enrichPolicySnapshot(snap))
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}

func (s *Supervisor) handleHoldAnswer(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	if s.egress == nil {
		fail("no_egress", "this session has no egress process", "Start a walled session with network egress enabled.")
		return
	}
	var a api.HoldAnswerArgs
	if err := json.Unmarshal(req.Args, &a); err != nil || strings.TrimSpace(a.HoldID) == "" {
		fail("bad_request", "hold_id and action are required", "List held requests with policy ls.")
		return
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.mu.Lock()
	lockedDown := grant.HasLockdownLayer(s.m.Layers)
	s.mu.Unlock()
	if lockedDown && !strings.EqualFold(strings.TrimSpace(a.Action), "refuse") {
		fail("policy_locked", "lockdown is active; session allows are paused", brand.Name+" policy lockdown --off")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	snap, err := s.egress.AnswerHold(ctx, a.HoldID, a.Action)
	cancel()
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
	}
	s.audit.Record(AuditEntry{Event: "hold_" + api.CleanText(a.Action, 16), Session: s.id, Detail: api.CleanText(a.HoldID, 64)})
	res, _ := json.Marshal(s.enrichPolicySnapshot(snap))
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}

func (s *Supervisor) commitManifestPolicy(cp *host.Manifest) {
	s.mu.Lock()
	s.m.Layers = cp.Layers
	s.m.Policy = cp.Policy
	s.m.Wall = cp.Wall
	if len(cp.RepoSections) > 0 {
		s.m.RepoSections = cp.RepoSections
	}
	if cp.Usage != nil {
		s.m.Usage = cp.Usage
	}
	s.mu.Unlock()
	_ = s.save(false)
	s.syncPolicyPorts(cp, true)
}

func replayTimedSessionGrants(ctx context.Context, eg *egress.Client, layers []api.Layer) {
	if eg == nil {
		return
	}
	now := time.Now()
	for _, l := range layers {
		if l.Kind != api.LayerSession {
			continue
		}
		for _, r := range l.Rules {
			if r.Door != string(api.DoorNet) || r.Action != "allow" || r.Once || r.ExpiresAt == nil {
				continue
			}
			if !now.Before(*r.ExpiresAt) {
				continue
			}
			_, _ = eg.AllowWithOptions(ctx, egress.TargetArgs{
				Target:    r.Target,
				ExpiresAt: r.ExpiresAt,
			})
		}
	}
}

func failPolicyError(w *proto.Writer, id uint64, err error) {
	var pe *proto.Error
	if errors.As(err, &pe) && pe != nil {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: id, Error: pe})
		return
	}
	_ = w.WriteJSON(proto.TResponse, proto.Response{
		ID:    id,
		Error: &proto.Error{Code: "policy_failed", Message: err.Error(), Hint: "Check the session policy and try again."},
	})
}

func findAddedRule(snap api.PolicySnapshot, action, door, target string, wantTools bool) api.PolicyRule {
	want := strings.TrimSpace(target)
	if door == string(api.DoorPush) {
		if _, _, canon, err := api.NormalizePushRepo(want); err == nil {
			want = canon
		}
	}
	for i := len(snap.Rules) - 1; i >= 0; i-- {
		r := snap.Rules[i]
		rDoor := r.Door
		if rDoor == "" {
			rDoor = api.DefaultPolicyDoor
		}
		if r.Action == action && rDoor == door && r.Layer == "session" && (len(r.Tools) > 0) == wantTools && strings.EqualFold(r.Target, want) {
			return r
		}
	}
	return api.PolicyRule{Action: action, Door: door, Target: want, Layer: "session"}
}
