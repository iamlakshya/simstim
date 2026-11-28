package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func (s *Supervisor) enrichPolicySnapshot(snap api.PolicySnapshot) api.PolicySnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.Version == 0 {
		snap.Version = api.PolicySnapshotVersion
	}
	if snap.Revision == 0 {
		snap.Revision = 1
	}
	if s.m != nil {
		if s.m.Name != "" {
			snap.Session = s.m.Name
		} else if snap.Session == "" {
			snap.Session = s.id
		}
		if s.m.Wall != nil {
			snap.Level = s.m.Wall.Level
			if snap.Preset == "" {
				snap.Preset = s.m.Wall.Preset
			}
			snap.Profile = s.m.Wall.Profile
			snap.Repo = s.m.Wall.Repo
		}
	}
	return snap
}

func (s *Supervisor) handlePolicyList(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	if s.egress == nil {
		fail("no_egress", "this session has no egress process", "Start a walled session with network egress enabled.")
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

func (s *Supervisor) handlePolicyAdd(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	if s.egress == nil {
		fail("no_egress", "this session has no egress process", "Start a walled session with network egress enabled.")
		return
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
	if door != api.DefaultPolicyDoor && door != string(api.DoorPush) {
		fail("bad_request", fmt.Sprintf("unsupported policy door %q", a.Door), "Use the net or push door.")
		return
	}
	if len(a.Tools) > 0 && (door != api.DefaultPolicyDoor || action != "allow") {
		fail("bad_request", "--tools applies only to net allow rules", "Pass a model host with policy allow <host> --tools <name> --in <session>.")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := s.applySessionPolicyAdd(ctx, action, door, a)
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
	}
	snap = s.enrichPolicySnapshot(snap)
	detail := api.CleanText(a.Target, 200)
	if door != api.DefaultPolicyDoor {
		detail = door + ":" + detail
	}
	s.audit.Record(AuditEntry{Event: "policy_" + action, Session: s.id, Detail: detail})
	rule := findAddedRule(snap, action, door, a.Target, len(a.Tools) > 0)
	if len(a.Tools) > 0 && len(rule.Tools) == 0 {
		rule = api.PolicyRule{
			ID:     api.PolicyRuleID("session", "", "allow", door, strings.ToLower(strings.TrimSpace(a.Target)), "tools="+strings.Join(a.Tools, ",")),
			Action: "allow",
			Door:   door,
			Target: strings.TrimSpace(a.Target),
			Layer:  "session",
			Tools:  append([]string(nil), a.Tools...),
		}
	}
	out := api.PolicyRuleResult{
		Rule:     rule,
		Snapshot: snap,
	}
	res, _ := json.Marshal(out)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}

func (s *Supervisor) applySessionPolicyAdd(ctx context.Context, action, door string, a api.PolicyAddArgs) (api.PolicySnapshot, error) {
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
			return s.egress.AllowWithSnapshot(ctx, a.Target, a.Once, a.Count)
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
	if s.egress == nil {
		fail("no_egress", "this session has no egress process", "Start a walled session with network egress enabled.")
		return
	}
	var a api.PolicyRemoveArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		fail("bad_request", "invalid policy.rm request", "Update the client.")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	snap, err := s.egress.RemoveRule(ctx, a.Target)
	cancel()
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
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
