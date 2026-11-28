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
	if a.Door != "" && a.Door != api.DefaultPolicyDoor {
		fail("bad_request", fmt.Sprintf("unsupported policy door %q", a.Door), "Use the net door.")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var (
		snap api.PolicySnapshot
		err  error
	)
	switch action {
	case "allow":
		switch {
		case a.HoldID != "" && a.Once:
			snap, err = s.egress.AnswerHold(ctx, a.HoldID, "once")
		case a.HoldID != "":
			snap, err = s.egress.AnswerHold(ctx, a.HoldID, "session")
		default:
			snap, err = s.egress.AllowWithSnapshot(ctx, a.Target, a.Once, a.Count)
		}
	case "deny":
		snap, err = s.egress.DenyWithSnapshot(ctx, a.Target)
	default:
		fail("bad_request", fmt.Sprintf("unknown policy action %q", a.Action), "Use allow or deny.")
		return
	}
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
	}
	snap = s.enrichPolicySnapshot(snap)
	s.audit.Record(AuditEntry{Event: "policy_" + action, Session: s.id, Detail: api.CleanText(a.Target, 200)})
	out := api.PolicyRuleResult{
		Rule:     findAddedRule(snap, action, a.Target),
		Snapshot: snap,
	}
	res, _ := json.Marshal(out)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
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

func findAddedRule(snap api.PolicySnapshot, action, target string) api.PolicyRule {
	for i := len(snap.Rules) - 1; i >= 0; i-- {
		r := snap.Rules[i]
		if r.Action == action && r.Layer == "session" && strings.EqualFold(r.Target, strings.TrimSpace(target)) {
			return r
		}
	}
	return api.PolicyRule{Action: action, Door: api.DefaultPolicyDoor, Target: strings.TrimSpace(target), Layer: "session"}
}
