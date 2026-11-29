package supervisor

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/proto"
)

// handlePolicyReplace replaces config layers (all, host, repo, profile) and/or
// toggles the lockdown layer atomically with hash CAS ordering (spec 8.8).
func (s *Supervisor) handlePolicyReplace(w *proto.Writer, req proto.Request) {
	fail := func(code, msg, hint string) {
		_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, Error: &proto.Error{Code: code, Message: msg, Hint: hint}})
	}
	var a api.PolicyReplaceArgs
	if err := json.Unmarshal(req.Args, &a); err != nil {
		fail("bad_request", "invalid policy.replace request", "Update the client.")
		return
	}

	// Serialise policy.replace calls so hash CAS check, egress reload and
	// manifest commit never interleave across concurrent clients.
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()

	nextStart, tomlDoc, err := host.ReplaceConfigLayersInManifest(&cp, a)
	if err != nil {
		failPolicyError(w, req.ID, err)
		return
	}

	var snap api.PolicySnapshot
	if s.egress != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		rerr := s.egress.Reload(ctx, tomlDoc)
		if rerr == nil {
			if !grant.HasLockdownLayer(cp.Layers) {
				replayTimedSessionGrants(ctx, s.egress, cp.Layers)
			}
			snap, rerr = s.egress.PolicySnapshot(ctx)
		}
		cancel()
		if rerr != nil {
			failPolicyError(w, req.ID, rerr)
			return
		}
	}

	s.commitManifestPolicy(&cp)
	if s.egress != nil {
		snap = s.enrichPolicySnapshot(snap)
	} else {
		snap = host.PolicySnapshotFromManifest(&cp)
	}

	layersHash := ""
	if cp.Policy != nil {
		layersHash = cp.Policy.LayersHash
	}
	evName := "policy_replace"
	detail := layersHash
	if len(detail) > 12 {
		detail = detail[:12]
	}
	if a.Lockdown != nil {
		if *a.Lockdown {
			evName = "lockdown_on"
			detail = "lockdown enabled"
		} else {
			evName = "lockdown_off"
			detail = "lockdown lifted"
		}
	}
	s.audit.Record(AuditEntry{Event: evName, Session: s.id, Detail: detail})

	out := api.PolicyReplaceResult{
		ID:         s.id,
		LayersHash: layersHash,
		NextStart:  nextStart,
		Lockdown:   grant.HasLockdownLayer(cp.Layers),
		Snapshot:   snap,
	}
	res, _ := json.Marshal(out)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: req.ID, OK: true, Result: res})
}
