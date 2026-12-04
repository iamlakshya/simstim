package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/egress"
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
		var rerr error
		snap, rerr = s.reloadPolicyAndReplay(tomlDoc, cp.Layers, grant.HasLockdownLayer(cp.Layers))
		if rerr != nil {
			failPolicyError(w, req.ID, rerr)
			return
		}
	}

	if cerr := s.commitManifestPolicy(&cp); cerr != nil {
		failPolicyError(w, req.ID, cerr)
		return
	}
	if s.egress != nil {
		var eerr error
		snap, eerr = s.enrichPolicySnapshot(snap)
		if eerr != nil {
			failPolicyError(w, req.ID, eerr)
			return
		}
	} else {
		var perr error
		snap, perr = host.PolicySnapshotFromManifest(&cp)
		if perr != nil {
			failPolicyError(w, req.ID, perr)
			return
		}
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

func (s *Supervisor) commitManifestPolicy(cp *host.Manifest) error {
	return s.commitManifestPolicyWithLayers(cp, true)
}

func (s *Supervisor) commitManifestPolicyWithLayers(cp *host.Manifest, updateLayers bool) error {
	s.mu.Lock()
	s.mergeManifestPolicyLocked(cp, updateLayers)
	s.mu.Unlock()
	saveErr := s.saveOrMarkDirty()
	if updateLayers {
		s.syncPolicyPorts(cp, saveErr == nil)
	}
	if saveErr != nil {
		return &proto.Error{
			Code:    "save_failed",
			Message: fmt.Sprintf("policy updated in memory, but saving the session manifest failed: %v", saveErr),
			Hint:    "Check disk space and permissions in the state folder, then retry.",
		}
	}
	return nil
}

// mergeManifestPolicyLocked applies only policy-owned fields from cp onto the
// live manifest so concurrent token usage totals and runtime Wall state
// (checkpoints, extra agents, slot assignment, memory snapshot flags) survive
// across egress round trips. Caller holds s.mu.
func (s *Supervisor) mergeManifestPolicyLocked(cp *host.Manifest, updateLayers bool) {
	if updateLayers {
		s.m.Layers = cp.Layers
		s.m.Policy = cp.Policy
		if len(cp.RepoSections) > 0 {
			s.m.RepoSections = cp.RepoSections
		}
	}
	if cp.Wall != nil {
		var wCopy host.WallRecord
		if s.m.Wall != nil {
			wCopy = *s.m.Wall
		} else {
			wCopy = *cp.Wall
		}
		wCopy.Preset = cp.Wall.Preset
		wCopy.Unknown = cp.Wall.Unknown
		wCopy.NetworkLAN = cp.Wall.NetworkLAN
		wCopy.Decoys = cp.Wall.Decoys
		wCopy.MinReleaseAge = cp.Wall.MinReleaseAge
		wCopy.UploadBudget = cp.Wall.UploadBudget
		wCopy.Hold = cp.Wall.Hold
		wCopy.AskOpen = cp.Wall.AskOpen
		wCopy.ModelBudget = cp.Wall.ModelBudget
		wCopy.PolicyTOML = cp.Wall.PolicyTOML
		s.m.Wall = &wCopy
	}
	var (
		hasBudget bool
		newBudget int64
	)
	if cp.Wall != nil {
		hasBudget = true
		newBudget = cp.Wall.ModelBudget
	} else if cp.Usage != nil {
		hasBudget = true
		newBudget = cp.Usage.Budget
	}
	if hasBudget && (newBudget > 0 || s.m.Usage != nil) {
		next := s.m.Usage.Clone()
		if next == nil {
			next = &api.SessionUsage{}
		}
		next.Budget = newBudget
		s.m.Usage = next
		if newBudget == 0 || next.Total.TotalTokens < newBudget {
			s.budgetAlerted = false
			s.budgetAlertLimit = 0
		}
	}
}

func (s *Supervisor) enrichPolicySnapshot(snap api.PolicySnapshot) (api.PolicySnapshot, error) {
	s.mu.Lock()
	cp := snapshotManifest(s.m)
	s.mu.Unlock()
	return host.EnrichPolicySnapshot(snap, &cp)
}

func (s *Supervisor) replyEnrichedSnapshot(w *proto.Writer, reqID uint64, snap api.PolicySnapshot) {
	enriched, err := s.enrichPolicySnapshot(snap)
	if err != nil {
		failPolicyError(w, reqID, err)
		return
	}
	res, _ := json.Marshal(enriched)
	_ = w.WriteJSON(proto.TResponse, proto.Response{ID: reqID, OK: true, Result: res})
}

func (s *Supervisor) reloadPolicyAndReplay(tomlDoc string, layers []api.Layer, lockedDown bool) (api.PolicySnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := s.egress.Reload(ctx, tomlDoc)
	cancel()
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	if !lockedDown {
		replayCtx, replayCancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = replayTimedSessionGrants(replayCtx, s.egress, layers)
		replayCancel()
		if err != nil {
			return api.PolicySnapshot{}, err
		}
	}
	snapCtx, snapCancel := context.WithTimeout(context.Background(), 5*time.Second)
	snap, err := s.egress.PolicySnapshot(snapCtx)
	snapCancel()
	return snap, err
}

func replayTimedSessionGrants(ctx context.Context, eg *egress.Client, layers []api.Layer) error {
	if eg == nil {
		return nil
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
			if _, err := eg.AllowWithOptions(ctx, egress.TargetArgs{
				Target:    r.Target,
				ExpiresAt: r.ExpiresAt,
			}); err != nil {
				return fmt.Errorf("replay timed session grant %q: %w", r.Target, err)
			}
		}
	}
	return nil
}
