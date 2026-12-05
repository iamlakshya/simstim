package tui

import (
	"context"
	"fmt"
	"slices"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/engine"
)

// policyConn is the optional connection surface for session policy and held
// network requests. *client.Conn satisfies it; older helpers fail with
// wall_helper_old and invent no list (ux-spec 8, isolation-spec 9.4).
type policyConn interface {
	PolicyList(ctx context.Context, id string) (api.PolicySnapshot, error)
	PolicyRemove(ctx context.Context, id, target string) (api.PolicySnapshot, error)
	PolicyRefuse(ctx context.Context, id, holdID string) (api.PolicySnapshot, error)
	AnswerHold(ctx context.Context, id, holdID, action string) (api.PolicySnapshot, error)
}

var _ policyConn = (*client.Conn)(nil)

type policyConfigWriter interface {
	AddPolicyRule(ctx context.Context, layerKind, layerName, action, target string) error
}

type policyConfigChecker interface {
	CheckPolicyRule(ctx context.Context, layerKind, layerName, action, target string) error
}

func policyConnChangedError(host string) error {
	return &client.UserError{
		Msg:  "the connection to " + host + " changed",
		Hint: "Press Ctrl+R to refresh from the current connection.",
		Code: "connection_changed",
		Kind: client.KindFailed,
	}
}

func policyHostOfflineError(host string, h *hostConn) error {
	if h != nil {
		return offlineErr(h)
	}
	return &client.UserError{
		Msg:  "host " + host + " is no longer available",
		Hint: "Close this sheet with Esc.",
		Code: "host_not_found",
		Kind: client.KindNotFound,
	}
}

func validatePolicySnapshot(snap api.PolicySnapshot, prev *api.PolicySnapshot) error {
	invalid := func(msg string) error {
		return &client.UserError{
			Msg:  msg,
			Hint: "Press Ctrl+R to refresh, or upgrade the host helper.",
			Code: "policy_snapshot_invalid",
			Kind: client.KindFailed,
		}
	}
	if snap.Version != api.PolicySnapshotVersion {
		return invalid(fmt.Sprintf("unsupported policy snapshot version %d", snap.Version))
	}
	if snap.Revision == 0 {
		return invalid("policy snapshot has zero revision")
	}
	if len(snap.Held) > api.MaxOpenHeldRequests {
		return invalid(fmt.Sprintf("policy snapshot holds %d requests, above the %d cap", len(snap.Held), api.MaxOpenHeldRequests))
	}
	if prev != nil && snap.Revision < prev.Revision {
		return invalid(fmt.Sprintf("policy snapshot revision %d is older than %d", snap.Revision, prev.Revision))
	}
	return nil
}

func clonePolicySnapshot(snap api.PolicySnapshot) api.PolicySnapshot {
	cp := snap
	cp.Held = slices.Clone(snap.Held)
	cp.Rules = make([]api.PolicyRule, len(snap.Rules))
	for i, r := range snap.Rules {
		r.Tools = slices.Clone(r.Tools)
		cp.Rules[i] = r
	}
	return cp
}

func cleanPolicySnapshot(snap api.PolicySnapshot) api.PolicySnapshot {
	cp := snap
	cp.Session = api.CleanText(snap.Session, 128)
	cp.Level = api.CleanText(snap.Level, 32)
	cp.Preset = api.CleanText(snap.Preset, 64)
	cp.Unknown = api.CleanText(snap.Unknown, 32)
	cp.Profile = api.CleanText(snap.Profile, 64)
	cp.Repo = api.CleanText(snap.Repo, 255)
	cp.Hold = api.CleanText(snap.Hold, 32)
	cp.AskOpen = api.CleanText(snap.AskOpen, 32)
	cp.Held = make([]api.HeldRequest, len(snap.Held))
	for i, h := range snap.Held {
		h.ID = api.CleanText(h.ID, 64)
		h.Host = api.CleanText(h.Host, 255)
		h.Registrable = api.CleanText(h.Registrable, 255)
		h.UnicodeHost = api.CleanText(h.UnicodeHost, 255)
		cp.Held[i] = h
	}
	cp.Rules = make([]api.PolicyRule, len(snap.Rules))
	for i, r := range snap.Rules {
		r.ID = api.CleanText(r.ID, 64)
		r.Action = api.CleanText(r.Action, 16)
		r.Door = api.CleanText(r.Door, 32)
		r.Target = api.CleanText(r.Target, 255)
		r.Layer = api.CleanText(r.Layer, 64)
		cp.Rules[i] = r
	}
	return cp
}

// checkPolicyLayerRuleAllowed verifies that adding a config-layer rule is not
// blocked by local [lock] / [host.lock] rules before releasing a live hold.
func checkPolicyLayerRuleAllowed(ctx context.Context, be Backend, eng *engine.Engine, host *client.Host, layerKind, layerName, action, target string) error {
	if c, ok := be.(policyConfigChecker); ok {
		return c.CheckPolicyRule(ctx, layerKind, layerName, action, target)
	}
	if _, ok := be.(policyConfigWriter); ok {
		return nil
	}
	if eng == nil {
		return nil
	}
	rawSettings, err := eng.Store().LoadSettingsRawStrict()
	if err != nil {
		return err
	}
	return client.CheckConfigLayerLock(rawSettings, host, api.LayerKind(layerKind), layerName, action, api.DefaultPolicyDoor, target)
}

// savePolicyLayerRule writes a config-layer rule via the backend or engine and
// reports whether local config.toml was saved (even if a follow-up push failed).
func savePolicyLayerRule(ctx context.Context, be Backend, eng *engine.Engine, layerKind, layerName, action, target string) (savedLocally bool, err error) {
	if w, ok := be.(policyConfigWriter); ok {
		if err := w.AddPolicyRule(ctx, layerKind, layerName, action, target); err != nil {
			return false, err
		}
		return true, nil
	}
	res, err := eng.AddConfigPolicyRule(ctx, engine.AddConfigPolicyRuleRequest{
		LayerKind: layerKind,
		LayerName: layerName,
		Action:    action,
		Door:      api.DefaultPolicyDoor,
		Target:    target,
	})
	if err != nil {
		return false, err
	}
	return true, res.PushErr
}
