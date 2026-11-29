package host

import (
	"encoding/json"
	"syscall"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// handlePolicy serves policy and held-request operations from the bridge to a
// walled session's supervisor (and directly against the trusted manifest when
// a walled sandbox is stopped; isolation spec 7.2, 10.4, 10.5 and 10.7).
func (b *bridge) handlePolicy(req proto.Request) {
	var idObj api.PolicyListArgs
	if err := json.Unmarshal(req.Args, &idObj); err != nil {
		b.reply(req.ID, nil, UserError("bad_request", "the "+req.Op+" request is not valid JSON", "Update the client."))
		return
	}
	if !validID(idObj.ID) {
		b.reply(req.ID, nil, UserError("not_found", "no session "+idObj.ID, "List sessions with ls."))
		return
	}
	m, err := LoadManifest(idObj.ID)
	if err != nil {
		b.reply(req.ID, nil, UserError("not_found", "no session "+idObj.ID, "List sessions with ls."))
		return
	}
	targetID := m.ID
	if m.SandboxOf != "" {
		primary, perr := LoadManifest(m.SandboxOf)
		if perr != nil {
			b.reply(req.ID, nil, UserError("not_found", "no sandbox session "+m.SandboxOf, "List sessions with ls."))
			return
		}
		m = primary
		targetID = primary.ID
	}
	if !isWalled(m) {
		b.reply(req.ID, nil, UserError("not_walled", "network policy applies only to walled sessions", "Start a walled session with --wall process or --wall gvisor."))
		return
	}
	res, err := HolderRequest(targetID, req.Op, req.Args, 5*time.Second)
	if err == nil {
		b.reply(req.ID, res, nil)
		return
	}
	if liveSessionPID(m) {
		b.reply(req.ID, nil, err)
		return
	}
	// Stopped walled sandbox: serve policy.ls, policy.add and policy.rm against
	// the trusted manifest so edits apply on next start.
	switch req.Op {
	case api.OpPolicyLs:
		b.reply(req.ID, PolicySnapshotFromManifest(m), nil)
	case api.OpPolicyCheck:
		var a api.PolicyCheckArgs
		if !b.decodeArgs(req, &a) {
			return
		}
		b.reply(req.ID, CheckPolicyManifest(m, a), nil)
	case api.OpPolicyAdd:
		var a api.PolicyAddArgs
		if uerr := json.Unmarshal(req.Args, &a); uerr != nil {
			b.reply(req.ID, nil, UserError("bad_request", "invalid policy.add request", "Update the client."))
			return
		}
		rule, _, aerr := ApplySessionRuleToManifest(m, a)
		if aerr != nil {
			b.reply(req.ID, nil, aerr)
			return
		}
		if serr := m.Save(); serr != nil {
			b.reply(req.ID, nil, serr)
			return
		}
		b.reply(req.ID, api.PolicyRuleResult{
			Rule:     rule,
			When:     "next_start",
			Snapshot: PolicySnapshotFromManifest(m),
		}, nil)
	case api.OpPolicyRm:
		var a api.PolicyRemoveArgs
		if uerr := json.Unmarshal(req.Args, &a); uerr != nil {
			b.reply(req.ID, nil, UserError("bad_request", "invalid policy.rm request", "Update the client."))
			return
		}
		if _, _, rerr := RemoveSessionRuleFromManifest(m, a.Target); rerr != nil {
			b.reply(req.ID, nil, rerr)
			return
		}
		if serr := m.Save(); serr != nil {
			b.reply(req.ID, nil, serr)
			return
		}
		b.reply(req.ID, PolicySnapshotFromManifest(m), nil)
	case api.OpPolicyReplace:
		b.reply(req.ID, nil, UserError("sandbox_stopped", "session "+m.ID+" is not running", "Policy files will apply when it starts again."))
	default:
		b.reply(req.ID, nil, err)
	}
}

func (b *bridge) handlePolicyLockdown(req proto.Request) {
	var a api.PolicyLockdownArgs
	if !b.decodeArgs(req, &a) {
		return
	}
	res, err := ApplyHostLockdown(a.Enable)
	b.reply(req.ID, res, err)
}

func liveSessionPID(m *Manifest) bool {
	return m != nil && m.Run.HolderPID > 0 && syscall.Kill(m.Run.HolderPID, 0) == nil
}
