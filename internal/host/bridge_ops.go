package host

import (
	"context"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// handleMore serves the requests that set a host up, and the resume of a
// session. It reports whether it knew the request.
func (b *bridge) handleMore(ctx context.Context, req proto.Request) bool {
	switch req.Op {
	case api.OpAgentsCheck:
		b.reply(req.ID, AgentChecksContext(ctx), nil)
	case api.OpDoctorFix:
		var a api.FixArgs
		if !b.decodeOptionalArgs(req, &a) {
			return true
		}
		b.reply(req.ID, FixesContext(ctx, a), nil)
	case api.OpResume:
		var a api.ResumeArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		v, err := Resume(a)
		b.reply(req.ID, v, err)
	case api.OpStop:
		var a api.StopArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		v, err := Stop(a)
		b.reply(req.ID, v, err)
	case api.OpPortGrant, api.OpPortRevoke:
		b.handlePortGrant(req)
	case api.OpPolicyLs, api.OpPolicyCheck, api.OpPolicyAdd, api.OpPolicyRm, api.OpPolicyRefuse, api.OpPolicyReplace, api.OpHoldAnswer:
		b.handlePolicy(req)
	case api.OpPolicyLockdown:
		b.handlePolicyLockdown(req)
	case api.OpPolicyLog:
		b.handlePolicyLog(req)
	case api.OpLogs:
		b.handleSessionLogs(req)
	case api.OpSessionStart:
		var a api.SessionStartArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		v, err := StartDeferred(a)
		b.reply(req.ID, v, err)
	case api.OpCopyApply:
		var a api.CopyApplyArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		err := ApplyCopyIn(a)
		b.reply(req.ID, api.OKResult{OK: true}, err)
	case api.OpMirrorRefresh:
		var a api.MirrorRefreshArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		err := RefreshMirror(a)
		b.reply(req.ID, api.OKResult{OK: true}, err)
	case api.OpPrune:
		var a api.PruneArgs
		if !b.decodeOptionalArgs(req, &a) {
			return true
		}
		v, err := PruneSessions(a)
		b.reply(req.ID, v, err)
	case api.OpSessionFinish:
		var a api.SessionFinishArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		v, err := FinishSession(a.ID)
		b.reply(req.ID, v, err)
	case api.OpPulled:
		var a api.PulledArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		err := RecordPulled(a)
		if err != nil {
			b.reply(req.ID, nil, err)
			return true
		}
		b.reply(req.ID, api.OKResult{OK: true}, nil)
	default:
		return false
	}
	return true
}
