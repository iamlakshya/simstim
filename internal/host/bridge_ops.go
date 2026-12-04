package host

import (
	"context"
	"time"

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
		v, err := Resume(a) //nolint:contextcheck // Resume manages bounded internal timeouts
		b.reply(req.ID, v, err)
	case api.OpStop:
		var a api.StopArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		v, err := Stop(a) //nolint:contextcheck // Stop manages bounded internal timeouts
		b.reply(req.ID, v, err)
	case api.OpPortGrant, api.OpPortRevoke:
		b.handlePortGrant(req) //nolint:contextcheck // HolderRequest carries a 5s timeout
	case api.OpPolicyLs, api.OpPolicyCheck, api.OpPolicyAdd, api.OpPolicyRm, api.OpPolicyRefuse, api.OpPolicyReplace, api.OpHoldAnswer:
		b.handlePolicy(req) //nolint:contextcheck // HolderRequest carries a 5s timeout
	case api.OpPolicyLockdown:
		b.handlePolicyLockdown(req) //nolint:contextcheck // ApplyHostLockdown uses bounded internal timeouts
	case api.OpPolicyLog:
		b.handlePolicyLog(req)
	case api.OpLogs:
		b.handleSessionLogs(req) //nolint:contextcheck // supervisor redaction uses bounded internal timeouts
	case api.OpSessionStart:
		var a api.SessionStartArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		v, err := StartDeferred(a) //nolint:contextcheck // StartDeferred manages bounded internal timeouts
		b.reply(req.ID, v, err)
	case api.OpCopyApply:
		var a api.CopyApplyArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		err := ApplyCopyIn(a) //nolint:contextcheck // ApplyCopyIn uses bounded session lock wait
		b.reply(req.ID, api.OKResult{OK: true}, err)
	case api.OpMirrorRefresh:
		var a api.MirrorRefreshArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		err := RefreshMirror(a) //nolint:contextcheck // RefreshMirror uses bounded session lock wait
		b.reply(req.ID, api.OKResult{OK: true}, err)
	case api.OpPrune:
		var a api.PruneArgs
		if !b.decodeOptionalArgs(req, &a) {
			return true
		}
		v, err := PruneSessions(a) //nolint:contextcheck // PruneSessions uses bounded internal socket checks
		b.reply(req.ID, v, err)
	case api.OpSessionFinish:
		var a api.SessionFinishArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		v, err := FinishSession(a.ID) //nolint:contextcheck // FinishSession uses bounded git timeouts
		b.reply(req.ID, v, err)
	case api.OpPulled:
		var a api.PulledArgs
		if !b.decodeArgs(req, &a) {
			return true
		}
		err := RecordPulled(a) //nolint:contextcheck // HolderRequest carries a bounded timeout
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

func (b *bridge) handleDelete(req proto.Request) {
	var a api.DeleteArgs
	if !b.decodeArgs(req, &a) {
		return
	}
	var (
		res DeleteResult
		err error
	)
	if a.Name != nil {
		res, err = DeleteNamed(a.ID, *a.Name)
	} else {
		res, err = Delete(a.ID)
	}
	b.reply(req.ID, res, err)
}

func (b *bridge) forwardSimpleHolderOp(reqID uint64, sessionID, op string, body any) {
	if !validID(sessionID) {
		b.reply(reqID, nil, UserError("not_found", "no session "+sessionID, "List sessions to find its ID."))
		return
	}
	res, err := HolderRequest(sessionID, op, body, 3*time.Second)
	if err != nil {
		b.reply(reqID, nil, err)
		return
	}
	b.reply(reqID, res, nil)
}
