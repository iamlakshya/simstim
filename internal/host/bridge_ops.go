package host

import (
	"encoding/json"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// moreFeatures are the features that set hosts and sessions up: the requests
// in this file, a new session's secrets (secrets.go), its missing folder
// (folders.go), trust in a repository's setup script (setup.go), the resume
// of a session whose agent ended (resume.go), stopping a session while
// keeping its state (stop.go), SFTP/SSH-exec/bundle-pull/seed file transfers,
// and port grants for walled sessions (bridge_ports.go).
var moreFeatures = []string{"agents.check", "doctor.fix", "secrets", "mkdir", "setup.trust", "resume", "stop", api.FeatureKeepMemory, api.FeatureSFTP, api.FeatureSSHExec, api.FeatureSSHOpen, api.FeaturePullBundle, api.FeatureSeed, api.FeaturePulled, api.FeatureEvents, api.FeatureSSHKey, "port.grant", api.FeaturePolicy, api.FeaturePolicyCheck, api.FeaturePolicyReplace, api.FeatureMirror, api.FeatureContinue, api.FeaturePolicyLog, api.FeatureLogs}

func init() { Features = append(Features, moreFeatures...) }

// handleMore serves the requests that set a host up, and the resume of a
// session. It reports whether it knew the request.
func (b *bridge) handleMore(req proto.Request) bool {
	switch req.Op {
	case api.OpAgentsCheck:
		b.reply(req.ID, AgentChecks(), nil)
	case api.OpDoctorFix:
		var a api.FixArgs
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				b.reply(req.ID, nil, UserError("bad_request", "the fix request is not valid JSON", "Update the client."))
				return true
			}
		}
		b.reply(req.ID, Fixes(a), nil)
	case api.OpResume:
		var a api.ResumeArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the resume request is not valid JSON", "Update the client."))
			return true
		}
		v, err := Resume(a)
		b.reply(req.ID, v, err)
	case api.OpStop:
		var a api.StopArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the stop request is not valid JSON", "Update the client."))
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
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the session.start request is not valid JSON", "Update the client."))
			return true
		}
		v, err := StartDeferred(a)
		b.reply(req.ID, v, err)
	case api.OpCopyApply:
		var a api.CopyApplyArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the copy.apply request is not valid JSON", "Update the client."))
			return true
		}
		err := ApplyCopyIn(a)
		b.reply(req.ID, api.OKResult{OK: true}, err)
	case api.OpMirrorRefresh:
		var a api.MirrorRefreshArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the mirror.refresh request is not valid JSON", "Update the client."))
			return true
		}
		err := RefreshMirror(a)
		b.reply(req.ID, api.OKResult{OK: true}, err)
	case api.OpPrune:
		var a api.PruneArgs
		if len(req.Args) > 0 {
			if err := json.Unmarshal(req.Args, &a); err != nil {
				b.reply(req.ID, nil, UserError("bad_request", "the prune request is not valid JSON", "Update the client."))
				return true
			}
		}
		v, err := PruneSessions(a)
		b.reply(req.ID, v, err)
	case api.OpSessionFinish:
		var a api.SessionFinishArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the session.finish request is not valid JSON", "Update the client."))
			return true
		}
		v, err := FinishSession(a.ID)
		b.reply(req.ID, v, err)
	case api.OpPulled:
		var a api.PulledArgs
		if err := json.Unmarshal(req.Args, &a); err != nil {
			b.reply(req.ID, nil, UserError("bad_request", "the pulled request is not valid JSON", "Update the client."))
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
