package host

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

// handlePolicy serves policy and held-request operations from the bridge to a
// walled session's supervisor (and directly against the trusted manifest when
// a walled sandbox is stopped; isolation spec 7.2, 10.4, 10.5 and 10.7).
func (b *bridge) handlePolicy(req proto.Request) {
	var idObj api.PolicyListArgs
	if !b.decodeArgs(req, &idObj) {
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
	if liveSessionForPolicy(m) {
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
		if !b.decodeArgs(req, &a) {
			return
		}
		b.editOfflinePolicy(req, targetID, func(cur *Manifest) (any, error) {
			rule, _, aerr := ApplySessionRuleToManifest(cur, a)
			if aerr != nil {
				return nil, aerr
			}
			if serr := cur.Save(); serr != nil {
				return nil, serr
			}
			return api.PolicyRuleResult{
				Rule:     rule,
				When:     "next_start",
				Snapshot: PolicySnapshotFromManifest(cur),
			}, nil
		})
	case api.OpPolicyRm:
		var a api.PolicyRemoveArgs
		if !b.decodeArgs(req, &a) {
			return
		}
		b.editOfflinePolicy(req, targetID, func(cur *Manifest) (any, error) {
			if _, _, rerr := RemoveSessionRuleFromManifest(cur, a.Target); rerr != nil {
				return nil, rerr
			}
			if serr := cur.Save(); serr != nil {
				return nil, serr
			}
			return PolicySnapshotFromManifest(cur), nil
		})
	case api.OpPolicyReplace:
		b.reply(req.ID, nil, UserError("sandbox_stopped", "session "+m.ID+" is not running", "Policy files will apply when it starts again."))
	default:
		b.reply(req.ID, nil, err)
	}
}

// editOfflinePolicy serialises stopped-session policy edits under the primary
// session's lock, reloads the manifest, re-verifies it is still walled and
// stopped, and saves the updated manifest before unlocking.
func (b *bridge) editOfflinePolicy(req proto.Request, targetID string, mutate func(cur *Manifest) (any, error)) {
	unlock, lerr := lockSession(targetID)
	if lerr != nil {
		b.reply(req.ID, nil, lerr)
		return
	}
	unlocked := false
	release := func() {
		if !unlocked {
			unlocked = true
			unlock()
		}
	}
	defer release()

	cur, err := LoadManifest(targetID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			b.reply(req.ID, nil, UserError("not_found", "no session "+targetID, "List sessions with ls."))
			return
		}
		b.reply(req.ID, nil, err)
		return
	}
	if !isWalled(cur) {
		b.reply(req.ID, nil, UserError("not_walled", "network policy applies only to walled sessions", "Start a walled session with --wall process or --wall gvisor."))
		return
	}
	if liveSessionForPolicy(cur) {
		// The session started while we waited for the lock; forward live after
		// releasing op.lock so we never hold it across a supervisor RPC.
		release()
		res, herr := HolderRequest(targetID, req.Op, req.Args, 5*time.Second)
		b.reply(req.ID, res, herr)
		return
	}
	res, err := mutate(cur)
	b.reply(req.ID, res, err)
}

func (b *bridge) handlePolicyLockdown(req proto.Request) {
	var a api.PolicyLockdownArgs
	if !b.decodeArgs(req, &a) {
		return
	}
	res, err := ApplyHostLockdown(a.Enable)
	b.reply(req.ID, res, err)
}

// liveSessionForPolicy reports whether m's holder or supervisor appears to be
// running right now, using socket liveness, current-boot cgroup presence, and
// verified helper executable identity rather than bare kill(pid, 0).
func liveSessionForPolicy(m *Manifest) bool {
	if m == nil {
		return false
	}
	if alive(m.ID) {
		return true
	}
	if boot := BootID(); boot != "" && m.Run.BootID != "" && m.Run.BootID != boot {
		return false
	}
	if m.Run.Unit != "" && unitCgroupExists(m.Run.Unit) {
		return true
	}
	return sameSessionHelperProcess(m)
}

func sameSessionHelperProcess(m *Manifest) bool {
	if m == nil || m.Run.HolderPID <= 1 {
		return false
	}
	if sameHelperExecutable(m.Run.HolderPID) {
		return true
	}
	if m.HolderBinary == "" {
		return false
	}
	target, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(m.Run.HolderPID), "exe"))
	if err != nil {
		return false
	}
	return strings.TrimSuffix(target, " (deleted)") == m.HolderBinary
}
