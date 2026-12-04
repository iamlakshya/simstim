package host

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
)

// wakeSandboxChildren respawns persisted child sessions of primaryID inside
// its freshly started supervisor (isolation spec 6.11). Callers must already
// hold lockSession(primaryID); each sibling child is locked in
// primary-then-child order, skipping skipID without touching its lock.
func wakeSandboxChildren(primaryID, skipID string) {
	wakeSandboxChildrenWith(primaryID, skipID, nil, false)
}

func wakeSandboxChildrenWith(primaryID, skipID string, knownChildIDs []string, hasKnown bool) {
	if hasKnown && len(knownChildIDs) == 0 {
		return
	}
	primary, _ := LoadManifest(primaryID)
	childIDs := knownChildIDs
	if !hasKnown {
		children, err := sandboxChildren(primaryID)
		if err != nil {
			warnSession(primaryID, "could not list child sessions to wake: "+err.Error())
		}
		childIDs = make([]string, 0, len(children))
		for _, listed := range children {
			childIDs = append(childIDs, listed.ID)
		}
	}
	for _, childID := range childIDs {
		if childID == skipID {
			continue
		}
		wakeSandboxChild(primaryID, primary, childID)
	}
}

func wakeSandboxChild(primaryID string, primary *Manifest, childID string) {
	wakeSandboxChildWith(primaryID, primary, childID, func(m *Manifest) error { return m.Save() })
}

func wakeSandboxChildWith(primaryID string, primary *Manifest, childID string, save func(*Manifest) error) {
	unlock, err := lockSession(childID)
	if err != nil {
		if isProtoErrorCode(err, "busy") {
			warnSession(primaryID, "child session not woken: another operation holds its lock", "child", childID)
		}
		return
	}
	defer unlock()

	child, err := LoadManifest(childID)
	if err != nil {
		return
	}
	if child.ID != childID || child.SandboxOf != primaryID || alive(child.ID) {
		return
	}
	if child.Status.State == StateExited && child.Status.Reason == "killed by request" {
		return
	}
	if childNeedsEnvSecretsToWake(primary, child) {
		warnSession(child.ID, "child session not woken automatically: resume it directly to supply its secrets")
		return
	}
	argv, why, err := resumeArgv(child)
	if err != nil {
		warnSession(child.ID, "child session not woken: "+err.Error())
		return
	}
	dropUnusableID(child)
	child.Agent.Argv = argv
	child.Agent.LaunchArgv = nil
	child.Run.BootID = BootID()
	child.Guest = nil
	child.Status = Status{State: StateStarting, Since: time.Now().UTC(), Reason: "woken with sandbox: " + why}
	if err := save(child); err != nil {
		warnSession(primaryID, "child session not woken: failed to save manifest", "child", child.ID, "err", err)
		warnSession(child.ID, "child session not woken: failed to save manifest: "+err.Error())
		return
	}

	raw, err := HolderRequest(primaryID, api.OpSpawn, SpawnSocketRequest{Manifest: *child}, 15*time.Second)
	if err != nil {
		child.Status = Status{
			State:  StateErrored,
			Since:  time.Now().UTC(),
			Source: "host",
			Reason: "failed to wake child session in sandbox: " + err.Error(),
		}
		if serr := save(child); serr != nil {
			warnSession(primaryID, "failed to save child wake error", "child", child.ID, "err", serr)
		}
		warnSession(child.ID, "failed to wake child session in sandbox: "+err.Error())
		return
	}
	var updated Manifest
	if err := json.Unmarshal(raw, &updated); err != nil {
		warnSession(child.ID, "child session woken, but could not decode supervisor reply: "+err.Error())
		return
	}
	if updated.ID == child.ID {
		if serr := save(&updated); serr != nil {
			warnSession(primaryID, "child session woken, but failed to save manifest", "child", child.ID, "err", serr)
			warnSession(child.ID, "child session woken, but failed to save manifest: "+serr.Error())
		}
	}
}

// resumeChildInSandboxLocked resumes a child session while the caller holds
// lockSession(primaryID) and lockSession(id) in primary-then-child order. If
// the sandbox is stopped, it wakes the primary under the held primary lock
// (skipping id in wakeSandboxChildren) and then spawns this child with its
// validated secrets.
func resumeChildInSandboxLocked(id, primaryID string, child *Manifest, a api.ResumeArgs) (*ResumeResult, error) {
	primary, err := LoadManifest(primaryID)
	if err != nil {
		return nil, UserError("not_found", "primary sandbox session "+primaryID+" is gone", "List sessions with `"+brand.Name+" ls`.")
	}
	if alive(primaryID) && alive(id) && !api.StatusEnded(child.Status.State, child.Status.Source) {
		return nil, UserError("agent_running", "the agent of "+child.Name+" still runs",
			"Attach to it. To start it again, quit the agent first, then resume the session.")
	}
	secrets, err := resumeSecrets(child.Secrets, a.Secrets)
	if err != nil {
		return nil, err
	}
	defer clear(secrets)
	secretEnv, err := walledChildSecretEnv(primary, child, secrets)
	if err != nil {
		return nil, err
	}
	defer clear(secretEnv)

	var memFallback string
	wokeSandbox := false
	if !alive(primaryID) {
		primarySecrets, serr := primarySecretsForChildResume(primary, child, a.Secrets)
		if serr != nil {
			return nil, serr
		}
		defer clear(primarySecrets)
		pres, rerr := resumePrimaryLocked(primaryID, primary, api.ResumeArgs{
			ID:             primaryID,
			MemoryMax:      a.MemoryMax,
			CPUs:           a.CPUs,
			DiskMax:        a.DiskMax,
			IdleStop:       a.IdleStop,
			IdleKeepMemory: a.IdleKeepMemory,
			Secrets:        primarySecrets,
		}, id)
		if rerr != nil {
			return nil, rerr
		}
		memFallback = pres.MemoryFallback
		wokeSandbox = true
		if alive(id) {
			reloaded, lerr := LoadManifest(id)
			if lerr != nil {
				return nil, lerr
			}
			return &ResumeResult{
				Session:        infoFrom(reloaded, true),
				Why:            "woke with its sandbox",
				MemoryFallback: memFallback,
			}, nil
		}
	}
	argv, why, err := resumeArgv(child)
	if err != nil {
		return nil, err
	}
	if !wokeSandbox {
		if err := stopHolderChecked(id, child); err != nil {
			return nil, err
		}
	}
	if reloaded, rerr := LoadManifest(id); rerr == nil {
		child = reloaded
	}
	dropUnusableID(child)
	child.Agent.Argv = argv
	child.Agent.LaunchArgv = nil
	child.Run.BootID = BootID()
	child.Guest = nil
	child.Status = Status{State: StateStarting, Since: time.Now().UTC(), Reason: "started again by a resume: " + why}
	if err := child.Save(); err != nil {
		return nil, err
	}
	raw, err := HolderRequest(primaryID, api.OpSpawn, SpawnSocketRequest{
		Manifest:  *child,
		SecretEnv: secretEnv,
	}, 20*time.Second)
	if err != nil {
		child.Status = Status{
			State:  StateErrored,
			Since:  time.Now().UTC(),
			Source: "host",
			Reason: "failed to resume child session in sandbox: " + err.Error(),
		}
		var pe *proto.Error
		if errors.As(err, &pe) {
			if retained, ok := parseSpawnRetained(pe); ok {
				applySpawnRetained(child, retained)
			}
		}
		_ = child.Save()
		return nil, UserError("start_failed", err.Error(), "Check the sandbox status with `"+brand.Name+" ls`.")
	}
	var updated Manifest
	if json.Unmarshal(raw, &updated) == nil && updated.ID == id {
		child = &updated
	}
	if wokeSandbox {
		why = "woke with its sandbox"
	}
	return &ResumeResult{
		Session:        infoFrom(child, alive(id)),
		Why:            why,
		MemoryFallback: memFallback,
	}, nil
}
