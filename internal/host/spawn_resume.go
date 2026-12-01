package host

import (
	"encoding/json"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// wakeSandboxChildren respawns persisted child sessions of primaryID inside
// its freshly started supervisor (isolation spec 6.11). Agents resume with
// resumeArgv, custom commands run again, and shells start fresh.
func wakeSandboxChildren(primaryID string) {
	primary, _ := LoadManifest(primaryID)
	skipID := skippedWakeChild(primaryID)
	children := sandboxChildren(primaryID)
	for _, child := range children {
		if child.ID == skipID || alive(child.ID) {
			continue
		}
		if child.Status.State == StateExited && child.Status.Reason == "killed by request" {
			continue
		}
		if childNeedsEnvSecretsToWake(primary, child) {
			warnSession(child.ID, "child session not woken automatically: resume it directly to supply its secrets")
			continue
		}
		argv, why, err := resumeArgv(child)
		if err != nil {
			warnSession(child.ID, "child session not woken: "+err.Error())
			continue
		}
		dropUnusableID(child)
		child.Agent.Argv = argv
		child.Run.BootID = BootID()
		child.Guest = nil
		child.Status = Status{State: StateStarting, Since: time.Now().UTC(), Reason: "woken with sandbox: " + why}
		_ = child.Save()

		if raw, err := HolderRequest(primaryID, api.OpSpawn, SpawnSocketRequest{Manifest: *child}, 15*time.Second); err != nil {
			child.Status = Status{
				State:  StateErrored,
				Since:  time.Now().UTC(),
				Source: "host",
				Reason: "failed to wake child session in sandbox: " + err.Error(),
			}
			_ = child.Save()
			warnSession(child.ID, "failed to wake child session in sandbox: "+err.Error())
		} else {
			var updated Manifest
			if json.Unmarshal(raw, &updated) == nil && updated.ID == child.ID {
				_ = updated.Save()
			}
		}
	}
}

// resumeChildInSandbox resumes a child session. If the sandbox is stopped, it
// wakes the primary sandbox (routing primary secrets separately from the
// child's secrets) and then spawns this child with its validated secrets.
func resumeChildInSandbox(id string, child *Manifest, a api.ResumeArgs) (*ResumeResult, error) {
	primaryID := child.SandboxOf
	primary, err := LoadManifest(primaryID)
	if err != nil {
		return nil, UserError("not_found", "primary sandbox session "+primaryID+" is gone", "List sessions with ls.")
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
		unskip := registerSkipWakeChild(primaryID, id)
		pres, rerr := Resume(api.ResumeArgs{
			ID:             primaryID,
			MemoryMax:      a.MemoryMax,
			CPUs:           a.CPUs,
			DiskMax:        a.DiskMax,
			IdleStop:       a.IdleStop,
			IdleKeepMemory: a.IdleKeepMemory,
			Secrets:        primarySecrets,
		})
		unskip()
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
		stopHolder(id, child)
	}
	if reloaded, rerr := LoadManifest(id); rerr == nil {
		child = reloaded
	}
	dropUnusableID(child)
	child.Agent.Argv = argv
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
		_ = child.Save()
		return nil, UserError("start_failed", err.Error(), "Check the sandbox status with ls.")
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
