package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/grant"
	"github.com/iamlakshya/simstim/internal/paths"
)

// hostLockdownRecord is persisted at StateDir()/lockdown.json on the host so
// new walled sessions started from any laptop receive the lockdown layer
// (isolation spec 8.8 step 4).
type hostLockdownRecord struct {
	Enabled   bool      `json:"enabled"`
	UpdatedAt time.Time `json:"updated_at"`
}

func lockHostLockdown() (func(), error) {
	p := paths.LockdownFile()
	if p == "" {
		return func() {}, nil
	}
	if err := paths.EnsurePrivateDir(filepath.Dir(p)); err != nil {
		return nil, UserError("write", "cannot create state folder: "+err.Error(), "Check permissions on the host state folder.")
	}
	unlock, err := flockPathWait(context.Background(), p+".lock", 10*time.Second, 20*time.Millisecond, true)
	if err != nil {
		if errors.Is(err, errLockBusy) {
			return nil, UserError("busy", "another host lockdown change is already running", "Wait a moment and try again.")
		}
		return nil, UserError("write", "cannot lock host lockdown state: "+err.Error(), "Check permissions on the host state folder.")
	}
	return unlock, nil
}

// hostLockdownState returns whether host-wide lockdown is active. Only
// os.ErrNotExist means disabled; any other read error or malformed JSON fails
// closed (enabled=true) and returns the underlying error.
func hostLockdownState() (bool, error) {
	p := paths.LockdownFile()
	if p == "" {
		return false, nil
	}
	raw, err := readBoundedFileStrict(p, maxHostMetaBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, fmt.Errorf("read lockdown file %s: %w", p, err)
	}
	var rec hostLockdownRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return true, fmt.Errorf("parse lockdown file %s: %w", p, err)
	}
	return rec.Enabled, nil
}

// HostLockdownEnabled reports whether host-wide lockdown is currently active on
// this host (StateDir()/lockdown.json exists with enabled=true). It fails
// closed (true) on unreadable or corrupt lockdown files.
func HostLockdownEnabled() bool {
	enabled, _ := hostLockdownState()
	return enabled
}

// SetHostLockdown writes or removes StateDir()/lockdown.json atomically under
// the host lockdown lock.
func SetHostLockdown(enable bool) error {
	unlock, err := lockHostLockdown()
	if err != nil {
		return err
	}
	defer unlock()
	return setHostLockdownLocked(enable)
}

func setHostLockdownLocked(enable bool) error {
	unlockPlace, err := lockPlace()
	if err != nil {
		return err
	}
	defer unlockPlace()

	p := paths.LockdownFile()
	if !enable {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return UserError("write", "cannot remove "+p+": "+err.Error(), "Check permissions on the host state folder.")
		}
		return nil
	}
	if err := paths.EnsurePrivateDir(filepath.Dir(p)); err != nil {
		return UserError("write", "cannot create state folder: "+err.Error(), "Check permissions on the host state folder.")
	}
	data, err := json.MarshalIndent(hostLockdownRecord{
		Enabled:   true,
		UpdatedAt: time.Now().UTC(),
	}, "", "  ")
	if err != nil {
		return UserError("write", err.Error(), "Try again.")
	}
	if err := writeFileAtomicSync(p, append(data, '\n'), 0o600, true, false); err != nil {
		return UserError("write", "cannot save lockdown file: "+err.Error(), "Check disk space and permissions on the host state folder.")
	}
	return nil
}

// ApplyHostLockdown persists host-wide lockdown state in StateDir()/lockdown.json
// and applies or lifts the lockdown layer on every running and stopped primary
// walled sandbox on this host (isolation spec 8.8 step 4). The persist step
// serialises with session admission under place.lock (lock order:
// lockHostLockdown -> lockSession -> lockPlace).
func ApplyHostLockdown(enable bool) (api.PolicyLockdownResult, error) {
	unlock, err := lockHostLockdown()
	if err != nil {
		return api.PolicyLockdownResult{}, err
	}
	defer unlock()

	if err := setHostLockdownLocked(enable); err != nil {
		return api.PolicyLockdownResult{}, err
	}
	res := api.PolicyLockdownResult{Enabled: enable}
	ids, err := listSessionIDs()
	if err != nil {
		return res, UserError("read", "cannot list sessions on host: "+err.Error(), "Check the host state folder.")
	}
	for _, id := range ids {
		m, merr := LoadManifest(id)
		if merr != nil {
			if errors.Is(merr, os.ErrNotExist) {
				continue
			}
			res.Failed = append(res.Failed, id)
			continue
		}
		if m.SandboxOf != "" || !isWalled(m) {
			continue
		}
		if alive(m.ID) {
			en := enable
			if _, rerr := HolderRequest(m.ID, api.OpPolicyReplace, api.PolicyReplaceArgs{
				ID:       m.ID,
				Lockdown: &en,
			}, 5*time.Second); rerr != nil {
				res.Failed = append(res.Failed, m.ID)
				continue
			}
			res.Updated = append(res.Updated, m.ID)
			continue
		}
		updated, serr := syncStoppedManifestLockdown(m.ID, enable)
		if serr != nil {
			res.Failed = append(res.Failed, m.ID)
		} else if updated {
			res.Updated = append(res.Updated, m.ID)
		}
	}
	return res, nil
}

// SyncManifestLockdown aligns a stopped walled primary manifest with the host's
// lockdown state (adding or removing LayerLockdown and rebuilding PolicyTOML).
func SyncManifestLockdown(m *Manifest, enable bool) (bool, error) {
	if m == nil || m.SandboxOf != "" || !isWalled(m) {
		return false, nil
	}
	if grant.HasLockdownLayer(m.Layers) == enable {
		return false, nil
	}
	en := enable
	if _, _, err := ReplaceConfigLayersInManifest(m, api.PolicyReplaceArgs{
		ID:       m.ID,
		Lockdown: &en,
	}); err != nil {
		return false, err
	}
	return true, nil
}

func syncStoppedManifestLockdown(id string, enable bool) (bool, error) {
	unlock, err := lockSessionWait(id, 5*time.Second)
	if err != nil {
		return false, err
	}
	m, merr := LoadManifest(id)
	if merr != nil {
		unlock()
		if errors.Is(merr, os.ErrNotExist) {
			return false, nil
		}
		return false, merr
	}
	if m.SandboxOf != "" || !isWalled(m) {
		unlock()
		return false, nil
	}
	if alive(m.ID) {
		unlock()
		en := enable
		_, rerr := HolderRequest(m.ID, api.OpPolicyReplace, api.PolicyReplaceArgs{
			ID:       m.ID,
			Lockdown: &en,
		}, 5*time.Second)
		return rerr == nil, rerr
	}
	defer unlock()
	changed, err := SyncManifestLockdown(m, enable)
	if err != nil || !changed {
		return false, err
	}
	if err := m.Save(); err != nil {
		return false, err
	}
	return true, nil
}
