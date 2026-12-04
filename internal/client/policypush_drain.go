package client

import (
	"context"
	"errors"
	"fmt"

	"github.com/iamlakshya/simstim/internal/api"
)

// DrainPendingPolicyForHost sends any recorded pending lockdown and/or config
// layer updates to a host that was previously unreachable (spec 8.8 step 3 & 4).
// It sends NOTHING to a host not recorded in policy-pending.json, serialises
// pending delivery under PolicyLock with version checks so newer updates are
// never overwritten or erased, and surfaces read or persistence failures.
func DrainPendingPolicyForHost(ctx context.Context, h Host, conn *Conn, sessions []Session) (updatedCount int, lockdownApplied *bool, err error) {
	if conn == nil || !conn.HasFeature(api.FeaturePolicyReplace) {
		return 0, nil, nil
	}
	st := storeFromContext(ctx)
	pf, err := st.LoadPolicyPending()
	if err != nil {
		return 0, nil, fmt.Errorf("read pending policy state: %w", err)
	}
	if _, ok := pf.Hosts[h.Name]; !ok {
		return 0, nil, nil
	}
	pctx, cancel := context.WithTimeout(ctx, PolicyPushHostTimeout)
	defer cancel()

	unlock, err := LockPolicy(pctx)
	if err != nil {
		return 0, nil, fmt.Errorf("lock policy state: %w", err)
	}
	defer unlock()

	pf, err = st.LoadPolicyPending()
	if err != nil {
		return 0, nil, fmt.Errorf("read pending policy state: %w", err)
	}
	entry, ok := pf.Hosts[h.Name]
	if !ok {
		return 0, nil, nil
	}

	var persistErrs []error

	// 1. Lockdown comes from no config file, so it applies even if config.toml is broken.
	if entry.Lockdown != nil {
		en := *entry.Lockdown
		if res, lerr := conn.PolicyLockdown(pctx, en); lerr == nil && len(res.Failed) == 0 {
			if cerr := st.ClearPolicyPendingIfGen(pctx, h.Name, false, 0, true, entry.LockdownGen); cerr != nil {
				persistErrs = append(persistErrs, cerr)
			}
			lockdownApplied = &en
		}
	}

	// 2. Pending config layers require a valid config.toml (spec 8.2 rule 4).
	if entry.Layers {
		var clearErr error
		updatedCount, clearErr = drainPendingLayersForHost(pctx, st, h, conn, sessions, entry.LayersGen)
		if clearErr != nil {
			persistErrs = append(persistErrs, clearErr)
		}
	}
	if len(persistErrs) > 0 {
		return updatedCount, lockdownApplied, fmt.Errorf("clear pending policy state: %w", errors.Join(persistErrs...))
	}
	return updatedCount, lockdownApplied, nil
}

func drainPendingLayersForHost(ctx context.Context, st *Store, h Host, conn *Conn, sessions []Session, layersGen uint64) (int, error) {
	s, serr := st.LoadSettingsRawStrict()
	if serr != nil {
		return 0, nil //nolint:nilerr // spec 8.2 rule 4: broken config.toml sends no layers
	}
	fh, ferr := st.FindHost(h.Name)
	if ferr != nil {
		var un *UnknownNameError
		if !errors.As(ferr, &un) {
			DebugLog().Warn("reload host for pending policy drain failed", "host", h.Name, "err", ferr)
			return 0, nil
		}
	} else {
		h = fh
	}
	if sessions == nil {
		var lerr error
		sessions, lerr = conn.Sessions(ctx)
		if lerr != nil {
			return 0, nil //nolint:nilerr // transient list error keeps layers pending for next contact
		}
	}
	updated, failed, allOK := pushPolicyOnConn(ctx, conn, h, s, sessions, PolicyScope{Kind: "all"}, false)
	if allOK || !hasRetryablePolicyFailure(failed) {
		if cerr := st.ClearPolicyPendingIfGen(ctx, h.Name, true, layersGen, false, 0); cerr != nil {
			return len(updated), cerr
		}
	}
	return len(updated), nil
}
