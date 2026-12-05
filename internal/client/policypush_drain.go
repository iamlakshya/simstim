package client

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iamlakshya/simstim/internal/api"
)

// DrainPendingPolicyForHost sends any recorded pending lockdown and/or config
// layer updates to a host that was previously unreachable (spec 8.8 step 3 & 4).
// It sends NOTHING to a host not recorded in policy-pending.json, serialises
// pending delivery under PolicyLock with version checks so newer updates are
// never overwritten or erased, and surfaces read, delivery or persistence
// failures while retaining failed entries for retry.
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

	var drainErrs []error

	// 1. Lockdown comes from no config file, so it applies even if config.toml is broken.
	if entry.Lockdown != nil {
		en := *entry.Lockdown
		res, lerr := conn.PolicyLockdown(pctx, en)
		switch {
		case lerr != nil:
			drainErrs = append(drainErrs, fmt.Errorf("apply pending lockdown on %s: %w", h.Name, lerr))
		case len(res.Failed) > 0:
			drainErrs = append(drainErrs, fmt.Errorf("apply pending lockdown on %s: failed for %s", h.Name, CleanLine(strings.Join(res.Failed, ", "))))
		default:
			if cerr := st.ClearPolicyPendingIfGen(pctx, h.Name, false, 0, true, entry.LockdownGen); cerr != nil {
				drainErrs = append(drainErrs, fmt.Errorf("clear pending policy state: %w", cerr))
			}
			lockdownApplied = &en
		}
	}

	// 2. Pending config layers require a valid config.toml (spec 8.2 rule 4).
	if entry.Layers {
		var layerErr error
		updatedCount, layerErr = drainPendingLayersForHost(pctx, st, h, conn, sessions, entry.LayersGen)
		if layerErr != nil {
			drainErrs = append(drainErrs, layerErr)
		}
	}
	if len(drainErrs) > 0 {
		return updatedCount, lockdownApplied, errors.Join(drainErrs...)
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
			return 0, fmt.Errorf("reload host %s for pending policy: %w", h.Name, ferr)
		}
	} else {
		h = fh
	}
	if sessions == nil {
		var lerr error
		sessions, lerr = conn.Sessions(ctx)
		if lerr != nil {
			return 0, fmt.Errorf("list sessions on %s for pending policy: %w", h.Name, lerr)
		}
	}
	updated, failed, allOK := pushPolicyOnConn(ctx, conn, h, s, sessions, PolicyScope{Kind: "all"}, false)
	if allOK || !hasRetryablePolicyFailure(failed) {
		if cerr := st.ClearPolicyPendingIfGen(ctx, h.Name, true, layersGen, false, 0); cerr != nil {
			return len(updated), fmt.Errorf("clear pending policy state: %w", cerr)
		}
		return len(updated), nil
	}
	return len(updated), pendingPolicyReplaceError(ctx, h.Name, failed)
}

func pendingPolicyReplaceError(ctx context.Context, hostName string, failed []PolicyPushFailure) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("apply pending policy on %s: %w", hostName, ctxErr)
	}
	var parts []string
	for _, f := range failed {
		if !isRetryablePolicyFailure(f) {
			continue
		}
		label := CleanLine(f.SessionID)
		if label == "" {
			label = CleanLine(f.Session)
		}
		msg := CleanLine(f.Error)
		switch {
		case label != "" && msg != "":
			parts = append(parts, label+": "+msg)
		case msg != "":
			parts = append(parts, msg)
		case label != "":
			parts = append(parts, label)
		}
	}
	if len(parts) == 0 {
		return fmt.Errorf("apply pending policy on %s: %d session(s) failed", hostName, len(failed))
	}
	return fmt.Errorf("apply pending policy on %s: %s", hostName, strings.Join(parts, "; "))
}
