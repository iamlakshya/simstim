package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

const maxPolicyLockdownConcurrency = 8

// LockdownTarget is one host targeted by ApplyLockdown. When Apply is nil the
// host is treated as unreachable and queued in policy-pending.json.
type LockdownTarget struct {
	Name  string
	Apply func(ctx context.Context, enable bool) (api.PolicyLockdownResult, error)
}

// LockdownResult summarizes one ApplyLockdown call across targets.
type LockdownResult struct {
	Enabled    bool
	Updated    int
	Hosts      []client.LockdownHostResult
	Unreached  []string
	PersistErr error
}

// ApplyLockdown persists laptop-side lockdown state under e's Store, fans out
// lockdown to targets with bounded concurrency, and records pending retries
// serially under PolicyLock.
func (e *Engine) ApplyLockdown(ctx context.Context, targets []LockdownTarget, enable bool) (LockdownResult, error) {
	return e.applyLockdown(ctx, "", targets, enable)
}

// ApplyLockdownToHosts applies or lifts lockdown for all hosts (or onlyHost
// when non-empty) under PolicyLock with bounded concurrency, persisting laptop
// lockdown state and pending retries under e's Store.
func (e *Engine) ApplyLockdownToHosts(ctx context.Context, hosts []client.Host, onlyHost string, enable bool) (LockdownResult, error) {
	selected := hosts
	if onlyHost != "" {
		selected = nil
		for _, h := range hosts {
			if h.Name == onlyHost {
				selected = []client.Host{h}
				break
			}
		}
	}
	targets := make([]LockdownTarget, len(selected))
	for i, h := range selected {
		host := h
		targets[i] = LockdownTarget{
			Name: host.Name,
			Apply: func(hctx context.Context, en bool) (api.PolicyLockdownResult, error) {
				return client.ApplyLockdownOnHost(hctx, host, en)
			},
		}
	}
	res, err := e.applyLockdown(ctx, onlyHost, targets, enable)
	if err != nil {
		return res, err
	}
	if res.PersistErr != nil {
		return res, fmt.Errorf("record pending lockdown state: %w", res.PersistErr)
	}
	return res, nil
}

func (e *Engine) applyLockdown(ctx context.Context, onlyHost string, targets []LockdownTarget, enable bool) (LockdownResult, error) {
	cctx := e.clientCtx(ctx)
	unlock, err := client.LockPolicy(cctx)
	if err != nil {
		return LockdownResult{}, FromError(err)
	}
	defer unlock()

	if err := e.store.SetLaptopLockdown(cctx, enable, onlyHost); err != nil {
		return LockdownResult{}, FromError(err)
	}

	outs := make([]client.LockdownHostResult, len(targets))
	sem := make(chan struct{}, maxPolicyLockdownConcurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, t LockdownTarget) {
			defer wg.Done()
			hr := client.LockdownHostResult{Host: t.Name}
			if t.Apply == nil {
				hr.Unreached = true
				outs[idx] = hr
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-cctx.Done():
				hr.Unreached = true
				hr.Error = cctx.Err().Error()
				outs[idx] = hr
				return
			}
			hctx, cancel := context.WithTimeout(cctx, client.PolicyPushHostTimeout)
			res, err := t.Apply(hctx, enable)
			cancel()
			if err != nil {
				hr.Unreached = true
				hr.Error = err.Error()
				outs[idx] = hr
				return
			}
			hr.Updated = res.Updated
			hr.Failed = res.Failed
			if len(res.Failed) > 0 {
				hr.Unreached = true
				hr.Error = fmt.Sprintf("%d sandbox(es) did not update", len(res.Failed))
			}
			outs[idx] = hr
		}(i, t)
	}
	wg.Wait()

	var updated int
	var reached, unreached []string
	for _, o := range outs {
		if o.Unreached {
			unreached = append(unreached, o.Host)
			continue
		}
		reached = append(reached, o.Host)
		updated += len(o.Updated)
	}
	sort.Strings(unreached)

	var persistErrs []error
	for _, name := range reached {
		if perr := e.store.ClearPolicyPending(cctx, name, false, true); perr != nil {
			persistErrs = append(persistErrs, perr)
		}
	}
	if len(unreached) > 0 {
		en := enable
		if perr := e.store.MarkPolicyPending(cctx, unreached, false, &en); perr != nil {
			persistErrs = append(persistErrs, perr)
		}
	}
	return LockdownResult{
		Enabled:    enable,
		Updated:    updated,
		Hosts:      outs,
		Unreached:  unreached,
		PersistErr: errors.Join(persistErrs...),
	}, nil
}

// AddConfigPolicyRuleRequest saves one allow/deny rule into a config.toml
// layer after enforcing [lock] rules, under PolicyLock, and pushes the updated
// layer to matching running sandboxes.
type AddConfigPolicyRuleRequest struct {
	LayerKind string
	LayerName string
	Action    string
	Door      string
	Target    string
}

// AddConfigPolicyRuleResult summarizes one config-layer policy rule write.
// PushOpErr holds an independent host-load, transport, or pending-state
// persistence failure, distinct from PushErr's per-sandbox failure summary.
type AddConfigPolicyRuleResult struct {
	RuleID    string
	Added     bool
	Push      client.PolicyPushResult
	PushErr   error
	PushOpErr error
}

// AddConfigPolicyRule enforces [lock] rules, writes a config-layer policy rule
// to e's Store under PolicyLock, and pushes the updated layer to matching
// running sandboxes across saved hosts.
func (e *Engine) AddConfigPolicyRule(ctx context.Context, req AddConfigPolicyRuleRequest) (AddConfigPolicyRuleResult, error) {
	cctx := e.clientCtx(ctx)
	door := req.Door
	if door == "" {
		door = api.DefaultPolicyDoor
	}
	unlock, err := client.LockPolicy(cctx)
	if err != nil {
		return AddConfigPolicyRuleResult{}, FromError(err)
	}
	defer unlock()

	rawSettings, err := e.store.LoadSettingsRawStrict()
	if err != nil {
		return AddConfigPolicyRuleResult{}, FromError(err)
	}
	if err := client.CheckConfigLayerLock(rawSettings, nil, api.LayerKind(req.LayerKind), req.LayerName, req.Action, door, req.Target); err != nil {
		return AddConfigPolicyRuleResult{}, FromError(err)
	}

	ruleID, added, err := client.AddConfigPolicyDoorRule(cctx, req.LayerKind, req.LayerName, req.Action, door, req.Target)
	if err != nil {
		return AddConfigPolicyRuleResult{}, FromError(err)
	}
	out := AddConfigPolicyRuleResult{RuleID: ruleID, Added: added}
	hosts, herr := e.store.LoadHosts()
	if herr != nil {
		out.PushOpErr = herr
		out.PushErr = FromError(herr)
		return out, nil
	}
	if len(hosts) == 0 {
		return out, nil
	}
	pushRes, pushErr := client.PushPolicyToHosts(cctx, hosts, client.PolicyScope{Kind: req.LayerKind, Name: req.LayerName}, false)
	out.Push = pushRes
	if pushErr != nil {
		out.PushOpErr = pushErr
		out.PushErr = &Error{
			Code:    "policy_push_failed",
			Kind:    client.KindFailed,
			Message: "saved the policy rule, but live update failed: " + pushErr.Error(),
			Try:     Try{Action: "policy apply"},
		}
	} else if len(pushRes.Failed) > 0 {
		out.PushErr = &Error{
			Code:    "policy_push_failed",
			Kind:    client.KindFailed,
			Message: fmt.Sprintf("saved the policy rule, but live update failed for %d sandbox(es)", len(pushRes.Failed)),
			Try:     Try{Text: brand.Name + " policy apply"},
		}
	}
	return out, nil
}
