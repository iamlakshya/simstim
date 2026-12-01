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
	Updated    int
	Unreached  []string
	PersistErr error
}

// ApplyLockdown persists laptop-side lockdown state under e's Store, fans out
// lockdown to targets with bounded concurrency, and records pending retries
// serially under PolicyLock.
func (e *Engine) ApplyLockdown(ctx context.Context, targets []LockdownTarget, enable bool) (LockdownResult, error) {
	cctx := e.clientCtx(ctx)
	unlock, err := client.LockPolicy(cctx)
	if err != nil {
		return LockdownResult{}, FromError(err)
	}
	defer unlock()

	if err := e.store.SetLaptopLockdown(cctx, enable, ""); err != nil {
		return LockdownResult{}, FromError(err)
	}

	type hostRes struct {
		name      string
		updated   int
		unreached bool
	}
	outs := make([]hostRes, len(targets))
	sem := make(chan struct{}, maxPolicyLockdownConcurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, t LockdownTarget) {
			defer wg.Done()
			outs[idx].name = t.Name
			if t.Apply == nil {
				outs[idx].unreached = true
				return
			}
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-cctx.Done():
				outs[idx].unreached = true
				return
			}
			hctx, cancel := context.WithTimeout(cctx, client.PolicyPushHostTimeout)
			res, err := t.Apply(hctx, enable)
			cancel()
			if err != nil || len(res.Failed) > 0 {
				outs[idx].unreached = true
				return
			}
			outs[idx].updated = len(res.Updated)
		}(i, t)
	}
	wg.Wait()

	var updated int
	var reached, unreached []string
	for _, o := range outs {
		if o.unreached {
			unreached = append(unreached, o.name)
			continue
		}
		reached = append(reached, o.name)
		updated += o.updated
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
		Updated:    updated,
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
type AddConfigPolicyRuleResult struct {
	RuleID  string
	Added   bool
	Push    client.PolicyPushResult
	PushErr error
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
		out.PushErr = FromError(herr)
		return out, nil
	}
	if len(hosts) == 0 {
		return out, nil
	}
	pushRes, pushErr := client.PushPolicyToHosts(cctx, hosts, client.PolicyScope{Kind: req.LayerKind, Name: req.LayerName}, false)
	out.Push = pushRes
	if pushErr != nil {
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
