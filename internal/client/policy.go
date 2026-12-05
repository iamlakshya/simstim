package client

import (
	"context"
	"errors"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/grant"
)

func (c *Conn) needPolicy() error {
	if c.HasFeature(api.FeaturePolicy) {
		return nil
	}
	return &UserError{
		Msg:  "the helper on " + c.Host.Name + " is too old for policy commands",
		Hint: brand.Name + " host upgrade " + ShellWord(c.Host.Name),
		Code: "wall_helper_old",
	}
}

// PolicyList returns a running session's effective network policy and currently
// open held requests.
func (c *Conn) PolicyList(ctx context.Context, id string) (api.PolicySnapshot, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicySnapshot{}, err
	}
	var out api.PolicySnapshot
	if err := c.Call(ctx, api.OpPolicyLs, api.PolicyListArgs{ID: id}, &out); err != nil {
		return api.PolicySnapshot{}, err
	}
	return out, nil
}

// PolicyCheck asks the session's egress process on the host which rule and
// layer decide a target (including the host's own interface addresses).
// On older helpers without policy.check it returns supported=false so the
// caller can fall back to PolicyList.
func (c *Conn) PolicyCheck(ctx context.Context, a api.PolicyCheckArgs) (dec api.PolicyDecision, supported bool, err error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicyDecision{}, false, err
	}
	if !c.HasFeature(api.FeaturePolicyCheck) {
		return api.PolicyDecision{}, false, nil
	}
	if err := c.Call(ctx, api.OpPolicyCheck, a, &dec); err != nil {
		return api.PolicyDecision{}, true, err
	}
	return dec, true, nil
}

// PolicyAdd adds a live allow or deny rule to a running session.
func (c *Conn) PolicyAdd(ctx context.Context, a api.PolicyAddArgs) (api.PolicyRuleResult, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicyRuleResult{}, err
	}
	var out api.PolicyRuleResult
	if err := c.Call(ctx, api.OpPolicyAdd, a, &out); err != nil {
		return api.PolicyRuleResult{}, err
	}
	return out, nil
}

// PolicyRemove removes a session rule by its ID or target string.
func (c *Conn) PolicyRemove(ctx context.Context, id, target string) (api.PolicySnapshot, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicySnapshot{}, err
	}
	var out api.PolicySnapshot
	if err := c.Call(ctx, api.OpPolicyRm, api.PolicyRemoveArgs{ID: id, Target: target}, &out); err != nil {
		return api.PolicySnapshot{}, err
	}
	return out, nil
}

// PolicyRefuse refuses one open held network request by its opaque ID.
func (c *Conn) PolicyRefuse(ctx context.Context, id, holdID string) (api.PolicySnapshot, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicySnapshot{}, err
	}
	var out api.PolicySnapshot
	if err := c.Call(ctx, api.OpPolicyRefuse, api.PolicyRefuseArgs{ID: id, HoldID: holdID}, &out); err != nil {
		return api.PolicySnapshot{}, err
	}
	return out, nil
}

// AnswerHold answers one open held network request ("once", "session" or "deny").
func (c *Conn) AnswerHold(ctx context.Context, id, holdID, action string) (api.PolicySnapshot, error) {
	if err := c.needPolicy(); err != nil {
		return api.PolicySnapshot{}, err
	}
	var out api.PolicySnapshot
	if err := c.Call(ctx, api.OpHoldAnswer, api.HoldAnswerArgs{ID: id, HoldID: holdID, Action: action}, &out); err != nil {
		return api.PolicySnapshot{}, err
	}
	return out, nil
}

// CheckGrantTarget validates a network grant target using the public suffix and
// IDNA rules (isolation spec 7.2, 9.3). Shared-suffix wildcards and unconfirmed
// IDNs fail with KindRefused (exit code 5).
func CheckGrantTarget(raw string, opts grant.CheckOptions) (string, error) {
	target, err := grant.CheckTarget(raw, opts)
	if err == nil {
		return target, nil
	}
	var ce *grant.CheckError
	if errors.As(err, &ce) {
		kind := KindUsage
		if ce.Code == grant.CodeWildcard || ce.Code == grant.CodeIDN {
			kind = KindRefused
		}
		return "", &UserError{
			Msg:  ce.Msg,
			Hint: ce.Hint,
			Code: ce.Code,
			Kind: kind,
		}
	}
	return "", &UserError{
		Msg:  err.Error(),
		Hint: "Pass a host such as api.example.com or api.example.com:443.",
		Code: grant.CodeInvalid,
		Kind: KindUsage,
	}
}
