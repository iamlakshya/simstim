package egress

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/iamlakshya/simstim/internal/api"
)

// Allow adds a live allow rule on the running egress process.
func (c *Client) Allow(ctx context.Context, target string) error {
	_, err := c.call(ctx, "policy.allow", TargetArgs{Target: target})
	return err
}

// AllowWithSnapshot adds a live allow rule (or --once rule when once is true)
// and returns the resulting PolicySnapshot.
func (c *Client) AllowWithSnapshot(ctx context.Context, target string, once bool, count int) (api.PolicySnapshot, error) {
	return c.AllowWithOptions(ctx, TargetArgs{Target: target, Once: once, Count: count})
}

// AllowWithOptions adds a live allow rule (permanent, --once, or --for via
// ExpiresAt) and returns the resulting PolicySnapshot.
func (c *Client) AllowWithOptions(ctx context.Context, args TargetArgs) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.allow", args)
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// Deny adds a live deny rule on the running egress process.
func (c *Client) Deny(ctx context.Context, target string) error {
	_, err := c.call(ctx, "policy.deny", TargetArgs{Target: target})
	return err
}

// DenyWithSnapshot adds a live deny rule and returns the resulting PolicySnapshot.
func (c *Client) DenyWithSnapshot(ctx context.Context, target string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.deny", TargetArgs{Target: target})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// AllowPush adds a live push grant for one repository on the running egress
// process.
func (c *Client) AllowPush(ctx context.Context, repo string) error {
	_, err := c.AllowPushWithSnapshot(ctx, repo)
	return err
}

// AllowPushWithSnapshot adds a live push grant for one repository and returns
// the resulting PolicySnapshot.
func (c *Client) AllowPushWithSnapshot(ctx context.Context, repo string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.allow_push", TargetArgs{Target: repo})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// DenyPush removes a live push grant for one repository on the running egress
// process.
func (c *Client) DenyPush(ctx context.Context, repo string) error {
	_, err := c.DenyPushWithSnapshot(ctx, repo)
	return err
}

// DenyPushWithSnapshot removes a live push grant for one repository and
// returns the resulting PolicySnapshot.
func (c *Client) DenyPushWithSnapshot(ctx context.Context, repo string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.deny_push", TargetArgs{Target: repo})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// RemoveRule removes a removable session rule by ID or target string.
func (c *Client) RemoveRule(ctx context.Context, idOrTarget string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.rm", TargetArgs{Target: idOrTarget})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// PolicySnapshot returns the session's active rules and currently open held requests.
func (c *Client) PolicySnapshot(ctx context.Context) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.ls", nil)
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// PolicyCheck asks the running egress process to evaluate a policy target
// against its live policy and the host's own network interface addresses.
func (c *Client) PolicyCheck(ctx context.Context, args api.PolicyCheckArgs) (api.PolicyDecision, error) {
	raw, err := c.call(ctx, "policy.check", args)
	if err != nil {
		return api.PolicyDecision{}, err
	}
	var dec api.PolicyDecision
	if err := json.Unmarshal(raw, &dec); err != nil {
		return api.PolicyDecision{}, fmt.Errorf("egress client: decode policy check: %w", err)
	}
	return dec, nil
}

// AnswerHold resolves an open held request by opaque ID with action ("once",
// "session" or "deny").
func (c *Client) AnswerHold(ctx context.Context, holdID, action string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "hold.answer", HoldAnswerArgs{HoldID: holdID, Action: action})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// RefuseHold refuses one held request by its opaque ID.
func (c *Client) RefuseHold(ctx context.Context, holdID string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.refuse", HoldAnswerArgs{HoldID: holdID})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

func decodePolicySnapshot(raw json.RawMessage) (api.PolicySnapshot, error) {
	var snap api.PolicySnapshot
	if len(raw) == 0 {
		return snap, nil
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		return api.PolicySnapshot{}, fmt.Errorf("egress client: decode policy snapshot: %w", err)
	}
	return snap, nil
}

// Reload replaces the policy TOML on the running egress process atomically.
func (c *Client) Reload(ctx context.Context, policyTOML string) error {
	_, err := c.call(ctx, "policy.reload", ReloadArgs{PolicyTOML: policyTOML})
	return err
}

// ReloadWithGrants atomically replaces the policy TOML and installs timed
// session grants on the running egress process, returning the resulting
// PolicySnapshot. If the policy or any grant fails validation or lock checks,
// the previous egress policy stays active unchanged.
func (c *Client) ReloadWithGrants(ctx context.Context, policyTOML string, timedGrants []TargetArgs) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.reload", ReloadArgs{
		PolicyTOML:  policyTOML,
		TimedGrants: timedGrants,
	})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// AllowTools grants model API tool names (such as web_fetch or mcp) for host
// on the running egress process.
func (c *Client) AllowTools(ctx context.Context, host string, tools []string) error {
	_, err := c.AllowToolsWithSnapshot(ctx, host, tools)
	return err
}

// AllowToolsWithSnapshot grants model API tool names for host and returns the
// resulting PolicySnapshot.
func (c *Client) AllowToolsWithSnapshot(ctx context.Context, host string, tools []string) (api.PolicySnapshot, error) {
	raw, err := c.call(ctx, "policy.allow_tools", AllowToolsArgs{Host: host, Tools: tools})
	if err != nil {
		return api.PolicySnapshot{}, err
	}
	return decodePolicySnapshot(raw)
}

// ArmSecrets installs or updates bound credentials in the egress process's
// memory (decision 0032).
func (c *Client) ArmSecrets(ctx context.Context, creds []BoundCredential) error {
	_, err := c.call(ctx, "secrets.arm", ArmSecretsArgs{Secrets: creds})
	return err
}

// ArmJudgeKey installs or replaces the classifier model judge's secret key in
// the egress process's memory only (decision 0032).
func (c *Client) ArmJudgeKey(ctx context.Context, name string, value api.Secret) error {
	_, err := c.call(ctx, "judge.arm_key", JudgeKeyArgs{Name: name, Value: value})
	return err
}

// ArmDecoys installs or replaces the active decoy tripwires in the egress
// process's memory only (isolation spec 21.7).
func (c *Client) ArmDecoys(ctx context.Context, decoys []DecoyTripwire) error {
	_, err := c.call(ctx, "decoys.arm", ArmDecoysArgs{Decoys: decoys})
	return err
}

// Usage queries the running egress process for cumulative model token usage.
func (c *Client) Usage(ctx context.Context) (UsageSummary, error) {
	raw, err := c.call(ctx, "usage", nil)
	if err != nil {
		return UsageSummary{}, err
	}
	var res UsageSummary
	if err := json.Unmarshal(raw, &res); err != nil {
		return UsageSummary{}, fmt.Errorf("egress client: decode usage: %w", err)
	}
	return res, nil
}

// Status queries the running egress process for its status and dumpable flag.
func (c *Client) Status(ctx context.Context) (StatusResult, error) {
	raw, err := c.call(ctx, "status", nil)
	if err != nil {
		return StatusResult{}, err
	}
	var res StatusResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return StatusResult{}, fmt.Errorf("egress client: decode status: %w", err)
	}
	return res, nil
}

// Sentinels queries the running egress process for active opaque sentinel
// tokens (never real secret values) so image save can scan for leaked sentinels
// (isolation spec 21.3 step 5).
func (c *Client) Sentinels(ctx context.Context) (map[string]string, error) {
	raw, err := c.call(ctx, "sentinels", nil)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var res map[string]string
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("egress client: decode sentinels: %w", err)
	}
	return res, nil
}
