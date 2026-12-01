package client

import (
	"context"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// Checkpoints lists stored disk checkpoints and current branch heads for
// session id on c.Host (OpCheckpoints, isolation spec 21.2).
func (c *Conn) Checkpoints(ctx context.Context, id string) (api.CheckpointsResult, error) {
	var res api.CheckpointsResult
	if !c.HasFeature(api.FeatureRewind) {
		return res, &UserError{
			Msg:  "the helper on " + c.Host.Name + " is too old for checkpoints and rewind",
			Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name),
			Code: "helper_old",
		}
	}
	if err := c.Call(ctx, api.OpCheckpoints, api.CheckpointsArgs{ID: id}, &res); err != nil {
		return res, err
	}
	return CleanCheckpointsResult(res), nil
}

// Rewind restores one microvm session to a stored disk checkpoint and starts
// the sandbox again (OpRewind, isolation spec 21.2).
func (c *Conn) Rewind(ctx context.Context, a api.RewindArgs) (api.RewindResult, error) {
	var res api.RewindResult
	if !c.HasFeature(api.FeatureRewind) {
		return res, &UserError{
			Msg:  "the helper on " + c.Host.Name + " is too old for checkpoints and rewind",
			Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name),
			Code: "helper_old",
		}
	}
	if len(a.Secrets) > 0 {
		s, err := storeFromContext(ctx).LoadSettingsStrict()
		if err != nil {
			return res, err
		}
		if err := CheckSecretGrant(s, c.Host, sortedSecretKeys(a.Secrets)); err != nil {
			return res, err
		}
	}
	if err := c.Call(ctx, api.OpRewind, a, &res); err != nil {
		return res, err
	}
	res.ID = CleanLine(res.ID)
	res.Checkpoint = CleanLine(res.Checkpoint)
	res.PreRewind = CleanLine(res.PreRewind)
	return res, nil
}

// CleanCheckpointsResult cleans every display string in a CheckpointsResult.
func CleanCheckpointsResult(r api.CheckpointsResult) api.CheckpointsResult {
	r.ID = CleanLine(r.ID)
	r.Name = CleanLine(r.Name)
	r.Paused = CleanLine(r.Paused)
	r.OffReason = CleanLine(r.OffReason)
	r.CurrentRefs = cleanMap(r.CurrentRefs, CleanLine)
	if len(r.Checkpoints) > 0 {
		out := make([]api.CheckpointMeta, len(r.Checkpoints))
		for i, cp := range r.Checkpoints {
			cp.Name = CleanLine(cp.Name)
			cp.Refs = cleanMap(cp.Refs, CleanLine)
			out[i] = cp
		}
		r.Checkpoints = out
	}
	return r
}
