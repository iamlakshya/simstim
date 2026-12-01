package client

import (
	"context"
	"errors"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
)

// ForkArgs asks a host to copy a walled session into one or more new sessions.
type ForkArgs = api.ForkArgs

// ForkItem is one requested child of a fork operation.
type ForkItem = api.ForkItem

// ForkError describes why one child of a fork did not start.
type ForkError = api.ForkError

// ForkResult reports the source session and every child requested by fork.
type ForkResult = api.ForkResult

// Fork copies a walled session into one or more new independent sessions on
// this host (isolation spec 6.5). The caller fetches the source session's
// secrets into a.Secrets so each child gets fresh bound or exposed secrets.
func (c *Conn) Fork(ctx context.Context, a ForkArgs) (*ForkResult, error) {
	if !c.HasFeature(api.FeatureFork) {
		return nil, c.tooOldToFork()
	}
	if a.Name != "" {
		if err := CheckSessionName(a.Name); err != nil {
			return nil, err
		}
	}
	if len(a.Secrets) > 0 {
		if err := CheckSecretGrant(storeFromContext(ctx).LoadSettings(), c.Host, sortedSecretKeys(a.Secrets)); err != nil {
			return nil, err
		}
	}
	var res ForkResult
	if err := c.Call(ctx, api.OpFork, a, &res); err != nil {
		var ue *UserError
		if errors.As(err, &ue) && ue.Code == "unknown_op" {
			return nil, c.tooOldToFork()
		}
		return nil, err
	}
	for _, ch := range res.Children {
		if ch.Session != nil {
			if err := checkSessionID(c.Host.Name, ch.Session.ID); err != nil {
				return nil, err
			}
		}
	}
	return &res, nil
}

func (c *Conn) tooOldToFork() error {
	return &UserError{
		Msg:  "the helper on " + c.Host.Name + " is too old to fork a session",
		Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name) + " (updates the helper)",
		Code: "helper_old",
	}
}
