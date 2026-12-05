package client

import (
	"context"
	"errors"

	"github.com/iamlakshya/simstim/internal/api"
)

// StopArgs asks a host to stop a session while keeping its state on disk.
type StopArgs = api.StopArgs

// StopResult is what a stop did: the session's updated row, and whether
// it was already stopped.
type StopResult = api.StopResult

// Stop stops a session on the host and keeps its folder, manifest, worktree
// and conversation for a later resume or restore.
func (c *Conn) Stop(ctx context.Context, id string) (*StopResult, error) {
	return c.StopWith(ctx, StopArgs{ID: id})
}

// StopWith stops a session on the host using the options in a, such as
// KeepMemory to save a microvm's RAM snapshot to disk (decision 0067, DX 17).
func (c *Conn) StopWith(ctx context.Context, a StopArgs) (*StopResult, error) {
	if err := c.requireFeature("stop", "to stop a session", "helper_old"); err != nil {
		return nil, err
	}
	if a.KeepMemory {
		if err := c.requireFeature(api.FeatureKeepMemory, "to keep memory on stop", "helper_old"); err != nil {
			return nil, err
		}
	}
	var r StopResult
	if err := c.Call(ctx, api.OpStop, a, &r); err != nil {
		return nil, c.stopError(err)
	}
	if err := checkSessionID(c.Host.Name, r.Session.ID); err != nil {
		return nil, err
	}
	return &r, nil
}

func (c *Conn) stopError(err error) error {
	var ue *UserError
	if errors.As(err, &ue) && ue.Code == "unknown_op" {
		return c.tooOldToStop()
	}
	return err
}

func (c *Conn) tooOldToStop() error {
	return helperOldError(c.Host.Name, "to stop a session", "helper_old")
}
