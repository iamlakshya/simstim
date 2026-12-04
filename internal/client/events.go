package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/link"
)

// Prune lists or removes stopped sessions on this host that have no commits
// waiting to be pulled (isolation spec 17.6).
func (c *Conn) Prune(ctx context.Context, a api.PruneArgs) (api.PruneResult, error) {
	if !c.HasFeature(api.FeatureEvents) {
		return api.PruneResult{}, &UserError{
			Msg:  "the helper on " + c.Host.Name + " is too old for prune",
			Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name),
			Code: "wall_helper_old",
		}
	}
	var out api.PruneResult
	err := c.Call(ctx, api.OpPrune, a, &out)
	if err == nil && !a.DryRun {
		var removedIDs []string
		for _, s := range out.Sessions {
			if s.Action == "removed" && s.ID != "" {
				removedIDs = append(removedIDs, s.ID)
			}
		}
		c.storeFor(ctx).ForgetCopyInBatch(ctx, c.Host.Name, removedIDs)
	}
	return out, err
}

// FinishSession finishes a throwaway (`new --rm`) session once its program has
// exited, removing it unless commits have not been pulled (spec 17.6).
func (c *Conn) FinishSession(ctx context.Context, id string) (api.SessionFinishResult, error) {
	if !c.HasFeature(api.FeatureEvents) {
		return api.SessionFinishResult{}, &UserError{
			Msg:  "the helper on " + c.Host.Name + " is too old for --rm",
			Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name),
			Code: "wall_helper_old",
		}
	}
	var out api.SessionFinishResult
	err := c.Call(ctx, api.OpSessionFinish, api.SessionFinishArgs{ID: id}, &out)
	if err == nil && out.Action == "removed" {
		c.storeFor(ctx).ForgetCopyInBatch(ctx, c.Host.Name, []string{id})
	}
	return out, err
}

// WatchEvents opens the streaming `events.watch` bridge op on host h and calls
// emit for each session or sandbox event until the stream ends or ctx is
// cancelled (spec 10.5, 17.6).
func WatchEvents(ctx context.Context, h Host, args api.EventsWatchArgs, emit func(api.WatchEvent) error) error {
	return watchEvents(ctx, h, args, nil, emit)
}

func watchEvents(ctx context.Context, h Host, args api.EventsWatchArgs, onReady func(), emit func(api.WatchEvent) error) error {
	t, err := HostTransport(ctx, h, false)
	if err != nil {
		return err
	}
	st, closer, err := openBridgeStream(ctx, t, h, api.OpEventsWatch, args, link.KindEvents)
	if err != nil {
		return err
	}
	defer closer.Close()
	if onReady != nil {
		onReady()
	}

	stop := context.AfterFunc(ctx, func() {
		_ = closer.Close()
	})
	defer stop()

	sc := bufio.NewScanner(st)
	sc.Buffer(make([]byte, 8<<10), 256<<10)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev api.WatchEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			DebugLog().Debug("drop malformed watch event", "host", h.Name, "err", err)
			continue
		}
		ev.Host = h.Name
		if err := emit(ev); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) && ctx.Err() == nil {
		return fmt.Errorf("read events from %s: %w", h.Name, err)
	}
	return nil
}
