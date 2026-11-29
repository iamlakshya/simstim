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

// PolicyLog reads audit log decisions for one walled session (isolation spec 9.1).
func (c *Conn) PolicyLog(ctx context.Context, a api.PolicyLogArgs) (api.PolicyLogResult, error) {
	if !c.HasFeature(api.FeaturePolicyLog) {
		return api.PolicyLogResult{}, &UserError{
			Msg:  "the helper on " + c.Host.Name + " is too old for policy log",
			Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name),
			Code: "wall_helper_old",
		}
	}
	var out api.PolicyLogResult
	if err := c.Call(ctx, api.OpPolicyLog, a, &out); err != nil {
		return api.PolicyLogResult{}, err
	}
	if out.Entries == nil {
		out.Entries = []api.PolicyLogEntry{}
	}
	return out, nil
}

// WatchPolicyLog opens the streaming `policy.log.watch` bridge op on host h
// and calls emit for each existing and subsequent audit log entry until the
// stream ends or ctx is cancelled (isolation spec 9.1, 10.5).
func WatchPolicyLog(ctx context.Context, h Host, args api.PolicyLogArgs, emit func(api.PolicyLogEntry) error) error {
	t, err := HostTransport(ctx, h, false)
	if err != nil {
		return err
	}
	st, closer, err := openBridgeStream(ctx, t, h, api.OpPolicyLogWatch, args, link.KindEvents)
	if err != nil {
		return err
	}
	defer closer.Close()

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
		var e api.PolicyLogEntry
		if err := json.Unmarshal(line, &e); err != nil {
			continue
		}
		if err := emit(e); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) && ctx.Err() == nil {
		return fmt.Errorf("read policy log from %s: %w", h.Name, err)
	}
	return nil
}
