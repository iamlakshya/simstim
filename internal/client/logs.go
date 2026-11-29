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

// SessionLogs reads merged, redacted host-side logs (holder.log, supervisor.log
// and setup.log) for one session (DX 11, decision 0067).
func (c *Conn) SessionLogs(ctx context.Context, a api.SessionLogsArgs) (api.SessionLogsResult, error) {
	if !c.HasFeature(api.FeatureLogs) {
		return api.SessionLogsResult{}, &UserError{
			Msg:  "the helper on " + c.Host.Name + " is too old for logs",
			Hint: brand.Name + " host upgrade " + ShellQuote(c.Host.Name),
			Code: "helper_old",
		}
	}
	var out api.SessionLogsResult
	if err := c.Call(ctx, api.OpLogs, a, &out); err != nil {
		return api.SessionLogsResult{}, err
	}
	if out.Entries == nil {
		out.Entries = []api.SessionLogEntry{}
	}
	return out, nil
}

// WatchSessionLogs opens the streaming `logs.watch` bridge op on host h and
// calls emit for each existing and newly appended redacted session log entry
// until the stream ends or ctx is cancelled (DX 11, decision 0067).
func WatchSessionLogs(ctx context.Context, h Host, args api.SessionLogsArgs, emit func(api.SessionLogEntry) error) error {
	t, err := HostTransport(ctx, h, false)
	if err != nil {
		return err
	}
	st, closer, err := openBridgeStream(ctx, t, h, api.OpLogsWatch, args, link.KindEvents)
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
		var e api.SessionLogEntry
		if err := json.Unmarshal(line, &e); err != nil {
			continue
		}
		if err := emit(e); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) && ctx.Err() == nil {
		return fmt.Errorf("read session logs from %s: %w", h.Name, err)
	}
	return nil
}
