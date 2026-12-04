package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

// serveEventsWatch serves the streaming `events.watch` bridge op directly in
// the bridge using link.KindEvents and link.BridgeOpener() (spec 10.5, 17.6).
func (b *bridge) serveEventsWatch(ctx context.Context, req proto.Request, r *bufio.Reader, out io.Writer) bool {
	if err := CheckCaller(); err != nil {
		b.reply(req.ID, nil, err)
		return false
	}
	var args api.EventsWatchArgs
	if !b.decodeOptionalArgs(req, &args) {
		return false
	}
	if args.Session != "" && !validID(args.Session) {
		b.reply(req.ID, nil, noSessionErr(args.Session))
		return false
	}
	logPath := paths.EventsLog()
	var (
		snapshot    []api.WatchEvent
		startOffset int64
		startInode  uint64
	)
	if !args.Follow {
		var err error
		snapshot, err = ReadWatchEvents(args.Session, args.Limit)
		if err != nil {
			b.reply(req.ID, nil, UserError("events_read", "cannot read host events: "+err.Error(), "Check permissions on "+homeRel(logPath, "")+" and try again."))
			return false
		}
	} else {
		// Snapshot the current log position before confirming OK so events
		// written immediately after the handshake completes are never skipped.
		_ = paths.EnsurePrivateDir(filepath.Dir(logPath))
		if f, err := diag.OpenPlain(logPath); err == nil {
			if fi, serr := f.Stat(); serr == nil {
				startOffset = fi.Size()
				startInode = fileInode(fi)
			}
			_ = f.Close()
		} else if !errors.Is(err, os.ErrNotExist) {
			b.reply(req.ID, nil, UserError("events_read", "cannot read host events: "+err.Error(), "Check permissions on "+homeRel(logPath, "")+" and try again."))
			return false
		}
	}

	tail := &boundedFileTailer{
		path:          logPath,
		offset:        startOffset,
		inode:         startInode,
		maxChunkBytes: 256 << 10,
		maxLineBytes:  maxEventsReadBuffer,
	}
	defer func() { _ = tail.Close() }()

	emitSnapshot := func(st *link.Stream) error {
		for _, ev := range snapshot {
			line, merr := json.Marshal(ev)
			if merr != nil {
				continue
			}
			if _, werr := st.Write(append(line, '\n')); werr != nil {
				return werr
			}
		}
		return nil
	}
	onChange := func(fctx context.Context, st *link.Stream) error {
		return tail.drainAll(fctx, func(raw []byte, oversized bool, _ os.FileInfo) error {
			if oversized {
				return nil
			}
			line := bytes.TrimSpace(raw)
			if len(line) == 0 {
				return nil
			}
			if args.Session != "" && !eventMatchesSession(line, args.Session) {
				return nil
			}
			_, err := st.Write(append(line, '\n'))
			return err
		})
	}

	return b.serveBridgeLinkStream(
		ctx,
		req.ID,
		args,
		r,
		out,
		emitSnapshot,
		args.Follow,
		[]string{filepath.Dir(logPath)},
		onChange,
	)
}

func eventMatchesSession(line []byte, sessionID string) bool {
	var ev api.WatchEvent
	return json.Unmarshal(line, &ev) == nil && ev.Session == sessionID
}
