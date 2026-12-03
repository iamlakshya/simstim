package client

import (
	"context"
	"errors"
	"time"

	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/keys"
)

// reconnect keeps trying to reach the session again. It returns detached=true
// if the user pressed the detach key meanwhile.
func (a *attacher) reconnect(ctx context.Context) (detached bool, err error) {
	a.res.Reconnects++
	reason := a.takeDropped()
	if reason == "" {
		reason = "the connection closed"
	}
	since := diag.Now()
	DebugLog().Debug("connection lost", diag.CatKey, diag.CatNet, "reason", reason)
	a.launchMasterState(ctx, "drop")
	// Only draw reconnect UI when the terminal is between escape sequences and
	// UTF-8 characters; otherwise keep the unfinished sequence intact until
	// replay supplies its remaining bytes.
	canDrawUI := a.guard.idle()
	var flashed bool
	if canDrawUI {
		if err := a.write(ctx, a.reconnectTitle()); err != nil {
			return false, err
		}
		defer func() {
			if !a.guard.idle() {
				return
			}
			_ = a.write(ctx, []byte("\x1b]9;4;0\x1b\\\x1b[23;0t"))
			if len(a.tracker.M.Title) > 0 {
				_ = a.write(ctx, a.tracker.M.Title) // for terminals without a title stack
			}
		}()
	}
	banner := time.NewTimer(bannerAfter)
	defer banner.Stop()
	delay := time.Duration(0)
	for {
		det, werr := a.waitToRetry(ctx, banner.C, delay, canDrawUI, &flashed)
		if werr != nil {
			return false, werr
		}
		if det {
			return true, nil
		}
		missed := a.res.Missed
		done, err := a.tryReconnect(ctx, flashed)
		if done && err == nil {
			a.noteReconnect(ctx, reason, since, a.res.Missed-missed)
		}
		if done {
			return false, err
		}
		DebugLog().Debug("reconnect failed", diag.CatKey, diag.CatNet, "err", err)
		delay = nextRetry(delay)
	}
}

// reconnectTitle says in the terminal's title that the link is down. It
// pushes the title first, so that it can be put back as it was. The title
// holds the session's ID, which the host sent: it gets a cleaned copy,
// with no BEL or ESC to end it early.
func (a *attacher) reconnectTitle() []byte {
	return []byte("\x1b]9;4;3\x1b\\\x1b[22;0t\x1b]2;" + CleanLine("⧗ reconnecting · "+a.key) + "\x1b\\")
}

// waitToRetry waits for the next try: the retry delay, or a key press. It
// returns detached=true when the user pressed the detach key, the terminal
// closed, or the attach was cancelled. The banner shows once, after a while,
// when canDrawUI is true.
func (a *attacher) waitToRetry(ctx context.Context, banner <-chan time.Time, delay time.Duration, canDrawUI bool, flashed *bool) (detached bool, err error) {
	retry := time.NewTimer(delay)
	defer retry.Stop()
	for {
		select {
		case <-banner:
			if canDrawUI && a.guard.idle() {
				if err := a.flash(ctx, "connection lost · reconnecting · keys are not sent · "+a.o.Settings.Attach.DetachKey+" to leave"); err != nil {
					return false, err
				}
				*flashed = true
			}
		case b, ok := <-a.inCh:
			if !ok {
				if err := a.in.err(); err != nil {
					return false, err
				}
				return true, nil
			}
			a.tr.took()
			for _, p := range a.filter.Feed(b) {
				if p.Kind == keys.Match && p.Index == 0 && !p.Release && !p.Repeat {
					return true, nil
				}
			}
			_ = a.filter.Flush()
			a.in.ask()
			return false, nil // a key press: try again now
		case <-retry.C:
			return false, nil
		case <-ctx.Done():
			return true, nil
		}
	}
}

// tryReconnect dials the host again and resumes the session. done is true
// when the attach goes on (err is nil) or must end with err; false means
// try again later.
func (a *attacher) tryReconnect(ctx context.Context, flashed bool) (done bool, err error) {
	a.ssh.ExitMaster(ctx)
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	conn, err := Dial(dctx, a.o.Host, false)
	cancel()
	var ue *UserError
	if err != nil {
		return errors.As(err, &ue), err
	}
	a.conn.Close()
	a.closeWriter()
	a.setConn(conn)
	cols, rows, xpx, ypx := a.size()
	before := a.cu.Offset
	att, err := a.handshake(ctx, a.cu.Offset, cols, rows, xpx, ypx, true)
	if err != nil {
		return errors.As(err, &ue), err
	}
	if flashed && a.guard.idle() {
		if err := a.clearFlash(ctx); err != nil {
			return true, err
		}
	}
	if att.Mode == "replay" {
		a.cu.History(att.Live)
	} else {
		if err := a.begin(ctx, att, &AttachState{}, rows); err != nil {
			return true, err
		}
	}
	a.res.Missed += att.Live - before
	return true, nil
}

// noteReconnect records a reconnect, with the net category on: why the
// connection dropped, how long the attach waited, and how many bytes of
// output the host replayed.
func (a *attacher) noteReconnect(ctx context.Context, reason string, since, replayed int64) {
	f := DebugFile()
	if f == nil {
		return
	}
	now := diag.Now()
	f.Add(diag.Record{T: now, Cat: diag.CatNet, Ev: "reconnect", Reason: reason, Wait: now - since, N: int(max(replayed, 0))})
	a.launchMasterState(ctx, "reconnect")
}

// nextRetry is the wait before the next try: now, then 1 s, doubling up to 30 s.
func nextRetry(delay time.Duration) time.Duration {
	if delay == 0 {
		return time.Second
	}
	return min(delay*2, 30*time.Second)
}
