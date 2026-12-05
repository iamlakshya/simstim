package host

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/version"
)

func (b *bridge) dispatchAttach(ctx context.Context, payload []byte) {
	var a proto.Attach
	if json.Unmarshal(payload, &a) != nil {
		return
	}
	b.note("attach", 0)
	if err := b.attach(ctx, a); err != nil {
		if werr := b.writeJSON(proto.TError, proto.Error{
			Code:    "attach_failed",
			Message: err.Error(),
			Hint:    "List sessions; it may have been deleted.",
		}); werr != nil && !b.closing.Load() {
			b.failTransport(werr)
		}
	}
}

func (b *bridge) attach(ctx context.Context, a proto.Attach) error {
	b.closeHolder()
	b.traced = a.Trace != "" && (len(a.Categories) == 0 || slices.Contains(a.Categories, diag.CatAttach))
	if !validID(a.Session) {
		return fmt.Errorf("no session %s", a.Session)
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "unix", paths.Socket(a.Session))
	if err != nil {
		return fmt.Errorf("session %s is not running", a.Session)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(bridgeAttachHandshakeTimeout))
	hw := proto.NewWriter(conn)
	hr := bufio.NewReaderSize(conn, 256<<10)
	if err := hw.WriteJSON(proto.THello, proto.Hello{
		Magic:    proto.Magic,
		Protocol: version.Protocol,
		Version:  version.Version,
		Role:     "bridge",
	}); err != nil {
		stopCancel()
		conn.Close()
		return err
	}
	f, err := proto.Read(hr)
	if err != nil || f.Type != proto.THello {
		stopCancel()
		conn.Close()
		return errors.New("the session's holder did not answer")
	}
	if err := hw.WriteJSON(proto.TAttach, a); err != nil {
		stopCancel()
		conn.Close()
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	stopCancel()
	if ctx.Err() != nil {
		conn.Close()
		return ctx.Err()
	}
	b.mu.Lock()
	b.holder, b.hw = conn, hw
	b.mu.Unlock()
	b.wg.Add(1)
	go b.relayHolder(conn, hr)
	return nil
}

func (b *bridge) clearHolderConn(conn net.Conn) bool {
	b.mu.Lock()
	mine := b.holder == conn
	if mine {
		b.holder, b.hw = nil, nil
	}
	b.mu.Unlock()
	return mine
}

func (b *bridge) relayHolder(conn net.Conn, hr *bufio.Reader) {
	defer b.wg.Done()
	for {
		f, err := proto.Read(hr)
		if err != nil {
			mine := b.clearHolderConn(conn)
			conn.Close()
			if mine && !b.closing.Load() {
				if werr := b.writeJSON(proto.TError, proto.Error{
					Code:    "session_gone",
					Message: "the session stopped",
					Hint:    "List sessions to check its status, or start a new one.",
				}); werr != nil && !b.closing.Load() {
					b.failTransport(werr)
				}
			}
			return
		}
		if b.closing.Load() {
			b.clearHolderConn(conn)
			conn.Close()
			return
		}
		switch f.Type {
		case proto.TAttached, proto.TOutput, proto.TSnapshot, proto.TEnded, proto.TError:
			if err := b.writeFrame(f.Type, f.Payload); err != nil {
				b.clearHolderConn(conn)
				if !b.closing.Load() {
					b.failTransport(err)
				}
				conn.Close()
				return
			}
		default:
			// Other frames from the holder are not for the client.
		}
	}
}

func (b *bridge) forward(f proto.Frame) error {
	b.mu.Lock()
	conn, hw := b.holder, b.hw
	b.mu.Unlock()
	if hw == nil {
		return nil
	}
	if conn != nil && bridgeHolderWriteTimeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(bridgeHolderWriteTimeout))
	}
	err := hw.Write(f.Type, f.Payload)
	if conn != nil && err == nil {
		_ = conn.SetWriteDeadline(time.Time{})
	}
	if err != nil {
		mine := b.clearHolderConn(conn)
		if conn != nil {
			_ = conn.Close()
		}
		if mine && f.Type != proto.TDetach && !b.closing.Load() {
			if werr := b.writeJSON(proto.TError, proto.Error{
				Code:    "session_gone",
				Message: "could not write to the session: " + err.Error(),
				Hint:    "List sessions to check its status, or attach again.",
			}); werr != nil && !b.closing.Load() {
				b.failTransport(werr)
			}
		}
		return err
	}
	return nil
}

func (b *bridge) closeHolder() {
	b.mu.Lock()
	c := b.holder
	b.holder, b.hw = nil, nil
	b.mu.Unlock()
	if c != nil {
		c.Close()
	}
}
