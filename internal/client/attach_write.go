package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/proto"
)

// attachWriteTimeout is the longest a single outbound frame write from the
// attach loop may stall before the client tears down the stalled connection so
// reconnect or detach can proceed. Tests override it.
var attachWriteTimeout = deadAfter

// handshakeTimeout is the longest Attach or reconnect waits for the host's
// TAttached reply. Tests override it.
var handshakeTimeout = 15 * time.Second

// attachWriteQueueSize buffers outbound keystrokes, resizes and pings so the
// attach loop never stalls on a blocked transport; if the queue fills because
// the writer is stalled, the connection is torn down immediately.
const attachWriteQueueSize = 64

type attachOutKind uint8

const (
	outRaw attachOutKind = iota
	outResize
	outPing
)

type attachOutFrame struct {
	kind   attachOutKind
	typ    proto.Type
	data   []byte
	resize proto.Resize
}

// attachWriter drains outbound attach frames on a dedicated goroutine so a
// stalled SSH pipe never blocks the attach event loop. Each write carries a
// bounded watchdog that closes the connection when a write stalls.
type attachWriter struct {
	conn     *Conn
	onStall  func()
	ch       chan attachOutFrame
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

func newAttachWriter(conn *Conn, onStall func()) *attachWriter {
	w := &attachWriter{
		conn:    conn,
		onStall: onStall,
		ch:      make(chan attachOutFrame, attachWriteQueueSize),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	go w.run()
	return w
}

func (w *attachWriter) run() {
	defer close(w.done)
	for {
		select {
		case <-w.stop:
			return
		case <-w.conn.Done():
			return
		case f := <-w.ch:
			if err := w.writeOne(f); err != nil {
				return
			}
		}
	}
}

func (w *attachWriter) writeOne(f attachOutFrame) error {
	timer := time.AfterFunc(attachWriteTimeout, func() {
		if w.onStall != nil {
			w.onStall()
		}
		w.conn.abortWrite()
	})
	defer timer.Stop()
	switch f.kind {
	case outResize:
		return w.conn.SendJSON(proto.TResize, f.resize)
	case outPing:
		return w.conn.Ping()
	default:
		return w.conn.Send(f.typ, f.data)
	}
}

func (w *attachWriter) enqueue(f attachOutFrame) {
	select {
	case <-w.done:
		return
	case <-w.stop:
		return
	default:
	}
	select {
	case w.ch <- f:
	case <-w.done:
	case <-w.stop:
	default:
		if w.onStall != nil {
			w.onStall()
		}
		w.conn.abortWrite()
	}
}

func (w *attachWriter) close() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() {
		close(w.stop)
	})
	<-w.done
}

func (a *attacher) setConn(conn *Conn) {
	a.conn = conn
	if conn != nil {
		a.writer = newAttachWriter(conn, func() {
			a.setDropped("the connection stalled while writing")
		})
	}
}

func (a *attacher) closeWriter() {
	if a.writer != nil {
		a.writer.close()
		a.writer = nil
	}
}

func (a *attacher) sendInput(b []byte) {
	cp := append([]byte(nil), b...)
	if a.writer != nil {
		a.writer.enqueue(attachOutFrame{kind: outRaw, typ: proto.TInput, data: cp})
		return
	}
	if a.conn != nil {
		_ = a.conn.Send(proto.TInput, cp)
	}
}

func (a *attacher) sendResize(cols, rows, xpx, ypx int) {
	r := proto.Resize{Cols: cols, Rows: rows, XPx: xpx, YPx: ypx}
	if a.writer != nil {
		a.writer.enqueue(attachOutFrame{kind: outResize, resize: r})
		return
	}
	if a.conn != nil {
		_ = a.conn.SendJSON(proto.TResize, r)
	}
}

func (a *attacher) sendPing() {
	if a.writer != nil {
		a.writer.enqueue(attachOutFrame{kind: outPing})
		return
	}
	if a.conn != nil {
		_ = a.conn.Ping()
	}
}

func (a *attacher) setDropped(reason string) {
	a.droppedMu.Lock()
	if a.dropped == "" {
		a.dropped = reason
	}
	a.droppedMu.Unlock()
}

func (a *attacher) takeDropped() string {
	a.droppedMu.Lock()
	reason := a.dropped
	a.dropped = ""
	a.droppedMu.Unlock()
	return reason
}

func (a *attacher) launchMasterState(ctx context.Context, label string) {
	if a.ssh == nil {
		return
	}
	a.bgWG.Add(1)
	go func() {
		defer a.bgWG.Done()
		a.ssh.masterState(ctx, label)
	}()
}

func decodeAttachError(host string, payload []byte) (proto.Error, error) {
	var pe proto.Error
	if err := json.Unmarshal(payload, &pe); err != nil {
		return proto.Error{}, &UserError{
			Msg:  fmt.Sprintf("%s sent a malformed error frame: %s", CleanLine(host), CleanLine(err.Error())),
			Hint: brand.Name + " host upgrade " + ShellQuote(host) + " (reinstalls the helper)",
			Code: "protocol",
		}
	}
	return pe, nil
}

func decodeAttachEnded(host string, payload []byte) (proto.Ended, error) {
	var e proto.Ended
	if err := json.Unmarshal(payload, &e); err != nil {
		return proto.Ended{}, &UserError{
			Msg:  fmt.Sprintf("%s sent a malformed end frame: %s", CleanLine(host), CleanLine(err.Error())),
			Hint: brand.Name + " host upgrade " + ShellQuote(host) + " (reinstalls the helper)",
			Code: "protocol",
		}
	}
	return e, nil
}

// handshake sends the attach request and waits for the answer. reconnect is
// true when the attach resumes after a dropped link.
func (a *attacher) handshake(ctx context.Context, last int64, cols, rows, xpx, ypx int, reconnect bool) (proto.Attached, error) {
	trace, cats := a.conn.startTrace()
	req := proto.Attach{Session: a.o.Session, Cols: cols, Rows: rows, XPx: xpx, YPx: ypx, Client: brand.Name, LastOffset: last,
		Trace: trace, Categories: cats, Reconnect: reconnect}
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	stopAbort := context.AfterFunc(hctx, func() {
		a.conn.abortWrite()
	})
	sendErr := a.conn.SendJSONCtx(hctx, proto.TAttach, req)
	stopAbort()
	if sendErr != nil {
		if ctx.Err() != nil {
			return proto.Attached{}, ctx.Err()
		}
		if errors.Is(hctx.Err(), context.DeadlineExceeded) {
			return proto.Attached{}, errors.New("the host did not answer the attach in time")
		}
		return proto.Attached{}, ErrClosed
	}
	for {
		select {
		case f := <-a.conn.Stream():
			switch f.Type {
			case proto.TAttached:
				var att proto.Attached
				if err := json.Unmarshal(f.Payload, &att); err != nil {
					return att, fmt.Errorf("read the host's answer to attach: %w", err)
				}
				return att, nil
			case proto.TError:
				pe, err := decodeAttachError(a.o.Host.Name, f.Payload)
				if err != nil {
					return proto.Attached{}, err
				}
				return proto.Attached{}, hostError(&pe)
			default:
				// Other frames before the answer are ignored.
			}
		case <-ctx.Done():
			return proto.Attached{}, ctx.Err()
		case <-hctx.Done():
			return proto.Attached{}, errors.New("the host did not answer the attach in time")
		case <-a.conn.Done():
			if ctx.Err() != nil {
				return proto.Attached{}, ctx.Err()
			}
			if errors.Is(hctx.Err(), context.DeadlineExceeded) {
				return proto.Attached{}, errors.New("the host did not answer the attach in time")
			}
			return proto.Attached{}, ErrClosed
		}
	}
}
