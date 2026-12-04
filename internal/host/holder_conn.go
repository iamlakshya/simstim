package host

import (
	"bufio"
	"encoding/json"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/diag"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/pty"
	"github.com/iamlakshya/simstim/internal/version"
)

// clientQueue is how many output frames may wait for a slow client
// before it is dropped. A dropped client reconnects and catches up by offset.
const clientQueue = 4096

type outFrame struct {
	t proto.Type
	p []byte
}

type hclient struct {
	conn      net.Conn
	w         *proto.Writer
	out       chan outFrame
	stopWrite chan struct{}
	writeDone chan struct{}
	attached  bool
	once      sync.Once
	done      chan struct{}
	tr        clientTrace // the debug trace of this attach (holder_trace.go)
	access    access      // what this connection may do (holder_peer.go)
}

func (c *hclient) close() {
	c.once.Do(func() {
		close(c.done)
		c.conn.Close()
	})
}

// Handshake and connection bounds for the holder's local Unix sockets.
var (
	holderHelloTimeout   = 5 * time.Second
	holderLimitedTimeout = 5 * time.Second
	maxHolderConns       = 64
	maxLimitedConns      = 16
)

// holderConns tracks accepted socket connections for clean shutdown, keeping
// limited-access peers in a separate pool from full-access control slots.
type holderConns struct {
	mu      sync.Mutex
	active  map[net.Conn]struct{}
	limited map[net.Conn]struct{}
	closed  bool
	wg      sync.WaitGroup
}

func (h *Holder) trackConn(conn net.Conn, limited bool) bool {
	h.conns.mu.Lock()
	if h.conns.closed {
		h.conns.mu.Unlock()
		_ = conn.Close()
		return false
	}
	if limited {
		if maxLimitedConns > 0 && len(h.conns.limited) >= maxLimitedConns {
			h.conns.mu.Unlock()
			_ = conn.Close()
			return false
		}
		if h.conns.limited == nil {
			h.conns.limited = map[net.Conn]struct{}{}
		}
		h.conns.limited[conn] = struct{}{}
	} else {
		if maxHolderConns > 0 && len(h.conns.active) >= maxHolderConns {
			h.conns.mu.Unlock()
			_ = conn.Close()
			return false
		}
		if h.conns.active == nil {
			h.conns.active = map[net.Conn]struct{}{}
		}
		h.conns.active[conn] = struct{}{}
	}
	h.conns.wg.Add(1)
	h.conns.mu.Unlock()
	return true
}

func (h *Holder) untrackConn(conn net.Conn) {
	h.conns.mu.Lock()
	delete(h.conns.active, conn)
	delete(h.conns.limited, conn)
	h.conns.mu.Unlock()
	h.conns.wg.Done()
}

func (h *Holder) closeAllConns() {
	h.conns.mu.Lock()
	h.conns.closed = true
	conns := make([]net.Conn, 0, len(h.conns.active)+len(h.conns.limited))
	for conn := range h.conns.active {
		conns = append(conns, conn)
	}
	for conn := range h.conns.limited {
		conns = append(conns, conn)
	}
	h.conns.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	h.conns.wg.Wait()
}

// acceptLoop serves each connection to ln, the session socket or, when
// hookSock is true, the hook socket.
func (h *Holder) acceptLoop(ln net.Listener, hookSock bool) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		full := !hookSock && h.fullPeer(conn)
		if !h.trackConn(conn, !full) {
			continue
		}
		go func() {
			defer h.untrackConn(conn)
			h.serveChecked(conn, hookSock, !hookSock, full)
		}()
	}
}

func (h *Holder) serve(conn net.Conn, hookSock bool) { h.serveChecked(conn, hookSock, false, false) }

func (h *Holder) serveChecked(conn net.Conn, hookSock, fullKnown, isFull bool) {
	c := &hclient{conn: conn, w: proto.NewWriter(conn), done: make(chan struct{})}
	defer func() {
		h.drop(c)
		c.close()
	}()
	if holderHelloTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(holderHelloTimeout))
	}
	r := bufio.NewReaderSize(conn, 64<<10)
	f, err := proto.Read(r)
	if err != nil || f.Type != proto.THello {
		return
	}
	var hello proto.Hello
	if json.Unmarshal(f.Payload, &hello) != nil || hello.Check(version.Protocol) != nil {
		_ = c.w.WriteJSON(proto.TError, proto.Error{
			Code:    "protocol",
			Message: "incompatible client",
			Hint:    "Update the client and host helper so both use the same protocol version.",
		})
		return
	}
	var refused *proto.Error
	if c.access, refused = h.accessOf(conn, hookSock, hello.Role, fullKnown, isFull); refused != nil {
		h.log.Warn("refused a connection", "role", hello.Role, "hook_socket", hookSock)
		_ = c.w.WriteJSON(proto.TError, refused)
		return
	}
	if err := c.w.WriteJSON(proto.THello, proto.Hello{Magic: proto.Magic, Protocol: version.Protocol, Version: version.Version, Role: "holder"}); err != nil {
		return
	}
	if c.access == accessFull {
		if holderHelloTimeout > 0 {
			_ = conn.SetDeadline(time.Time{})
		}
	} else if holderLimitedTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(holderLimitedTimeout))
	}
	h.dispatch(c, r)
}

// dispatch serves the frames of one connection after its hello, as its
// access allows, until the connection ends or a refusal closes it.
func (h *Holder) dispatch(c *hclient, r *bufio.Reader) {
	for {
		f, err := proto.Read(r)
		if err != nil {
			return
		}
		// The role and peer check (holder_peer.go). A connection with full
		// access takes the path below, frame for frame as before.
		if c.access != accessFull {
			if !h.serveLimited(c, f) {
				return
			}
			continue
		}
		switch f.Type {
		case proto.TAttach:
			var a proto.Attach
			if json.Unmarshal(f.Payload, &a) == nil {
				h.attach(c, a)
			}
		case proto.TTrace:
			c.bridgeRead(f.Payload)
		case proto.TInput:
			h.input(c, f.Payload)
		case proto.TResize:
			var rz proto.Resize
			if json.Unmarshal(f.Payload, &rz) == nil {
				h.resize(c, rz, false)
			}
		case proto.TDetach:
			h.drop(c)
		case proto.TPing:
			_ = c.w.Write(proto.TPong, f.Payload)
		case proto.TRequest:
			var req proto.Request
			if json.Unmarshal(f.Payload, &req) == nil {
				h.request(c, req)
			}
		default:
			// Other frames are not for a holder: ignore them.
		}
	}
}

func (h *Holder) attach(c *hclient, a proto.Attach) {
	// Detach any prior attachment on this connection and wait for its writer
	// goroutine before streaming catch-up so frames never interleave.
	h.drop(c)
	h.traceAttach(c, a.Trace, a.Categories)
	snap, snapAt := h.snapshotFor(a)
	out := make(chan outFrame, clientQueue)
	h.mu.Lock()
	mode, from := "full", h.ring.Start()
	switch {
	case a.LastOffset >= 0 && h.ring.Has(a.LastOffset):
		mode, from = "replay", a.LastOffset
	case snapAt >= 0 && h.ring.Has(snapAt):
		mode, from = "snapshot", snapAt
	}
	data, _ := h.ring.ReadFrom(from)
	live := h.ring.End()
	c.out = out
	c.attached = true
	h.everAttached = true
	h.clients[c] = struct{}{}
	h.leader = c
	exited := h.exited
	ended := h.ended
	h.m.LastAttachedAt = time.Now().UTC()
	h.noteAttach(a)
	h.dirty = true
	h.mu.Unlock()

	h.log.Debug("attach", diag.CatKey, diag.CatAttach, "mode", mode, "from", from, "live", live, "cols", a.Cols, "rows", a.Rows)
	if h.vt != nil {
		h.vt.AnswerQueries(false) // a client's terminal answers from now on
	}
	if err := c.w.WriteJSON(proto.TAttached, proto.Attached{Session: h.id, Mode: mode, From: from, Live: live, Exited: exited}); err != nil {
		c.close()
		h.drop(c)
		return
	}
	if !c.catchUp(mode, snap, from, data) {
		h.drop(c)
		return
	}
	h.mu.Lock()
	if !c.attached {
		h.mu.Unlock()
		return
	}
	stopWrite := make(chan struct{})
	writeDone := make(chan struct{})
	c.stopWrite = stopWrite
	c.writeDone = writeDone
	h.mu.Unlock()
	go c.writeLoop(out, stopWrite, writeDone)
	if exited {
		b, _ := json.Marshal(ended)
		select {
		case out <- outFrame{proto.TEnded, b}:
		case <-stopWrite:
		case <-c.done:
		}
		return
	}
	h.resize(c, proto.Resize{Cols: a.Cols, Rows: a.Rows, XPx: a.XPx, YPx: a.YPx}, true)
}

// snapshotFor takes the snapshot an attaching client gets when it has none
// of this session's output: from the shadow terminal, before the attach
// takes the lock, so output keeps flowing. snapAt is the stream offset the
// snapshot reaches, or -1 when there is no snapshot.
func (h *Holder) snapshotFor(a proto.Attach) (snap []byte, snapAt int64) {
	snapAt = -1
	h.mu.Lock()
	canReplay := a.LastOffset >= 0 && h.ring.Has(a.LastOffset)
	vt := h.vt
	h.mu.Unlock()
	if !canReplay && vt != nil {
		if s, upTo, err := vt.Snapshot(a.Cols, a.Rows, snapshotLines, 3*time.Second); err == nil {
			snap, snapAt = s, upTo
		} else {
			h.log.Warn("snapshot failed, replaying the ring", "err", err)
		}
	}
	return snap, snapAt
}

// catchUp writes what an attaching client missed: the snapshot in snapshot
// mode, then the output from offset from on, in frames of 256 KiB at most.
// When a write fails, it closes c and returns false.
func (c *hclient) catchUp(mode string, snap []byte, from int64, data []byte) bool {
	if mode == "snapshot" {
		for len(snap) > 0 {
			n := min(len(snap), 256<<10)
			if err := c.w.Write(proto.TSnapshot, snap[:n]); err != nil {
				c.close()
				return false
			}
			snap = snap[n:]
		}
	}
	for off := from; len(data) > 0; {
		n := len(data)
		if n > 256<<10 {
			n = 256 << 10
		}
		if err := c.w.Write(proto.TOutput, proto.EncodeOutput(off, data[:n])); err != nil {
			c.close()
			return false
		}
		off += int64(n)
		data = data[n:]
	}
	return true
}

// writeLoop writes the frames queued for c, in order, until stop or c.done is
// closed or a write fails.
func (c *hclient) writeLoop(out <-chan outFrame, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			return
		case <-c.done:
			return
		default:
		}
		select {
		case f := <-out:
			if err := c.w.Write(f.t, f.p); err != nil {
				c.close()
				return
			}
		case <-stop:
			return
		case <-c.done:
			return
		}
	}
}

func (h *Holder) input(c *hclient, p []byte) {
	lt := h.lockTimed()
	if h.exited || !c.attached {
		h.mu.Unlock()
		lt.discard()
		return
	}
	h.leader = c
	h.needInput = false
	h.notifyMsg = ""
	if personTyped(p) {
		h.clearStatusOnInput(p)
	}
	d := h.al.d
	h.mu.Unlock()
	noteTyping(d, p)
	// Record the key and arm pending before writing to the PTY: the agent can
	// read p and emit its echo before h.ptmx.Write returns, so recording after
	// Write lets readLoop pair that echo with an earlier key or drop it.
	lt.key(c, len(p))
	if err := h.writePTYCancel(p, c.done); err != nil {
		h.log.Warn("pty write failed", "err", err)
	}
}

func (h *Holder) resize(c *hclient, rz proto.Resize, force bool) {
	if rz.Cols <= 0 || rz.Rows <= 0 {
		return
	}
	asked := rz
	rz.Cols, rz.Rows = capTerm(rz.Cols, rz.Rows)
	h.mu.Lock()
	leader := h.leader == c
	exited := h.exited
	if leader {
		h.m.Term.Cols, h.m.Term.Rows = rz.Cols, rz.Rows
		h.dirty = true
	}
	h.mu.Unlock()
	if !leader || exited {
		return
	}
	h.emitGuestResize(rz.Cols, rz.Rows)
	h.noteClamp(asked, rz)
	h.log.Debug("resize", diag.CatKey, diag.CatAttach, "cols", rz.Cols, "rows", rz.Rows, "force", force)
	_ = pty.Setsize(h.ptmx, &pty.Winsize{Cols: clampCols(rz.Cols), Rows: clampRows(rz.Rows), X: clamp16(rz.XPx), Y: clamp16(rz.YPx)})
	h.mu.Lock()
	h.scr.resize(rz.Cols, rz.Rows) // the screen model has a smaller cap of its own
	vt := h.vt
	h.mu.Unlock()
	if vt != nil {
		vt.Resize(rz.Cols, rz.Rows, rz.XPx, rz.YPx)
	}
	if force {
		// Make the agent repaint even when the size did not change.
		if pgrp, ok := h.ptyForegroundPgrp(); ok {
			_ = unix.Kill(-pgrp, unix.SIGWINCH)
		}
	}
}

// startSize is the size of the agent's terminal when it starts: the last
// size that a client set, or 80 by 24 when there is none, within
// maxTermCols by maxTermRows. The manifest keeps the size that it sets, so
// the session's row and peek report it.
func (h *Holder) startSize() (cols, rows int) {
	h.mu.Lock()
	term := h.m.Term
	asked := proto.Resize{Cols: term.Cols, Rows: term.Rows}
	if asked.Cols <= 0 {
		asked.Cols = 80
	}
	if asked.Rows <= 0 {
		asked.Rows = 24
	}
	set := asked
	set.Cols, set.Rows = capTerm(asked.Cols, asked.Rows)
	// The manifest keeps "no size" only when a client gave neither number.
	if term.Cols > 0 || term.Rows > 0 {
		h.m.Term.Cols, h.m.Term.Rows = set.Cols, set.Rows
	}
	h.mu.Unlock()
	h.noteClamp(asked, set)
	return set.Cols, set.Rows
}

// noteClamp writes a line to the holder's log when the cap changed a
// client's terminal size: the size asked for, and the size set.
func (h *Holder) noteClamp(asked, set proto.Resize) {
	if asked.Cols != set.Cols || asked.Rows != set.Rows {
		h.log.Info("resize clamped", "asked_cols", asked.Cols, "asked_rows", asked.Rows, "cols", set.Cols, "rows", set.Rows)
	}
}

func (h *Holder) drop(c *hclient) {
	h.mu.Lock()
	delete(h.clients, c)
	c.attached = false
	if h.leader == c {
		h.leader = nil
	}
	if h.vt != nil && !h.anyAttached() {
		h.vt.AnswerQueries(true)
	}
	stopWrite, writeDone := c.stopWrite, c.writeDone
	c.stopWrite, c.writeDone = nil, nil
	h.mu.Unlock()
	if stopWrite != nil {
		close(stopWrite)
		select {
		case <-writeDone:
		case <-time.After(time.Second):
			c.close()
			<-writeDone
		}
	}
	h.traceOff(c)
}

// anyAttached reports whether a client is attached. The caller holds h.mu.
func (h *Holder) anyAttached() bool {
	for c := range h.clients {
		if c.attached {
			return true
		}
	}
	return false
}
