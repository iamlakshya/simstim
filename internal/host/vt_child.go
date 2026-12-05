package host

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"time"
)

// vtExitWait bounds how long readLoop waits for a child process to exit on its
// own after stdout closes before killing and reaping it so restart can proceed.
var vtExitWait = 200 * time.Millisecond

// start reads the history and starts a child that is fed it. It is used
// for the first child and for each restart.
func (v *VT) start() (returned error) {
	v.mu.Lock()
	if v.closed {
		v.mu.Unlock()
		return ErrVTDown
	}
	v.collecting = true
	v.pending = nil
	v.pendingBytes = 0
	cols, rows := v.cols, v.rows
	v.mu.Unlock()

	var hist []byte
	var start int64
	if v.opt.History != nil {
		hist, start = v.opt.History()
	}
	end := start + int64(len(hist))
	c, err := v.spawn(cols, rows)

	v.mu.Lock()
	defer func() {
		v.mu.Unlock()
		if returned != nil && c != nil {
			c.stopUnstarted()
		}
	}()
	pending := v.pending
	v.collecting = false
	v.pending = nil
	v.pendingBytes = 0
	if err != nil {
		return err
	}
	if v.closed {
		c.kill()
		return ErrVTDown
	}
	if c.dead {
		return fmt.Errorf("the shadow terminal %s exited at once. Try: run it by hand to see why", v.opt.Path)
	}
	v.fed = max(v.fed, end)

	// The size and profile come first, so the history lays out as it did.
	if err := c.pushInitialFrame(v.resizeFrame()); err != nil {
		return err
	}
	if v.profile != nil {
		if err := c.pushInitialFrame(vtFrame(vtFrameProfile, v.profile)); err != nil {
			return err
		}
	}
	for p := hist; len(p) > 0; {
		n := min(len(p), vtChunk)
		if err := c.pushInitialFrame(vtFrame(vtFrameData, p[:n])); err != nil {
			return err
		}
		p = p[n:]
	}
	// Then what arrived while the history was read, after its end, split into vtChunk frames.
	for _, ch := range pending {
		d := ch.data
		if ch.off < end {
			skip := end - ch.off
			if skip >= int64(len(d)) {
				continue
			}
			d = d[skip:]
		}
		for len(d) > 0 {
			n := min(len(d), vtChunk)
			if err := c.pushInitialFrame(vtFrame(vtFrameData, d[:n])); err != nil {
				return err
			}
			d = d[n:]
		}
	}
	// The history raised its events once already, so they are dropped
	// until the child has caught up. Its queries were answered then too,
	// so answering only starts after it.
	if len(hist) > 0 {
		c.muted = true
		c.waiters[vtFrameSync] = append(c.waiters[vtFrameSync], nil)
		if err := c.pushInitialFrame(vtFrame(vtFrameSync, nil)); err != nil {
			return err
		}
	}
	if err := c.pushInitialFrame(v.queriesFrame()); err != nil {
		return err
	}
	c.limit = v.maxBehind + len(hist)
	v.child = c
	return nil
}

// appendPendingLocked buffers output that arrived during restart history
// collection, capping total buffered bytes at v.maxBehind. VT.mu is held.
func (v *VT) appendPendingLocked(off int64, p []byte) {
	limit := v.maxBehind
	if limit <= 0 {
		return
	}
	if len(p) > limit {
		skip := len(p) - limit
		off += int64(skip)
		p = p[skip:]
		v.pending = nil
		v.pendingBytes = 0
	}
	v.pending = append(v.pending, vtChunkAt{off: off, data: bytes.Clone(p)})
	v.pendingBytes += len(p)
	for v.pendingBytes > limit && len(v.pending) > 0 {
		v.pendingBytes -= len(v.pending[0].data)
		v.pending[0].data = nil
		v.pending = v.pending[1:]
	}
}

// spawn starts the process and its goroutines.
func (v *VT) spawn(cols, rows int) (*vtChild, error) {
	// The sizes are capped already. The cap here is a guard.
	args := []string{"--cols", strconv.Itoa(int(clampCols(cols))), "--rows", strconv.Itoa(int(clampRows(rows)))}
	if v.opt.Scrollback > 0 {
		args = append(args, "--scrollback", strconv.Itoa(v.opt.Scrollback))
	}
	cmd := exec.CommandContext(context.Background(), v.opt.Path, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("connect to the shadow terminal's input: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("connect to the shadow terminal's output: %w", err)
	}
	if v.opt.Log != nil {
		cmd.Stderr = &vtLogWriter{log: v.opt.Log}
		cmd.WaitDelay = 500 * time.Millisecond
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the shadow terminal %s: %w. Try: reinstall the host helper", v.opt.Path, err)
	}
	c := &vtChild{
		mu:         &v.mu,
		cmd:        cmd,
		stdin:      stdin,
		started:    time.Now(),
		wake:       make(chan struct{}, 1),
		stopWrite:  make(chan struct{}),
		gone:       make(chan struct{}),
		writerDone: make(chan struct{}),
		readerDone: make(chan struct{}),
		waiters:    map[byte][]chan vtReply{},
	}
	go v.writeLoop(c)
	go v.readLoop(c, stdout)
	return c, nil
}

// writeLoop sends queued frames to the child's stdin and is the sole owner of
// c.stdin writes and Close so cmd.Wait never races with StdinPipe.
func (v *VT) writeLoop(c *vtChild) {
	defer close(c.writerDone)
	defer func() { _ = c.stdin.Close() }()
	w := bufio.NewWriterSize(c.stdin, 64<<10)
	for {
		v.mu.Lock()
		for len(c.queue) == 0 && !c.dead {
			v.mu.Unlock()
			select {
			case <-c.wake:
			case <-c.stopWrite:
				return
			}
			v.mu.Lock()
		}
		if c.dead {
			v.mu.Unlock()
			return
		}
		batch := c.queue
		c.queue = nil
		v.mu.Unlock()

		n := 0
		for _, f := range batch {
			if _, err := w.Write(f); err != nil {
				c.kill()
				return
			}
			n += len(f)
		}
		if err := w.Flush(); err != nil {
			c.kill()
			return
		}
		v.mu.Lock()
		c.queued -= n
		v.mu.Unlock()
	}
}

// readLoop handles the child's frames until it exits, then restarts it.
func (v *VT) readLoop(c *vtChild, stdout io.Reader) {
	defer close(c.readerDone)
	r := bufio.NewReaderSize(stdout, 64<<10)
	var err error
	for {
		var hdr [5]byte
		if _, err = io.ReadFull(r, hdr[:]); err != nil {
			break
		}
		if !validVTFrame(hdr[0]) {
			err = fmt.Errorf("shadow terminal sent unknown frame type 0x%02x", hdr[0])
			c.kill()
			break
		}
		n := binary.LittleEndian.Uint32(hdr[1:])
		if n > vtMaxReadFrame {
			err = fmt.Errorf("shadow terminal sent oversized frame (%d bytes > %d)", n, vtMaxReadFrame)
			c.kill()
			break
		}
		p := make([]byte, n)
		if _, err = io.ReadFull(r, p); err != nil {
			break
		}
		v.handle(c, hdr[0], p)
	}
	// Stop and join writeLoop before cmd.Wait so Wait never races with
	// active writes to StdinPipe.
	v.mu.Lock()
	c.markDead()
	v.mu.Unlock()
	waitTimer := time.NewTimer(200 * time.Millisecond)
	select {
	case <-c.writerDone:
		waitTimer.Stop()
	case <-waitTimer.C:
		c.kill()
		<-c.writerDone
	}
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- c.cmd.Wait()
	}()
	exitTimer := time.NewTimer(vtExitWait)
	var werr error
	select {
	case werr = <-waitDone:
		exitTimer.Stop()
	case <-exitTimer.C:
		c.kill()
		werr = <-waitDone
	}
	if werr != nil && (err == nil || errors.Is(err, io.EOF)) {
		err = werr
	}
	v.exited(c, err)
}

func (v *VT) handle(c *vtChild, kind byte, p []byte) {
	switch kind {
	case vtFrameWrite:
		if f := v.opt.OnWrite; f != nil {
			f(p)
		}
	case vtFrameEvent:
		v.mu.Lock()
		muted := c.muted
		v.mu.Unlock()
		if f := v.opt.OnEvent; f != nil && !muted {
			var e VTEvent
			if json.Unmarshal(p, &e) == nil {
				f(e)
			}
		}
	case vtFrameSnapshot, vtFrameDump, vtFrameSync:
		v.mu.Lock()
		q := c.waiters[kind]
		var ch chan vtReply
		if len(q) > 0 {
			ch = q[0]
			c.waiters[kind] = q[1:]
		}
		if ch == nil && kind == vtFrameSync {
			// The history replay has finished.
			c.muted = false
		}
		v.mu.Unlock()
		if ch != nil {
			ch <- vtReply{p: p}
		}
	}
}

// exited runs once the child's process has exited.
func (v *VT) exited(c *vtChild, err error) {
	v.mu.Lock()
	c.markDead()
	close(c.gone)
	c.fail(ErrVTDown)
	if v.child != c || v.closed {
		v.mu.Unlock()
		return
	}
	v.child = nil
	if time.Since(c.started) > vtStableAfter {
		v.crashes = 0
	}
	wait := vtBackoff[min(v.crashes, len(vtBackoff)-1)]
	v.crashes++
	v.restartWG.Add(1)
	v.mu.Unlock()

	if err == nil {
		err = errors.New("it closed its output")
	}
	v.log.Warn("shadow terminal stopped, restarting it", "err", err, "wait", wait)
	go func() {
		defer v.restartWG.Done()
		v.restart(wait)
	}()
}

func (v *VT) restart(wait time.Duration) {
	for {
		timer := time.NewTimer(wait)
		select {
		case <-v.done:
			timer.Stop()
			return
		case <-timer.C:
		}
		err := v.start()
		if err == nil || errors.Is(err, ErrVTDown) {
			return
		}
		v.mu.Lock()
		wait = vtBackoff[min(v.crashes, len(vtBackoff)-1)]
		v.crashes++
		v.mu.Unlock()
		v.log.Warn("shadow terminal did not start, trying again", "err", err, "wait", wait)
	}
}

func (v *VT) resizeFrame() ([]byte, error) {
	var p [8]byte
	binary.LittleEndian.PutUint16(p[0:], clampCols(v.cols))
	binary.LittleEndian.PutUint16(p[2:], clampRows(v.rows))
	binary.LittleEndian.PutUint16(p[4:], clamp16(v.xpx))
	binary.LittleEndian.PutUint16(p[6:], clamp16(v.ypx))
	return vtFrame(vtFrameResize, p[:])
}

func (v *VT) queriesFrame() ([]byte, error) {
	on := byte(0)
	if v.answering {
		on = 1
	}
	return vtFrame(vtFrameQueries, []byte{on})
}

// pushInitialFrame queues a bounded startup frame during start(). VT.mu is held.
func (c *vtChild) pushInitialFrame(f []byte, err error) error {
	if err != nil {
		c.kill()
		return err
	}
	c.push(f)
	return nil
}

// pushFrameLocked refuses an encoding error and enforces c.limit. VT.mu is held.
func (v *VT) pushFrameLocked(c *vtChild, f []byte, err error) error {
	if err != nil {
		c.dropped = true
		c.kill()
		return err
	}
	v.pushBoundedLocked(c, f)
	return nil
}

// pushBoundedLocked enforces c.limit on every queued frame, restarting a
// stalled child instead of letting control or data queues grow unboundedly.
// VT.mu is held.
func (v *VT) pushBoundedLocked(c *vtChild, f []byte) bool {
	if c.dead || c.dropped {
		return false
	}
	if c.limit > 0 && c.queued+len(f) > c.limit {
		v.dropChildLocked(c, "shadow terminal fell behind, restarting it")
		return false
	}
	c.push(f)
	return true
}

func (v *VT) dropChildLocked(c *vtChild, msg string) {
	if c.dropped {
		return
	}
	v.log.Warn(msg, "queued", c.queued)
	c.dropped = true
	c.kill()
}

// markDead transitions c.dead once and closes c.stopWrite. VT.mu is held.
func (c *vtChild) markDead() {
	if c.dead {
		return
	}
	c.dead = true
	close(c.stopWrite)
}

func (c *vtChild) waiterCount() int {
	n := 0
	for _, q := range c.waiters {
		n += len(q)
	}
	return n
}

// push queues a frame for the writer. VT.mu is held.
func (c *vtChild) push(f []byte) {
	if c.dead {
		return
	}
	c.queue = append(c.queue, f)
	c.queued += len(f)
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// fail ends every request still waiting for a reply. VT.mu is held.
func (c *vtChild) fail(err error) {
	for k, q := range c.waiters {
		for _, ch := range q {
			if ch != nil {
				ch <- vtReply{err: err}
			}
		}
		delete(c.waiters, k)
	}
}

func (c *vtChild) kill() {
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
}

// stopUnstarted joins both workers after a refused startup. VT.mu is not held.
func (c *vtChild) stopUnstarted() {
	if c.mu != nil {
		c.mu.Lock()
		c.markDead()
		c.mu.Unlock()
	}
	c.kill()
	<-c.gone // the process is reaped; readerDone joins waiter cleanup
	<-c.readerDone
	<-c.writerDone
}
