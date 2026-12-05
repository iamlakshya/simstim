package client

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/term"
)

type pipeProc struct {
	stdin  io.WriteCloser
	stdout io.Reader
	kill   func()
	done   chan struct{}
}

func (p *pipeProc) Stdin() io.WriteCloser { return p.stdin }
func (p *pipeProc) Stdout() io.Reader     { return p.stdout }
func (p *pipeProc) Stderr() string        { return "" }
func (p *pipeProc) Wait() error           { <-p.done; return nil }
func (p *pipeProc) Kill()                 { p.kill() }

func newPipeConn(t *testing.T) (c *Conn, serverR *io.PipeReader, serverW *io.PipeWriter) {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	done := make(chan struct{})
	var closeOnce atomic.Bool
	killFn := func() {
		if closeOnce.CompareAndSwap(false, true) {
			_ = c2sR.Close()
			_ = s2cW.Close()
			close(done)
		}
	}
	c = &Conn{
		Host:    Host{Name: "my box"},
		proc:    &pipeProc{stdin: c2sW, stdout: s2cR, kill: killFn, done: done},
		w:       proto.NewWriter(c2sW),
		stdin:   c2sW,
		pending: map[uint64]chan proto.Response{},
		stream:  make(chan proto.Frame, 8),
		done:    make(chan struct{}),
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.readLoop(bufio.NewReader(s2cR))
	}()
	t.Cleanup(func() {
		killFn()
		c.Close()
	})
	return c, c2sR, s2cW
}

func TestAttachWriterStallWatchdogAndQueueCap(t *testing.T) {
	orig := attachWriteTimeout
	attachWriteTimeout = 40 * time.Millisecond
	t.Cleanup(func() { attachWriteTimeout = orig })

	t.Run("writeTimeoutAbortsStalledConn", func(t *testing.T) {
		c, _, _ := newPipeConn(t) // server never reads c2sR, so Write blocks immediately
		a := &attacher{o: AttachOptions{Host: Host{Name: "box"}}}
		a.setConn(c)
		t.Cleanup(func() {
			c.Close()
			a.closeWriter()
		})

		start := time.Now()
		a.sendInput([]byte("hello"))
		if elapsed := time.Since(start); elapsed > 20*time.Millisecond {
			t.Fatalf("sendInput blocked caller for %v", elapsed)
		}

		select {
		case <-c.Done():
		case <-time.After(time.Second):
			t.Fatal("stalled write did not abort connection within timeout")
		}
		if got := a.takeDropped(); !strings.Contains(got, "stalled") {
			t.Fatalf("dropped reason = %q, want stalled reason", got)
		}
		a.closeWriter()
	})

	t.Run("fullQueueAbortsWithoutBlocking", func(t *testing.T) {
		attachWriteTimeout = 5 * time.Second
		c, _, _ := newPipeConn(t)
		a := &attacher{o: AttachOptions{Host: Host{Name: "box"}}}
		a.setConn(c)
		t.Cleanup(func() {
			c.Close()
			a.closeWriter()
		})

		start := time.Now()
		for range attachWriteQueueSize + 4 {
			a.sendInput([]byte("x"))
		}
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("enqueueing %d frames blocked for %v", attachWriteQueueSize+4, elapsed)
		}
		select {
		case <-c.Done():
		case <-time.After(time.Second):
			t.Fatal("saturated write queue did not abort stalled connection")
		}
		a.closeWriter()
	})
}

func TestAttachTerminalWriteErrorDoesNotAdvanceOffsetOrTracker(t *testing.T) {
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil { // force EBADF on write
		t.Fatal(err)
	}
	a := &attacher{
		o:       AttachOptions{Host: Host{Name: "box"}, Out: out},
		tracker: term.NewTracker(),
		obs:     newOutputObserver("box"),
	}
	a.cu.Offset = 42

	done, err := a.frame(context.Background(), proto.Frame{
		Type:    proto.TOutput,
		Payload: proto.EncodeOutput(42, []byte("\x1b[?1049hhello")),
	})
	if !done || err == nil || !strings.Contains(err.Error(), "write to terminal") {
		t.Fatalf("frame(TOutput) = (%v, %v), want (true, write to terminal error)", done, err)
	}
	if a.cu.Offset != 42 {
		t.Fatalf("cu.Offset advanced to %d after write error, want 42", a.cu.Offset)
	}
	if a.tracker.M.AltScreen {
		t.Fatal("tracker advanced AltScreen after terminal write error")
	}

	done, err = a.frame(context.Background(), proto.Frame{
		Type:    proto.TSnapshot,
		Payload: []byte("\x1b[?1049hsnap"),
	})
	if !done || err == nil || !strings.Contains(err.Error(), "write to terminal") {
		t.Fatalf("frame(TSnapshot) = (%v, %v), want (true, write to terminal error)", done, err)
	}
	if a.tracker.M.AltScreen {
		t.Fatal("tracker advanced AltScreen after snapshot write error")
	}
}

func TestReconnectSuppressesUIWhenGuardNotIdle(t *testing.T) {
	setHome(t)
	a, terminal := testAttacher(t)
	a.key = "box/s1"
	// Leave the terminal inside an unfinished CSI sequence.
	if err := a.show(t.Context(), []byte("\x1b[38;2;1")); err != nil {
		t.Fatal(err)
	}
	if a.guard.idle() {
		t.Fatal("guard unexpectedly idle inside CSI sequence")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	detached, err := a.reconnect(ctx)
	if !detached || err != nil {
		t.Fatalf("reconnect(cancelled) = (%v, %v), want (true, nil)", detached, err)
	}

	// Replay finishes the CSI sequence; verify zero reconnect escapes were
	// injected inside it.
	if err := a.show(t.Context(), []byte(";2;3mOK")); err != nil {
		t.Fatal(err)
	}
	if got, want := string(terminal()), "\x1b[38;2;1;2;3mOK"; got != want {
		t.Fatalf("terminal bytes = %q, want %q (no reconnect UI mid-sequence)", got, want)
	}
}

func TestHandshakeHonorsContextCancellation(t *testing.T) {
	t.Run("cancelledWhileWaitingForReply", func(t *testing.T) {
		c, sr, _ := newPipeConn(t)
		go func() {
			// Drain TAttach so SendJSONCtx completes, then never reply.
			_, _ = proto.Read(bufio.NewReader(sr))
		}()
		a := &attacher{conn: c, o: AttachOptions{Host: Host{Name: "box"}, Session: "s1"}}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := a.handshake(ctx, -1, 80, 24, 0, 0, false)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("handshake = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("handshake took %v, did not cancel promptly", elapsed)
		}
	})

	t.Run("cancelledWhileSendBlocks", func(t *testing.T) {
		c, _, _ := newPipeConn(t) // nobody reads sr, so SendJSONCtx blocks
		a := &attacher{conn: c, o: AttachOptions{Host: Host{Name: "box"}, Session: "s1"}}
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(40*time.Millisecond, cancel)
		start := time.Now()
		_, err := a.handshake(ctx, -1, 80, 24, 0, 0, false)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handshake = %v, want context.Canceled", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("handshake blocked for %v after cancel", elapsed)
		}
	})
}

func TestWatchOthersDoesNotOverlapAndJoinsOnCancel(t *testing.T) {
	c, sr, _ := newPipeConn(t)
	var reqCount atomic.Int32
	firstReq := make(chan struct{})
	go func() {
		r := bufio.NewReader(sr)
		for {
			f, err := proto.Read(r)
			if err != nil {
				return
			}
			if f.Type == proto.TRequest {
				if reqCount.Add(1) == 1 {
					close(firstReq)
				}
			}
		}
	}()
	a := &attacher{conn: c}
	ctx, cancel := context.WithCancel(context.Background())
	others := make(chan []Session, 1)

	for range 5 {
		a.watchOthers(ctx, others)
	}
	select {
	case <-firstReq:
	case <-time.After(time.Second):
		t.Fatal("watchOthers never sent a Sessions request")
	}
	if n := reqCount.Load(); n != 1 {
		t.Fatalf("watchOthers sent %d overlapping requests, want 1", n)
	}
	cancel()
	joined := make(chan struct{})
	go func() {
		a.bgWG.Wait()
		close(joined)
	}()
	select {
	case <-joined:
	case <-time.After(time.Second):
		t.Fatal("bgWG.Wait did not finish promptly after ctx cancel")
	}
	if a.watchInFlight.Load() {
		t.Fatal("watchInFlight stayed true after goroutine exited")
	}
}

func TestAttachMalformedProtocolFramesAndPresenceWriteFailure(t *testing.T) {
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	a := &attacher{
		o:       AttachOptions{Host: Host{Name: "my box"}, Out: out},
		tracker: term.NewTracker(),
		obs:     newOutputObserver("my box"),
	}

	for _, tc := range []struct {
		name string
		typ  proto.Type
	}{
		{"malformed TError", proto.TError},
		{"malformed TEnded", proto.TEnded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done, err := a.frame(context.Background(), proto.Frame{Type: tc.typ, Payload: []byte("{bad-json")})
			var ue *UserError
			if !done || !errors.As(err, &ue) || ue.Code != "protocol" || ue.Msg == "" || !strings.Contains(ue.Hint, "host upgrade 'my box'") {
				t.Fatalf("frame(%s) = (%v, %v), want protocol UserError with quoted upgrade hint", tc.name, done, err)
			}
		})
	}

	t.Run("malformed TError in handshake", func(t *testing.T) {
		c, sr, sw := newPipeConn(t)
		go func() {
			_, _ = proto.Read(bufio.NewReader(sr))
			_ = proto.NewWriter(sw).Write(proto.TError, []byte("{bad-json"))
		}()
		ha := &attacher{conn: c, o: AttachOptions{Host: Host{Name: "my box"}, Session: "s1"}}
		_, err := ha.handshake(context.Background(), -1, 80, 24, 0, 0, false)
		var ue *UserError
		if !errors.As(err, &ue) || ue.Code != "protocol" || !strings.Contains(ue.Hint, "host upgrade 'my box'") {
			t.Fatalf("handshake(malformed TError) = %v, want protocol UserError", err)
		}
	})

	t.Run("truncated TOutput does not fail or panic", func(t *testing.T) {
		done, err := a.frame(context.Background(), proto.Frame{Type: proto.TOutput, Payload: []byte{1, 2}})
		if done || err != nil {
			t.Fatalf("frame(truncated TOutput) = (%v, %v), want (false, nil)", done, err)
		}
	})

	t.Run("RegisterLocalAttach cleans up on write failure", func(t *testing.T) {
		setHome(t)
		origWriter := attachRecordWriter
		attachRecordWriter = func(_ io.Writer, _ []byte) (int, error) {
			return 0, errors.New("disk full")
		}
		t.Cleanup(func() { attachRecordWriter = origWriter })

		release := RegisterLocalAttach("box", "s1")
		defer release()
		if IsLocallyAttached("box", "s1") {
			t.Fatal("IsLocallyAttached returned true despite marker write failure")
		}
		entries, err := os.ReadDir(filepath.Join(StateDir(), "attached"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("attached dir holds %d leftover files after write failure, want 0", len(entries))
		}
	})

	t.Run("markerMatchesActiveAttach treats lock errors as inactive", func(t *testing.T) {
		st := NewStore(Roots{StateDir: t.TempDir()})
		dir := st.attachedSessionsDir()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		stale := filepath.Join(dir, "999999-1.json")
		if err := os.WriteFile(stale, []byte(`{"host":"box","session":"s1","pid":999999}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		origTryLock := attachPresenceTryLock
		attachPresenceTryLock = func(_ *os.File, _ bool) (bool, error) {
			return false, errors.New("operation not supported")
		}
		t.Cleanup(func() { attachPresenceTryLock = origTryLock })

		if st.IsLocallyAttached("box", "s1") {
			t.Fatal("IsLocallyAttached returned true on TryLockFile error")
		}
		if _, err := os.Stat(stale); err != nil {
			t.Fatalf("marker removed despite locking error: %v", err)
		}
	})

	t.Run("Store owns isolated clipMemory instances without global sharing", func(t *testing.T) {
		stA := NewStore(Roots{StateDir: t.TempDir()})
		stB := NewStore(Roots{StateDir: stA.StateDir()})
		mA1 := stA.clipMemory()
		mA2 := stA.clipMemory()
		mB := stB.clipMemory()
		if mA1 != mA2 {
			t.Fatal("same Store returned distinct clipMemory instances")
		}
		if mA1 == mB {
			t.Fatal("distinct Stores shared the same clipMemory instance")
		}
		stA.ForgetClipMemory()
		if stA.clipMemory() == mA1 {
			t.Fatal("ForgetClipMemory did not clear Store's cached clipMemory")
		}
	})

	t.Run("joinAttachTerminalRestoreError preserves both causes and reset hint", func(t *testing.T) {
		restoreErr := errors.New("EIO")
		baseUE := &UserError{Msg: "session write failed", Hint: "Try again.", Code: "write_failed", Kind: KindRefused}
		joinedUE := joinAttachTerminalRestoreError(baseUE, restoreErr)
		var gotUE *UserError
		if !errors.As(joinedUE, &gotUE) || gotUE.Code != "write_failed" || gotUE.Kind != KindRefused || !strings.Contains(gotUE.Hint, "stty sane") {
			t.Fatalf("joined UserError = %v (ue=%+v), want preserved code/kind and reset hint", joinedUE, gotUE)
		}
		if !errors.Is(joinedUE, baseUE) || !errors.Is(joinedUE, restoreErr) {
			t.Fatalf("joined UserError did not wrap both causes: %v", joinedUE)
		}

		plainErr := errors.New("short write")
		joinedPlain := joinAttachTerminalRestoreError(plainErr, restoreErr)
		var gotPlainUE *UserError
		if !errors.As(joinedPlain, &gotPlainUE) || gotPlainUE.Code != "terminal_restore_failed" || !strings.Contains(gotPlainUE.Hint, "stty sane") {
			t.Fatalf("joined plain error = %v (ue=%+v), want terminal_restore_failed with reset hint", joinedPlain, gotPlainUE)
		}
		if !errors.Is(joinedPlain, plainErr) || !errors.Is(joinedPlain, restoreErr) {
			t.Fatalf("joined plain error did not wrap both causes: %v", joinedPlain)
		}
	})

	t.Run("canReplay rejects partial CSI, UTF-8, pending sanitizer, pending snapshot and run errors", func(t *testing.T) {
		ctx := context.Background()
		newTestAttacher := func(t *testing.T, live int64, mode string) *attacher {
			t.Helper()
			out, err := os.CreateTemp(t.TempDir(), "term-out")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = out.Close() })
			st := NewStore(Roots{StateDir: t.TempDir()})
			a := &attacher{
				o:       AttachOptions{Host: Host{Name: "box"}, Session: "s1", Out: out, Settings: DefaultSettings()},
				tracker: term.NewTracker(),
				guard:   newPasteGuard(st.clipMemory()),
				obs:     newOutputObserver("box"),
				key:     "box/s1",
			}
			if err := a.begin(ctx, proto.Attached{Mode: mode, From: 0, Live: live}, &AttachState{}, 24); err != nil {
				t.Fatal(err)
			}
			return a
		}

		// Clean ASCII output is replay-eligible.
		aClean := newTestAttacher(t, 0, "replay")
		if err := aClean.output(ctx, 0, []byte("hello")); err != nil {
			t.Fatal(err)
		}
		if !aClean.canReplay(nil) {
			t.Fatal("clean output marked non-replayable")
		}
		if aClean.canReplay(errors.New("write failed")) {
			t.Fatal("non-nil runErr marked replayable")
		}

		// Partial CSI makes canReplay false even though cleanup sequences later return guard to idle.
		aCSI := newTestAttacher(t, 0, "replay")
		if err := aCSI.output(ctx, 0, []byte("\x1b[38;2;1")); err != nil {
			t.Fatal(err)
		}
		if aCSI.canReplay(nil) {
			t.Fatal("partial CSI marked replayable")
		}
		if err := aCSI.write(ctx, aCSI.tracker.M.ResetSequence()); err != nil {
			t.Fatal(err)
		}
		if !aCSI.guard.idle() {
			t.Fatal("expected ResetSequence to return guard to idle, proving canReplay must be checked before cleanup")
		}

		// Partial UTF-8 multi-byte character makes canReplay false.
		aUTF8 := newTestAttacher(t, 0, "replay")
		if err := aUTF8.output(ctx, 0, []byte{0xe2, 0x82}); err != nil {
			t.Fatal(err)
		}
		if aUTF8.canReplay(nil) {
			t.Fatal("partial UTF-8 rune marked replayable")
		}

		// Buffered replay sanitizer escape sequence makes canReplay false even while guard stays idle.
		aSan := newTestAttacher(t, 10, "replay")
		if err := aSan.output(ctx, 0, []byte("\x1b[31")); err != nil {
			t.Fatal(err)
		}
		if !aSan.guard.idle() || !aSan.cu.Pending() {
			t.Fatalf("sanitizer setup: guard.idle=%v cu.Pending=%v, want true, true", aSan.guard.idle(), aSan.cu.Pending())
		}
		if aSan.canReplay(nil) {
			t.Fatal("buffered replay sanitizer sequence marked replayable")
		}

		// Snapshot mode is not replayable until TSnapshot arrives.
		aSnap := newTestAttacher(t, 0, "snapshot")
		if aSnap.canReplay(nil) {
			t.Fatal("snapshot attach before TSnapshot marked replayable")
		}
		if _, err := aSnap.frame(ctx, proto.Frame{Type: proto.TSnapshot, Payload: []byte("SCREEN")}); err != nil {
			t.Fatal(err)
		}
		if !aSnap.canReplay(nil) {
			t.Fatal("snapshot attach after complete TSnapshot marked non-replayable")
		}
	})
}

func TestAttachNotifySeenPrunedAndHeldKeepCapped(t *testing.T) {
	setHome(t)
	a, terminal := testAttacher(t)
	a.o.Host.Name = "box"
	a.o.Session = "mine"

	// First poll seeds seen with {mine, a, b}; second drops b.
	if err := a.notifyOthers(t.Context(), []Session{
		{ID: "mine", State: "working"},
		{ID: "a", Name: "api", State: "working"},
		{ID: "b", Name: "old", State: "working"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.notifyOthers(t.Context(), []Session{
		{ID: "mine", State: "working"},
		{ID: "a", Name: "api", State: "working"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, stillPresent := a.seen["b"]; stillPresent {
		t.Fatalf("vanished session b still retained in a.seen: %v", a.seen)
	}

	// Keep notices queued while inside an unfinished sequence are bounded at maxHeldKeep.
	if err := a.show(t.Context(), []byte("\x1b[38;2;1")); err != nil {
		t.Fatal(err)
	}
	total := maxHeldKeep + 10
	for i := range total {
		if err := a.notify(t.Context(), fmt.Sprintf("user-notice-%02d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.held) != maxHeldKeep {
		t.Fatalf("len(a.held) = %d, want %d", len(a.held), maxHeldKeep)
	}
	if err := a.show(t.Context(), []byte(";2;3m")); err != nil {
		t.Fatal(err)
	}
	got := string(terminal())
	if strings.Contains(got, "user-notice-00") {
		t.Fatal("oldest overflow notice was not evicted")
	}
	if !bytes.Contains([]byte(got), []byte(fmt.Sprintf("user-notice-%02d", total-1))) {
		t.Fatal("newest user notice was lost")
	}
}
