package tui

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/client"
)

type blockingPeekConn struct {
	Conn
	mu        sync.Mutex
	started   chan context.Context
	release   chan struct{}
	peekCalls int
}

func (c *blockingPeekConn) Peek(ctx context.Context, id string, n int) ([]byte, int, int, error) {
	c.mu.Lock()
	c.peekCalls++
	c.mu.Unlock()
	if c.started != nil {
		c.started <- ctx
	}
	if c.release != nil {
		select {
		case <-c.release:
		case <-ctx.Done():
			return nil, 0, 0, ctx.Err()
		}
	}
	return c.Conn.Peek(ctx, id, n)
}

func TestPreviewCancelsInFlightPeekOnCloseMoveAndReconnect(t *testing.T) {
	hs := sessions(t, 80, 24)
	h := hs.m.hostByName("atlas-dev")
	bc := &blockingPeekConn{
		Conn:    unclean(h.conn),
		started: make(chan context.Context, 4),
		release: make(chan struct{}),
	}
	h.conn = cleanConn{bc}

	// Open preview and start peek in a goroutine without running hs.do synchronously.
	cmd := hs.m.openPreview()
	if cmd == nil {
		t.Fatal("openPreview returned nil cmd")
	}
	peekDone := make(chan any, 1)
	go func() { peekDone <- cmd() }()
	firstCtx := <-bc.started

	// Closing the preview cancels the in-flight peek context and rejects its reply.
	hs.send(keyMsg("esc"))
	select {
	case <-firstCtx.Done():
	default:
		t.Fatal("closing preview did not cancel in-flight peek context")
	}
	staleReply := (<-peekDone).(peekMsg)
	hs.m.onPeek(staleReply)
	if hs.m.preview.shot != nil || hs.m.preview.err != nil {
		t.Fatalf("stale reply mutated preview state after close: %+v", hs.m.preview)
	}

	// Opening preview then reconnecting replaces the connection and ignores old conn's reply.
	cmd2 := hs.m.openPreview()
	peekDone2 := make(chan any, 1)
	go func() { peekDone2 <- cmd2() }()
	secondCtx := <-bc.started

	freshConn := cleanConn{&fakeConn{be: hs.be, name: "atlas-dev", done: make(chan struct{})}}
	if !hs.m.conns.addUnadopted(freshConn) {
		t.Fatal("addUnadopted failed")
	}
	_, ok := hs.m.adoptConn(h, freshConn, nil, true, false)
	if !ok {
		t.Fatal("adoptConn failed")
	}
	select {
	case <-secondCtx.Done():
	default:
		t.Fatal("reconnecting host did not cancel previous connection's in-flight peek")
	}
	oldConnReply := (<-peekDone2).(peekMsg)
	hs.m.onPeek(oldConnReply)
	if hs.m.preview.err != nil {
		t.Fatalf("old connection reply overwrote preview error after reconnect: %v", hs.m.preview.err)
	}
}

func TestPreviewShowsErrorHintAndStaleBannerOnRefreshFailure(t *testing.T) {
	hs := sessions(t, 100, 24)
	h := hs.m.hostByName("atlas-dev")

	// 1. Initial peek failure shows both error message and recovery Try: hint.
	hs.m.modal = &previewModal{}
	hs.m.preview = previewState{key: hs.m.sel, seq: 1, conn: h.conn, loading: true, inflight: true}
	hs.m.onPeek(peekMsg{
		key:  hs.m.sel,
		seq:  1,
		conn: h.conn,
		err: &client.UserError{
			Msg:  "peek RPC timed out",
			Hint: "Check the host connection and try again.",
			Code: "timeout",
		},
	})
	screen := plainScreen(hs.m)
	if !strings.Contains(screen, "Peek RPC timed out") || !strings.Contains(screen, "Check the host connection and try again.") {
		t.Fatalf("initial peek error missing message or hint:\n%s", screen)
	}

	// 2. Refresh failure after a good screenshot keeps the screenshot and renders a stale banner + hint.
	hs.m.preview.shot = renderScreen([]byte("previous screen output\r\n"), 40, 5)
	hs.m.preview.err = nil
	hs.m.preview.inflight = true
	hs.m.onPeek(peekMsg{
		key:  hs.m.sel,
		seq:  1,
		conn: h.conn,
		err: &client.UserError{
			Msg:  "connection dropped during peek",
			Hint: "Run host test atlas-dev.",
			Code: "closed",
		},
	})
	staleScreen := plainScreen(hs.m)
	for _, want := range []string{"Stale preview: connection dropped during peek", "Try: Run host test atlas-dev.", "previous screen output"} {
		if !strings.Contains(staleScreen, want) {
			t.Fatalf("stale preview missing %q:\n%s", want, staleScreen)
		}
	}
}

func TestRenderScreen(t *testing.T) {
	// A terminal query in the output must not block the emulator.
	done := make(chan *screenShot, 1)
	go func() { done <- renderScreen([]byte("\x1b[c\x1b[6n\x1b[?2048hhello\r\n\x1b[31mworld\x1b[0m"), 20, 5) }()
	select {
	case s := <-done:
		got := s.view(10, 3)
		if len(got) != 3 || !strings.Contains(got[0], "hello") || !strings.Contains(got[1], "world") {
			t.Fatalf("view %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the emulator blocked")
	}
}

func TestPreviewOpensOnAKey(t *testing.T) {
	hs := sessions(t, 80, 24)
	if strings.Contains(plainScreen(hs.m), "Welcome back") {
		t.Fatal("a preview shows before it is asked for")
	}
	hs.key("space")
	if !hs.m.previewOpen() || hs.m.preview.shot == nil || hs.m.preview.shot.blank {
		t.Fatal("space did not load the preview")
	}
	if !strings.Contains(plainScreen(hs.m), "Welcome back") {
		t.Fatal("the preview does not show the last screen")
	}
	hs.key("esc")
	if hs.m.modal != nil {
		t.Fatal("esc did not close the preview")
	}
	hs.key("space", "enter")
	if len(hs.be.attached) != 1 || hs.be.attached[0].Session != "s4" {
		t.Fatal("enter in the preview did not attach")
	}
}

func TestPreviewClosesOnReboundPeekKey(t *testing.T) {
	be := labBackend()
	s := client.DefaultSettings()
	s.UI.Motion = "off"
	s.Keymap = map[string]any{"session: peek": "v"}
	be.customSettings = &s
	hs := newHarness(t, be, 80, 24)
	hs.key("enter") // open atlas-dev sessions

	hs.key("v")
	if !hs.m.previewOpen() {
		t.Fatal("rebound v did not open preview")
	}
	hs.key("space")
	if !hs.m.previewOpen() {
		t.Fatal("old default space closed preview when session: peek was rebound to v")
	}
	hs.key("v")
	if hs.m.previewOpen() {
		t.Fatal("rebound v did not close preview")
	}
}
