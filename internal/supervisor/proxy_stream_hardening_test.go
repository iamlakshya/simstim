package supervisor

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/wall/none"
)

// TestSpliceBridgeStreamsClosesGuestAfterHalfCloseDisconnect verifies that if a
// client write-half-closes its bridge stream and later performs a full close
// (disconnect) while the guest is silent, spliceBridgeStreams closes guestSt
// immediately instead of leaking it (Codex #9).
func TestSpliceBridgeStreamsClosesGuestAfterHalfCloseDisconnect(t *testing.T) {
	cliSupConn, cliPeerConn := net.Pipe()
	gstSupConn, gstPeerConn := net.Pipe()
	cliSupLink := link.New(cliSupConn, link.Supervisor, link.Options{Opener: link.BridgeOpener, AllowVersionMismatch: true})
	cliPeerLink := link.New(cliPeerConn, link.Guest, link.Options{AllowVersionMismatch: true})
	gstSupLink := link.New(gstSupConn, link.Supervisor, link.Options{})
	gstPeerLink := link.New(gstPeerConn, link.Guest, link.Options{})
	t.Cleanup(func() {
		_ = cliSupLink.Close()
		_ = cliPeerLink.Close()
		_ = gstSupLink.Close()
		_ = gstPeerLink.Close()
	})

	cliPeerStCh := make(chan *link.Stream, 1)
	go func() {
		if st, err := cliPeerLink.Accept(context.Background()); err == nil {
			cliPeerStCh <- st
		}
	}()
	gstPeerStCh := make(chan *link.Stream, 1)
	go func() {
		if st, err := gstPeerLink.Accept(context.Background()); err == nil {
			gstPeerStCh <- st
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cliSt, err := cliSupLink.Open(ctx, link.KindExec, nil)
	if err != nil {
		t.Fatalf("open cliSt: %v", err)
	}
	guestSt, err := gstSupLink.Open(ctx, link.KindExec, nil)
	if err != nil {
		t.Fatalf("open guestSt: %v", err)
	}
	cliPeerSt := <-cliPeerStCh
	gstPeerSt := <-gstPeerStCh

	spliceDone := make(chan struct{})
	go func() {
		defer close(spliceDone)
		spliceBridgeStreams(cliSt, guestSt)
	}()

	// 1. Client half-closes stdin while guest produces no output.
	if err := cliPeerSt.CloseWrite(); err != nil {
		t.Fatalf("cliPeerSt.CloseWrite: %v", err)
	}
	// Drain guest stdin EOF so we know the half-close propagated.
	buf := make([]byte, 8)
	if _, err := gstPeerSt.Read(buf); err == nil {
		t.Fatal("expected EOF on guest stream after client CloseWrite")
	}

	// 2. Guest keeps running; client later disconnects (full Close).
	guestGone := make(chan bool, 1)
	go func() {
		guestGone <- gstPeerSt.WaitPeerGone(ctx)
	}()

	if err := cliPeerSt.Close(); err != nil {
		t.Fatalf("cliPeerSt.Close: %v", err)
	}

	select {
	case gone := <-guestGone:
		if !gone {
			t.Fatal("guest peer did not observe PeerGone after client full Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("guestSt was not closed after client full Close following CloseWrite")
	}

	select {
	case <-spliceDone:
	case <-time.After(2 * time.Second):
		t.Fatal("spliceBridgeStreams did not return after client disconnect")
	}
}

// TestServeSessionConnHelloTimeout verifies that an idle client that never
// sends THello is disconnected once the handshake deadline expires (Codex #10).
func TestServeSessionConnHelloTimeout(t *testing.T) {
	sup := &Supervisor{
		id:                   "htmo2345",
		helloTimeoutOverride: 80 * time.Millisecond,
	}
	srvConn, cliConn := net.Pipe()
	t.Cleanup(func() {
		_ = cliConn.Close()
		_ = srvConn.Close()
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		sup.serveSessionConn(sup.id, srvConn)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveSessionConn did not time out waiting for THello")
	}
}

// TestTrackConnCapsConcurrentConnections verifies that trackConn caps active
// connections and rejects excess connections cleanly (Codex #10).
func TestTrackConnCapsConcurrentConnections(t *testing.T) {
	sup := &Supervisor{
		conns:            map[net.Conn]struct{}{},
		maxConnsOverride: 2,
	}
	c1a, c1b := net.Pipe()
	c2a, c2b := net.Pipe()
	c3a, c3b := net.Pipe()
	t.Cleanup(func() {
		_ = c1a.Close()
		_ = c1b.Close()
		_ = c2a.Close()
		_ = c2b.Close()
		_ = c3a.Close()
		_ = c3b.Close()
	})

	if !sup.trackConn(c1a) {
		t.Fatal("1st trackConn returned false")
	}
	if !sup.trackConn(c2a) {
		t.Fatal("2nd trackConn returned false")
	}
	if sup.trackConn(c3a) {
		t.Fatal("3rd trackConn exceeded cap=2 and returned true")
	}
	// Verify excess conn was closed.
	_ = c3b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c3b.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected excess conn peer Read to observe close")
	}

	sup.untrackConn(c1a)
	sup.wg.Done()
	c4a, c4b := net.Pipe()
	t.Cleanup(func() {
		_ = c4a.Close()
		_ = c4b.Close()
	})
	if !sup.trackConn(c4a) {
		t.Fatal("trackConn after untrackConn returned false")
	}
	sup.untrackConn(c2a)
	sup.wg.Done()
	sup.untrackConn(c4a)
	sup.wg.Done()
}

// TestIsWallNoneSafeConcurrentWithWallReplacement verifies there is no data
// race when s.m.Wall is replaced under s.mu concurrently with unlocked readers
// calling isWallNoneSafe / isWallNone (Agy #18).
func TestIsWallNoneSafeConcurrentWithWallReplacement(t *testing.T) {
	m := &host.Manifest{
		ID:   "wnrc2345",
		Wall: &host.WallRecord{Driver: none.DriverName},
	}
	sup := &Supervisor{
		id:          m.ID,
		m:           m,
		wallNoneSet: true,
		wallNone:    true,
	}
	supFallback := &Supervisor{
		id: m.ID,
		m:  &host.Manifest{ID: m.ID, Wall: &host.WallRecord{Driver: "process"}},
	}

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		for range 500 {
			sup.mu.Lock()
			wCopy := *sup.m.Wall
			sup.m.Wall = &wCopy
			sup.mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for range 500 {
			if !sup.isWallNone() || !sup.isWallNoneSafe() {
				t.Error("expected isWallNone=true")
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 500 {
			supFallback.mu.Lock()
			wCopy := *supFallback.m.Wall
			supFallback.m.Wall = &wCopy
			supFallback.mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for range 500 {
			if supFallback.isWallNoneSafe() {
				t.Error("expected isWallNoneSafe=false")
				return
			}
		}
	}()
	wg.Wait()
}
