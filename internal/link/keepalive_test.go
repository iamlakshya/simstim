package link

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

type countingConn struct {
	net.Conn
	writes atomic.Int32
}

func (c *countingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

func TestKeepAliveSendsEmptyPingAndPeerAccepts(t *testing.T) {
	t.Parallel()
	a, b := net.Pipe()
	ca := &countingConn{Conn: a}
	sup := New(b, Supervisor, Options{Opener: BridgeOpener(), AllowVersionMismatch: true})
	guest := New(ca, Guest, Options{Opener: BridgeOpener(), AllowVersionMismatch: true, KeepAlive: 20 * time.Millisecond})
	defer sup.Close()
	defer guest.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stSup, err := sup.Open(ctx, KindExec, nil)
	if err != nil {
		t.Fatalf("sup.Open: %v", err)
	}
	stGuest, err := guest.Accept(ctx)
	if err != nil {
		t.Fatalf("guest.Accept: %v", err)
	}
	before := ca.writes.Load()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && ca.writes.Load() < before+2 {
		time.Sleep(15 * time.Millisecond)
	}
	if ca.writes.Load() < before+2 {
		t.Fatalf("expected periodic keepalive writes: before=%d after=%d", before, ca.writes.Load())
	}
	if _, err := stSup.Write([]byte("still alive")); err != nil {
		t.Fatalf("write after keepalives: %v", err)
	}
	buf := make([]byte, 11)
	if _, err := io.ReadFull(stGuest, buf); err != nil || !bytes.Equal(buf, []byte("still alive")) {
		t.Fatalf("read after keepalives = (%q, %v)", buf, err)
	}
	if err := sup.Err(); err != nil {
		t.Fatalf("supervisor link errored on keepalives: %v", err)
	}
}

func TestNonEmptyPingBreachesLink(t *testing.T) {
	t.Parallel()
	sup, p := scripted(t, Supervisor, Options{}, helloOf(Guest))
	p.send(proto.TPing, []byte("bad"))
	broken(t, sup, "a ping frame of 3 bytes")
}
