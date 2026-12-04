package guest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/egress"
	"github.com/iamlakshya/simstim/internal/link"
)

type funcStreamOpener func(ctx context.Context, hdr egress.StreamHeader) (*link.Stream, error)

func (f funcStreamOpener) OpenEgress(ctx context.Context, hdr egress.StreamHeader) (*link.Stream, error) {
	return f(ctx, hdr)
}

func TestProxyRejectsExcessConcurrentConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	started := make(chan struct{}, 8)
	release := make(chan struct{})
	var openCalls atomic.Int32

	px, err := ListenProxy(ctx, funcStreamOpener(func(ctx context.Context, _ egress.StreamHeader) (*link.Stream, error) {
		openCalls.Add(1)
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, errors.New("done")
	}), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenProxy: %v", err)
	}
	px.sem = make(chan struct{}, 2)

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		px.Serve(ctx)
	}()

	c1, err := net.DialTimeout("tcp", px.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp", px.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	for i := range 2 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for active slot %d", i+1)
		}
	}

	// Third concurrent connection must be rejected (either reset during dial or
	// closed immediately after accept) without calling OpenEgress.
	c3, err := net.DialTimeout("tcp", px.Addr().String(), 2*time.Second)
	if err == nil {
		defer c3.Close()
		_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [1]byte
		if _, rerr := c3.Read(buf[:]); rerr == nil {
			t.Fatal("expected excess connection to be closed immediately")
		}
	}
	if got := openCalls.Load(); got != 2 {
		t.Fatalf("OpenEgress calls = %d, want 2", got)
	}

	close(release)
	_ = px.Close()
	select {
	case <-serveDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Proxy.Serve did not exit after Close")
	}
}

func TestTransparentProxyRejectsExcessConcurrentConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	started := make(chan struct{}, 8)
	release := make(chan struct{})
	var openCalls atomic.Int32

	tp, err := listenTransparentWith(
		ctx,
		funcStreamOpener(func(ctx context.Context, _ egress.StreamHeader) (*link.Stream, error) {
			openCalls.Add(1)
			started <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, errors.New("done")
		}),
		"127.0.0.1:0",
		func(net.Conn) (netip.AddrPort, error) {
			return netip.MustParseAddrPort("93.184.216.34:443"), nil
		},
	)
	if err != nil {
		t.Fatalf("listenTransparentWith: %v", err)
	}
	tp.sem = make(chan struct{}, 2)

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		tp.Serve(ctx)
	}()

	c1, err := net.DialTimeout("tcp", tp.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp", tp.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	for i := range 2 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for active slot %d", i+1)
		}
	}

	c3, err := net.DialTimeout("tcp", tp.Addr().String(), 2*time.Second)
	if err == nil {
		defer c3.Close()
		_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf [1]byte
		if _, rerr := c3.Read(buf[:]); rerr == nil {
			t.Fatal("expected excess transparent connection to be closed immediately")
		}
	}
	if got := openCalls.Load(); got != 2 {
		t.Fatalf("OpenEgress calls = %d, want 2", got)
	}

	close(release)
	_ = tp.Close()
	select {
	case <-serveDone:
	case <-time.After(3 * time.Second):
		t.Fatal("TransparentProxy.Serve did not exit after Close")
	}
}

func TestProxyAndTransparentProxyCloseCancelsIdleForwardedConns(t *testing.T) {
	runCase := func(t *testing.T, transparent bool) {
		t.Helper()
		parentCtx := t.Context() // stays live across Close()

		supConn, guestConn := net.Pipe()
		sup := link.New(supConn, link.Supervisor, link.Options{})
		gst := link.New(guestConn, link.Guest, link.Options{})
		defer func() {
			_ = sup.Close()
			_ = gst.Close()
		}()

		splicing := make(chan struct{})
		peerDone := make(chan struct{})
		go func() {
			defer close(peerDone)
			st, err := sup.Accept(parentCtx)
			if err != nil {
				return
			}
			defer st.Close()
			close(splicing)
			_, _ = io.Copy(io.Discard, st)
		}()

		opener := funcStreamOpener(func(ctx context.Context, hdr egress.StreamHeader) (*link.Stream, error) {
			return gst.Open(ctx, link.KindEgress, hdr)
		})

		var addr string
		var serve func()
		var closeProxy func() error
		if transparent {
			tp, err := listenTransparentWith(parentCtx, opener, "127.0.0.1:0", func(net.Conn) (netip.AddrPort, error) {
				return netip.MustParseAddrPort("93.184.216.34:443"), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			addr = tp.Addr().String()
			serve = func() { tp.Serve(parentCtx) }
			closeProxy = tp.Close
		} else {
			px, err := ListenProxy(parentCtx, opener, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr = px.Addr().String()
			serve = func() { px.Serve(parentCtx) }
			closeProxy = px.Close
		}

		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			serve()
		}()

		client, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		<-splicing
		if err := closeProxy(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		<-serveDone
		<-peerDone
	}

	t.Run("explicit", func(t *testing.T) { runCase(t, false) })
	t.Run("transparent", func(t *testing.T) { runCase(t, true) })
}

func TestSpliceLinkStreamHalfCloseAndRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1, c2 := net.Pipe()
	sup := link.New(c1, link.Supervisor, link.Options{})
	gst := link.New(c2, link.Guest, link.Options{})
	defer func() {
		_ = sup.Close()
		_ = gst.Close()
	}()

	go func() {
		st, err := sup.Accept(ctx)
		if err != nil {
			return
		}
		defer st.Close()
		_, _ = io.Copy(st, st)
	}()

	st, err := gst.Open(ctx, link.KindEgress, egress.StreamHeader{Via: "explicit"})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		spliceLinkStream(ctx, conn, st, true)
	}()

	client, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := io.WriteString(client, "hello-splice"); err != nil {
		t.Fatal(err)
	}
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello-splice" {
		t.Fatalf("got %q, want hello-splice", string(got))
	}
	<-srvDone
}
