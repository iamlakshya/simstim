package supervisor

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestCtlWriteRespectsDeadlineAndClosesLink(t *testing.T) {
	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{Window: 1024})
	guestLink := link.New(guestConn, link.Guest, link.Options{Window: 1024})
	defer supLink.Close()
	defer guestLink.Close()

	accepted := make(chan *link.Stream, 1)
	go func() {
		if st, err := guestLink.Accept(context.Background()); err == nil {
			accepted <- st
		}
	}()

	openCtx, openCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer openCancel()
	ctl, err := supLink.Open(openCtx, link.KindCtl, nil)
	if err != nil {
		t.Fatalf("open ctl: %v", err)
	}
	guestSt := <-accepted
	defer guestSt.Close()

	s := &Supervisor{
		link:    supLink,
		ctl:     ctl,
		ctlW:    proto.NewWriter(ctl),
		pending: map[uint64]ctlPending{},
		ctlDone: make(chan struct{}),
	}

	// Guest never reads from guestSt, so a payload larger than the flow-control
	// window blocks link.Stream.Write until the write deadline fires.
	callCtx, callCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer callCancel()
	start := time.Now()
	_, err = s.ctlCall(callCtx, "start", map[string]string{"pad": strings.Repeat("x", 4096)})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctlCall err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > time.Second {
		t.Fatalf("ctlCall took %v, exceeded deadline bound", elapsed)
	}
	select {
	case <-supLink.Done():
	case <-time.After(time.Second):
		t.Fatalf("expected control link to close after interrupted ctl frame write")
	}
}

func TestCtlWriteRespectsCancel(t *testing.T) {
	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{Window: 1024})
	guestLink := link.New(guestConn, link.Guest, link.Options{Window: 1024})
	defer supLink.Close()
	defer guestLink.Close()

	accepted := make(chan *link.Stream, 1)
	go func() {
		if st, err := guestLink.Accept(context.Background()); err == nil {
			accepted <- st
		}
	}()

	openCtx, openCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer openCancel()
	ctl, err := supLink.Open(openCtx, link.KindCtl, nil)
	if err != nil {
		t.Fatalf("open ctl: %v", err)
	}
	guestSt := <-accepted
	defer guestSt.Close()

	s := &Supervisor{
		link:    supLink,
		ctl:     ctl,
		ctlW:    proto.NewWriter(ctl),
		pending: map[uint64]ctlPending{},
		ctlDone: make(chan struct{}),
	}

	callCtx, callCancel := context.WithCancel(context.Background())
	time.AfterFunc(60*time.Millisecond, callCancel)

	start := time.Now()
	_, err = s.ctlCall(callCtx, "stop", map[string]string{"pad": strings.Repeat("y", 4096)})
	elapsed := time.Since(start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ctlCall err = %v, want context.Canceled", err)
	}
	if elapsed > time.Second {
		t.Fatalf("ctlCall cancel took %v, expected prompt return", elapsed)
	}
	select {
	case <-supLink.Done():
	case <-time.After(time.Second):
		t.Fatalf("expected control link to close after canceled ctl frame write")
	}
}
