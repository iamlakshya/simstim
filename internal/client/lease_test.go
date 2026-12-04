package client

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestKeepLeaseErrorHandlerClosingConnDoesNotDeadlock(t *testing.T) {
	conn := dialStubBridgeConn(t, "cloud-deadlock", nil, func(req proto.Request) (any, *proto.Error) {
		if req.Op == api.OpLs {
			return []Session{}, nil
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
	})

	closed := make(chan struct{}, 1)
	var called atomic.Int32
	conn.SetLeaseErrorHandler(func(error) {
		if called.Add(1) == 1 {
			conn.Close()
			close(closed)
		}
	})

	leaser := &stubLeaser{
		onRenew: func(context.Context, time.Duration) error {
			return errors.New("provider failure")
		},
	}

	leaseCtx, leaseCancel := context.WithCancel(t.Context())
	go func() {
		<-conn.Done()
		leaseCancel()
	}()

	// Run keepLease inside conn.wg just like dial() does.
	conn.wg.Add(1)
	go func() {
		defer conn.wg.Done()
		keepLease(leaseCtx, conn, leaser, 10*time.Millisecond)
	}()

	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Conn.Close inside lease error handler deadlocked")
	}
}

func TestKeepLeaseEnumerationTimeoutStillRenewsWithFreshContext(t *testing.T) {
	oldSessionsTimeout := leaseSessionsTimeout
	oldRenewTimeout := leaseRenewTimeout
	leaseSessionsTimeout = 40 * time.Millisecond
	leaseRenewTimeout = 2 * time.Second
	t.Cleanup(func() {
		leaseSessionsTimeout = oldSessionsTimeout
		leaseRenewTimeout = oldRenewTimeout
	})

	releaseLs := make(chan struct{})
	conn := dialStubBridgeConn(t, "cloud-slow-ls", nil, func(req proto.Request) (any, *proto.Error) {
		if req.Op == api.OpLs {
			<-releaseLs
			return []Session{}, nil
		}
		return nil, &proto.Error{Code: "bad_request", Message: "unexpected op " + req.Op}
	})
	// Register after dialStubBridgeConn so LIFO cleanup unblocks OpLs before conn.Close waits for it.
	t.Cleanup(func() { close(releaseLs) })

	type renewCall struct {
		ctxErr error
		dur    time.Duration
	}
	renewed := make(chan renewCall, 1)
	leaser := &stubLeaser{
		onRenew: func(ctx context.Context, d time.Duration) error {
			select {
			case renewed <- renewCall{ctxErr: ctx.Err(), dur: d}:
			default:
			}
			return nil
		},
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		keepLease(ctx, conn, leaser, time.Hour)
	}()

	select {
	case got := <-renewed:
		if got.ctxErr != nil {
			t.Fatalf("Renew received expired context after Sessions timeout: %v", got.ctxErr)
		}
		busy, _ := leaser.Leases()
		if got.dur != busy {
			t.Fatalf("Renew duration = %v, want busy duration %v", got.dur, busy)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for lease renewal after Sessions timeout")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("keepLease did not exit on cancel")
	}
}
