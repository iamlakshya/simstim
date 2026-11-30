package egress

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type trackCloseConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackCloseConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *trackCloseConn) LocalAddr() net.Addr              { return listenerAddr("local") }
func (c *trackCloseConn) RemoteAddr() net.Addr             { return listenerAddr("remote") }
func (c *trackCloseConn) SetDeadline(time.Time) error      { return nil }
func (c *trackCloseConn) SetReadDeadline(time.Time) error  { return nil }
func (c *trackCloseConn) SetWriteDeadline(time.Time) error { return nil }
func (c *trackCloseConn) Read([]byte) (int, error)         { return 0, net.ErrClosed }
func (c *trackCloseConn) Write([]byte) (int, error)        { return 0, net.ErrClosed }

func TestStreamListenerCloseDoesNotLeakConcurrentEnqueues(t *testing.T) {
	for iter := range 100 {
		l := newStreamListener("race-test")

		const workers = 8
		const perWorker = 8
		type outcome struct {
			conn *trackCloseConn
			err  error
		}
		results := make(chan outcome, workers*perWorker)

		var wg sync.WaitGroup
		start := make(chan struct{})
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range perWorker {
					c := &trackCloseConn{}
					err := l.Enqueue(c)
					results <- outcome{conn: c, err: err}
				}
			}()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = l.Close()
		}()

		close(start)
		wg.Wait()
		close(results)

		for r := range results {
			if r.err == nil && !r.conn.closed.Load() {
				t.Fatalf("iter %d: enqueued connection was neither accepted nor closed after Close()", iter)
			}
		}
		if got := len(l.conns); got != 0 {
			t.Fatalf("iter %d: %d connections still stranded in closed listener channel", iter, got)
		}

		// Subsequent Enqueue and Accept on a closed listener must always return net.ErrClosed.
		for range 16 {
			c := &trackCloseConn{}
			if err := l.Enqueue(c); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("iter %d: post-Close Enqueue = %v, want net.ErrClosed", iter, err)
			}
			if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("iter %d: post-Close Accept = %v, want net.ErrClosed", iter, err)
			}
		}
	}
}

func TestStreamListenerCloseUnblocksFullEnqueue(t *testing.T) {
	l := newStreamListener("full-test")
	queued := make([]*trackCloseConn, 0, streamListenerBuffer)
	for range streamListenerBuffer {
		c := &trackCloseConn{}
		if err := l.Enqueue(c); err != nil {
			t.Fatalf("fill Enqueue: %v", err)
		}
		queued = append(queued, c)
	}

	overflow := &trackCloseConn{}
	errCh := make(chan error, 1)
	go func() {
		errCh <- l.Enqueue(overflow)
	}()

	time.Sleep(10 * time.Millisecond)
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked Enqueue returned %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close deadlocked with full Enqueue")
	}
	for i, c := range queued {
		if !c.closed.Load() {
			t.Fatalf("queued conn %d was not closed by Close()", i)
		}
	}
}
