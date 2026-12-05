package host

import (
	"io"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// BridgeInput returns the bridge's input. With `--idle-exit <seconds>` in
// args, the bridge process exits when nothing arrives from the client for
// that long. The client asks for this on transports where a dropped
// connection does not end the bridge (E2B's envd), and pings meanwhile.
func BridgeInput(in io.Reader, args []string) io.Reader {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--idle-exit" {
			if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 {
				return WatchInput(in, time.Duration(n)*time.Second, idleExit)
			}
		}
	}
	return in
}

// exitProcess is os.Exit. Tests replace it.
var exitProcess = os.Exit

// idleExit ends a bridge that its client left idle. The exit skips the
// bridge's own defers and main's EndBridge: so it ends the bridge's git
// operations and requests (EndBridge), then its debug, first.
func idleExit() {
	EndBridge()
	stopBridgesDebug("idle")
	reclaimBridgesUploads()
	exitProcess(0)
}

// WatchInput returns a reader that calls onIdle once when no read of in has
// returned data for limit. The watcher stops and joins automatically when Read
// returns EOF or any error, or when RunBridge exits.
func WatchInput(in io.Reader, limit time.Duration, onIdle func()) io.Reader {
	r, _ := WatchInputWithStop(in, limit, onIdle)
	return r
}

// WatchInputWithStop is WatchInput with an explicit stop function that cancels
// and joins the watcher goroutine. Calling stop after onIdle has already fired
// is safe and does not deadlock.
func WatchInputWithStop(in io.Reader, limit time.Duration, onIdle func()) (io.Reader, func()) {
	period := max(min(limit/4, time.Second), time.Millisecond)
	w := &watched{
		in:     in,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	w.last.Store(time.Now().UnixNano())
	go func() {
		t := time.NewTicker(period)
		defer func() {
			t.Stop()
			close(w.doneCh)
		}()
		for {
			select {
			case <-w.stopCh:
				return
			case <-t.C:
				if time.Since(time.Unix(0, w.last.Load())) > limit {
					if w.claimed.CompareAndSwap(false, true) {
						onIdle()
					}
					return
				}
			}
		}
	}()
	return w, w.stop
}

type watched struct {
	in      io.Reader
	last    atomic.Int64
	claimed atomic.Bool
	once    sync.Once
	stopCh  chan struct{}
	doneCh  chan struct{}
}

func (w *watched) stop() {
	won := w.claimed.CompareAndSwap(false, true)
	w.once.Do(func() { close(w.stopCh) })
	if won {
		<-w.doneCh
	}
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.in.Read(p)
	if n > 0 {
		w.last.Store(time.Now().UnixNano())
	}
	if err != nil {
		w.stop()
	}
	return n, err //nolint:wrapcheck // a Reader returns io.EOF itself: callers compare it with ==
}

// unwrapInputReader returns the underlying transport reader when in is wrapped
// by WatchInput so streaming bridges can preserve closers and deadlines.
func unwrapInputReader(in io.Reader) io.Reader {
	if w, ok := in.(*watched); ok {
		return w.in
	}
	return in
}
