package egress

import (
	"sync"
	"time"
)

type grantNotifyEntry struct {
	fn func()
}

func (e *Engine) setGrantChangeNotify(fn func()) func() {
	if e == nil || fn == nil {
		return func() {}
	}
	entry := &grantNotifyEntry{fn: fn}
	e.grantNotify.Store(entry)
	return func() {
		e.grantNotify.CompareAndSwap(entry, nil)
	}
}

func (e *Engine) notifyGrantChange() {
	if e == nil {
		return
	}
	if entry := e.grantNotify.Load(); entry != nil && entry.fn != nil {
		entry.fn()
	}
}

// grantExpiryWatcher owns timed-grant expiration for a Server: it wakes at the
// earliest Engine timed-grant deadline, prunes expired grants, and invokes
// onExpire (CloseDisallowedFlows) so established tunnels cannot outlive --for.
type grantExpiryWatcher struct {
	mu      sync.Mutex
	closed  bool
	running bool
	wake    chan struct{}
	stop    chan struct{}
	wg      sync.WaitGroup

	eng         *Engine
	clearNotify func()
	onExpire    func()
}

func newGrantExpiryWatcher(eng *Engine, onExpire func()) *grantExpiryWatcher {
	w := &grantExpiryWatcher{
		wake:     make(chan struct{}, 1),
		stop:     make(chan struct{}),
		eng:      eng,
		onExpire: onExpire,
	}
	if eng != nil {
		w.clearNotify = eng.setGrantChangeNotify(w.notify)
		if _, hasTimed := eng.NextGrantExpiry(); hasTimed {
			w.notify()
		}
	}
	return w
}

func (w *grantExpiryWatcher) notify() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	if !w.running {
		w.running = true
		w.wg.Add(1)
		go w.run()
	}
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *grantExpiryWatcher) run() {
	defer w.wg.Done()
	for {
		deadline, ok := w.eng.NextGrantExpiry()
		if !ok {
			w.mu.Lock()
			select {
			case <-w.wake:
				w.mu.Unlock()
				continue
			default:
			}
			if _, ok2 := w.eng.NextGrantExpiry(); ok2 && !w.closed {
				w.mu.Unlock()
				continue
			}
			w.running = false
			w.mu.Unlock()
			return
		}
		wait := deadline.Sub(w.eng.now())
		if wait <= 0 {
			w.expireNow()
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-w.stop:
			timer.Stop()
			return
		case <-w.wake:
			timer.Stop()
		case <-timer.C:
			w.expireNow()
		}
	}
}

func (w *grantExpiryWatcher) expireNow() {
	if w.eng.PruneExpiredGrants() && w.onExpire != nil {
		w.onExpire()
	}
}

func (w *grantExpiryWatcher) close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	close(w.stop)
	w.mu.Unlock()
	if w.clearNotify != nil {
		w.clearNotify()
	}
	w.wg.Wait()
}
