package client

import (
	"context"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
)

// BridgeIdleExit is how long a bridge started over a KeepAliver transport
// waits for the client's pings before it ends itself.
const BridgeIdleExit = 30 * time.Second

// leasePeriod is how often a connected client renews a sandbox's lease.
var leasePeriod = time.Minute

// keepAlive pings the bridge every d while c is open, so that a bridge which
// would outlive a lost client (see KeepAliver) knows the client is there.
func (c *Conn) keepAlive(ctx context.Context, d time.Duration) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ctx.Done():
			return
		case <-t.C:
			if c.Ping() != nil {
				return
			}
		}
	}
}

// LastLeaseError returns the most recent machine lease-renewal error observed
// on c, or nil when the latest renewal succeeded or c has no lease.
func (c *Conn) LastLeaseError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.leaseErr
}

// SetLeaseErrorHandler registers a callback invoked whenever background
// machine lease renewal fails on c.
func (c *Conn) SetLeaseErrorHandler(fn func(error)) {
	c.mu.Lock()
	c.onLeaseErr = fn
	c.mu.Unlock()
}

func (c *Conn) recordLeaseResult(err error) {
	c.mu.Lock()
	prev := c.leaseErr
	c.leaseErr = err
	fn := c.onLeaseErr
	c.mu.Unlock()
	if err == nil {
		return
	}
	if prev == nil || prev.Error() != err.Error() {
		DebugLog().Warn("machine lease renewal failed", "host", c.Host.Name, "err", err)
	} else {
		DebugLog().Debug("machine lease renewal still failing", "host", c.Host.Name, "err", err)
	}
	if fn != nil {
		fn(err)
	}
}

func (c *Conn) leaseStillOpen(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// keepLease renews the lease of c's machine every period while c is open:
// long while any session is working, short while none is. When the laptop
// sleeps or closes, nobody renews it and the machine pauses by itself.
func keepLease(ctx context.Context, c *Conn, l Leaser, period time.Duration) {
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		if !c.leaseStillOpen(ctx) {
			return
		}
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		busy, idle := l.Leases()
		d := idle
		sessions, err := c.Sessions(rctx)
		if !c.leaseStillOpen(ctx) {
			cancel()
			return
		}
		if err != nil || anyWorking(sessions) {
			// When the host cannot say, keep the longer lease: an agent
			// frozen mid-turn costs more than a few idle minutes.
			d = busy
		}
		rerr := l.Renew(rctx, d)
		cancel()
		if !c.leaseStillOpen(ctx) {
			return
		}
		c.recordLeaseResult(rerr)
		select {
		case <-c.done:
			return
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// anyWorking reports whether a session is starting or working.
func anyWorking(sessions []Session) bool {
	for _, s := range sessions {
		if s.State == api.StateWorking || s.State == api.StateStarting {
			return true
		}
	}
	return false
}
