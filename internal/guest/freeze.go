package guest

import (
	"fmt"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

const (
	defaultFreezeMaxMS = 5000
	maxFreezeMaxMS     = 60000
)

// fsFreezer manages FIFREEZE/FITHAW on the microvm session disk with an
// auto-thaw watchdog timer so the guest never stays frozen if the supervisor
// disappears or fails to renew before max_ms elapses (isolation spec 6.5, 10.3).
type fsFreezer struct {
	mountPath string
	freezeFn  func(path string) (any, error)
	thawFn    func(handle any) error

	mu     sync.Mutex
	frozen bool
	handle any
	timer  *time.Timer
	gen    uint64
}

func newFSFreezer(opts RunOptions) *fsFreezer {
	freezeFn := opts.FreezeFS
	if freezeFn == nil {
		freezeFn = freezeMountFS
	}
	thawFn := opts.ThawFS
	if thawFn == nil {
		thawFn = thawMountFS
	}
	return &fsFreezer{
		mountPath: opts.SessionMount,
		freezeFn:  freezeFn,
		thawFn:    thawFn,
	}
}

func normalizeFreezeMaxMS(reqMS int) int {
	if reqMS <= 0 {
		return defaultFreezeMaxMS
	}
	if reqMS > maxFreezeMaxMS {
		return maxFreezeMaxMS
	}
	return reqMS
}

// freeze freezes the session filesystem, or renews the watchdog timer when
// already frozen without thawing in between. When renew is true and the
// filesystem is no longer frozen (for example after auto-thaw fired), freeze
// fails with freeze_failed instead of re-freezing so callers cannot miss a
// freeze lapse mid-copy.
func (f *fsFreezer) freeze(maxMS int, renew bool) (*FreezeResp, *proto.Error) {
	maxMS = normalizeFreezeMaxMS(maxMS)
	dur := time.Duration(maxMS) * time.Millisecond

	f.mu.Lock()
	if f.frozen {
		if f.timer != nil {
			f.timer.Stop()
		}
		f.gen++
		gen := f.gen
		f.timer = time.AfterFunc(dur, func() { f.autoThaw(gen) })
		f.mu.Unlock()
		return &FreezeResp{Frozen: true, MaxMS: maxMS, Renewed: true}, nil
	}
	if renew {
		f.mu.Unlock()
		return nil, &proto.Error{
			Code:    "freeze_failed",
			Message: "session disk freeze expired before renewal",
			Hint:    "Retry the fork once host disk I/O settles.",
		}
	}
	path := f.mountPath
	f.mu.Unlock()

	if path == "" {
		return nil, &proto.Error{
			Code:    "freeze_failed",
			Message: "this sandbox has no freezable session disk mount",
			Hint:    "Use cgroup freeze on process and gVisor sandboxes.",
		}
	}
	handle, err := f.freezeFn(path)
	if err != nil {
		return nil, &proto.Error{
			Code:    "freeze_failed",
			Message: fmt.Sprintf("freeze session disk %s: %v", path, err),
			Hint:    "Retry the fork once disk I/O settles.",
		}
	}

	f.mu.Lock()
	// Handle a concurrent thaw/freeze race cleanly.
	if f.frozen {
		f.mu.Unlock()
		_ = f.thawFn(handle)
		return nil, &proto.Error{
			Code:    "freeze_failed",
			Message: "concurrent freeze already active",
			Hint:    "Retry the fork in a moment.",
		}
	}
	f.frozen = true
	f.handle = handle
	f.gen++
	gen := f.gen
	f.timer = time.AfterFunc(dur, func() { f.autoThaw(gen) })
	f.mu.Unlock()
	return &FreezeResp{Frozen: true, MaxMS: maxMS}, nil
}

// thaw releases the session filesystem freeze and stops the watchdog timer.
// Calling thaw when already thawed succeeds without error.
func (f *fsFreezer) thaw() *proto.Error {
	if err := f.thawNow(); err != nil {
		return &proto.Error{
			Code:    "freeze_failed",
			Message: fmt.Sprintf("thaw session disk: %v", err),
			Hint:    "Check the session logs and restart the sandbox if writes stay paused.",
		}
	}
	return nil
}

func (f *fsFreezer) thawNow() error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	if !f.frozen {
		f.mu.Unlock()
		return nil
	}
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
	f.gen++
	f.frozen = false
	h := f.handle
	f.handle = nil
	f.mu.Unlock()
	return f.thawFn(h)
}

func (f *fsFreezer) autoThaw(gen uint64) {
	f.mu.Lock()
	if !f.frozen || f.gen != gen {
		f.mu.Unlock()
		return
	}
	f.timer = nil
	f.frozen = false
	h := f.handle
	f.handle = nil
	f.mu.Unlock()
	_ = f.thawFn(h)
}
