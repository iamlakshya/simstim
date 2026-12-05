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
	maxAutoThawRetries = 3
)

// autoThawRetryDelay is the initial backoff when an auto-thaw ioctl fails;
// overridable in tests.
var autoThawRetryDelay = 250 * time.Millisecond

// fsFreezer manages FIFREEZE/FITHAW on the microvm session disk with an
// auto-thaw watchdog timer so the guest never stays frozen if the supervisor
// disappears or fails to renew before max_ms elapses (isolation spec 6.5, 10.3).
type fsFreezer struct {
	mountPath string
	freezeFn  func(path string) (any, error)
	thawFn    func(handle any) error

	mu              sync.Mutex
	closed          bool
	frozen          bool
	handle          any
	timer           *time.Timer
	gen             uint64
	freezing        bool
	freezeDone      chan struct{}
	thawing         bool
	thawDone        chan struct{}
	autoThawRetries int
	lastAutoThawErr error
}

func (f *fsFreezer) waitTransitionLocked() {
	for f.freezing || f.thawing {
		wait := f.thawDone
		if f.freezing {
			wait = f.freezeDone
		}
		f.mu.Unlock()
		<-wait
		f.mu.Lock()
	}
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
	f.waitTransitionLocked()
	if f.closed {
		f.mu.Unlock()
		return nil, &proto.Error{
			Code:    "freeze_failed",
			Message: "the sandbox is shutting down",
			Hint:    "Start a new session.",
		}
	}
	if f.frozen {
		if f.timer != nil {
			f.timer.Stop()
		}
		f.autoThawRetries = 0
		f.lastAutoThawErr = nil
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
	if path == "" {
		f.mu.Unlock()
		return nil, &proto.Error{
			Code:    "freeze_failed",
			Message: "this sandbox has no freezable session disk mount",
			Hint:    "Use cgroup freeze on process and gVisor sandboxes.",
		}
	}
	f.freezing = true
	freezeDone := make(chan struct{})
	f.freezeDone = freezeDone
	f.mu.Unlock()

	handle, err := f.freezeFn(path)

	f.mu.Lock()
	f.freezing = false
	close(freezeDone)
	f.freezeDone = nil
	if err != nil {
		f.mu.Unlock()
		return nil, &proto.Error{
			Code:    "freeze_failed",
			Message: fmt.Sprintf("freeze session disk %s: %v", path, err),
			Hint:    "Retry the fork once disk I/O settles.",
		}
	}
	f.frozen = true
	f.handle = handle
	f.autoThawRetries = 0
	f.lastAutoThawErr = nil
	f.gen++
	if f.closed {
		f.mu.Unlock()
		return nil, &proto.Error{
			Code:    "freeze_failed",
			Message: "the sandbox is shutting down",
			Hint:    "Start a new session.",
		}
	}
	gen := f.gen
	f.timer = time.AfterFunc(dur, func() { f.autoThaw(gen) })
	f.mu.Unlock()
	return &FreezeResp{Frozen: true, MaxMS: maxMS}, nil
}

// close marks the freezer permanently closed for shutdown so subsequent freeze
// requests are refused while an in-flight freeze can still be thawed cleanly.
func (f *fsFreezer) close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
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
	f.waitTransitionLocked()
	if !f.frozen {
		f.mu.Unlock()
		return nil
	}
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
	f.gen++
	h := f.handle
	f.thawing = true
	done := make(chan struct{})
	f.thawDone = done
	f.mu.Unlock()

	err := f.thawFn(h)

	f.mu.Lock()
	f.thawing = false
	close(done)
	f.thawDone = nil
	if err != nil {
		// Retain frozen ownership and handle so subsequent thaw calls retry
		// FITHAW instead of falsely reporting success, and rearm the auto-thaw
		// watchdog so writes cannot stay frozen forever if no caller retries.
		f.lastAutoThawErr = err
		f.autoThawRetries = 0
		f.gen++
		nextGen := f.gen
		f.timer = time.AfterFunc(autoThawRetryDelay, func() { f.autoThaw(nextGen) })
		f.mu.Unlock()
		return err
	}
	f.frozen = false
	f.handle = nil
	f.autoThawRetries = 0
	f.lastAutoThawErr = nil
	f.mu.Unlock()
	return nil
}

func (f *fsFreezer) autoThaw(gen uint64) {
	f.mu.Lock()
	if f.freezing || f.thawing || !f.frozen || f.gen != gen {
		f.mu.Unlock()
		return
	}
	f.timer = nil
	h := f.handle
	f.thawing = true
	done := make(chan struct{})
	f.thawDone = done
	f.mu.Unlock()

	err := f.thawFn(h)

	f.mu.Lock()
	f.thawing = false
	close(done)
	f.thawDone = nil
	if err == nil {
		f.frozen = false
		f.handle = nil
		f.autoThawRetries = 0
		f.lastAutoThawErr = nil
		f.mu.Unlock()
		return
	}
	f.lastAutoThawErr = err
	if f.autoThawRetries < maxAutoThawRetries {
		f.autoThawRetries++
		delay := autoThawRetryDelay << (f.autoThawRetries - 1)
		f.gen++
		nextGen := f.gen
		f.timer = time.AfterFunc(delay, func() { f.autoThaw(nextGen) })
	}
	f.mu.Unlock()
}
