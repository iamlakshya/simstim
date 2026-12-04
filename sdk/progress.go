package sdk

import (
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/iamlakshya/simstim/schema"
)

const (
	maxProgressWorkers          = 8
	maxReentrantProgressWorkers = defaultMaxPendingCalls
	maxCallProgressQueue        = 64
	maxGlobalProgQueue          = 256
)

func (pc *pendingCall) closeProgDoneLocked() {
	if pc.progDone != nil && !pc.progDoneClosed {
		pc.progDoneClosed = true
		close(pc.progDone)
	}
}

func (c *Client) enqueueCallProgress(pc *pendingCall, notif schema.APIProgressNotification) {
	if pc == nil || (pc.onProgress == nil && pc.onGlobalProg == nil) {
		return
	}
	c.progMu.Lock()
	c.enqueueCallProgressLocked(pc, notif)
	c.progMu.Unlock()
}

func (c *Client) enqueueCallProgressLocked(pc *pendingCall, notif schema.APIProgressNotification) {
	if c.progPoolClosed || pc.progClosed || pc.progCanceled {
		return
	}
	if pc.progDone == nil {
		pc.progDone = make(chan struct{})
	}
	capLimit := pc.progCap
	if capLimit <= 0 {
		capLimit = maxCallProgressQueue
	}
	if len(pc.progQueue) < capLimit {
		pc.progQueue = append(pc.progQueue, notif)
	}
	if !pc.progActive && !pc.progQueued {
		if pc.progReentrant && c.startReentrantProgressLocked(pc) {
			return
		}
		pc.progQueued = true
		c.progReady = append(c.progReady, pc)
		c.wakeProgressWorkerLocked()
	}
}

func (c *Client) enqueueGlobalProgress(notif schema.APIProgressNotification) {
	if c.onProgress == nil {
		return
	}
	c.progMu.Lock()
	if !c.progPoolClosed {
		if c.globalProg == nil {
			c.globalProg = &pendingCall{
				onGlobalProg: c.onProgress,
				progCap:      maxGlobalProgQueue,
			}
		}
		c.enqueueCallProgressLocked(c.globalProg, notif)
	}
	c.progMu.Unlock()
}

func (c *Client) wakeProgressWorkerLocked() {
	if c.progIdle > 0 {
		c.progCond.Signal()
		return
	}
	if c.progWorkers < maxProgressWorkers {
		c.progWorkers++
		c.progWG.Add(1)
		go c.progressWorker()
	}
}

func (c *Client) finishCallProgress(pc *pendingCall, promoteIfBusy bool) <-chan struct{} {
	if pc == nil {
		return nil
	}
	c.progMu.Lock()
	defer c.progMu.Unlock()
	pc.progClosed = true
	if !pc.progActive && len(pc.progQueue) == 0 {
		pc.closeProgDoneLocked()
		return pc.progDone
	}
	if promoteIfBusy && !pc.progActive && len(pc.progQueue) > 0 && c.progIdle == 0 && c.progWorkers >= maxProgressWorkers {
		c.startReentrantProgressLocked(pc)
	}
	return pc.progDone
}

func (c *Client) cancelCallProgress(pc *pendingCall) {
	if pc == nil {
		return
	}
	c.progMu.Lock()
	defer c.progMu.Unlock()
	pc.progClosed = true
	pc.progCanceled = true
	pc.progQueue = nil
	if pc.progQueued {
		if idx := slices.Index(c.progReady, pc); idx >= 0 {
			c.progReady = slices.Delete(c.progReady, idx, idx+1)
		}
		pc.progQueued = false
	}
	if !pc.progActive {
		pc.closeProgDoneLocked()
	}
}

func (c *Client) closeProgressPool() {
	c.progMu.Lock()
	if c.progPoolClosed {
		c.progMu.Unlock()
		return
	}
	c.progPoolClosed = true
	for _, pc := range c.progReady {
		pc.progClosed = true
		pc.progCanceled = true
		pc.progQueued = false
		pc.progQueue = nil
		if !pc.progActive {
			pc.closeProgDoneLocked()
		}
	}
	c.progReady = nil
	if c.globalProg != nil {
		c.globalProg.progClosed = true
		c.globalProg.progCanceled = true
		c.globalProg.progQueue = nil
		if !c.globalProg.progActive {
			c.globalProg.closeProgDoneLocked()
		}
	}
	hasWorkers := c.progWorkers > 0 || c.reentrantWorkers > 0
	c.progCond.Broadcast()
	c.progMu.Unlock()

	if hasWorkers {
		// Bounded wait ensures Client.Close joins finished workers while
		// never self-deadlocking if Close was invoked from inside OnProgress.
		waitGroupBounded(&c.progWG, 200*time.Millisecond)
	}
}

func (c *Client) progressWorker() {
	defer c.progWG.Done()
	for {
		pc, notif, ok := c.nextProgressItem()
		if !ok {
			return
		}
		c.invokeProgressCallbacks(pc, notif)
		c.completeProgressItem(pc)
	}
}

//go:noinline
func (c *Client) invokeProgressCallbacks(pc *pendingCall, notif schema.APIProgressNotification) {
	c.progActiveCallbacks.Add(1)
	defer c.progActiveCallbacks.Add(-1)
	if pc.onProgress != nil {
		pc.onProgress(notif)
	}
	if pc.onGlobalProg != nil {
		pc.onGlobalProg(notif)
	}
}

func inProgressCallback() bool {
	var pcs [64]uintptr
	for skip := 2; ; {
		n := runtime.Callers(skip, pcs[:])
		if n == 0 {
			return false
		}
		frames := runtime.CallersFrames(pcs[:n])
		for {
			f, more := frames.Next()
			if strings.HasSuffix(f.Function, ".(*Client).invokeProgressCallbacks") {
				return true
			}
			if !more {
				break
			}
		}
		if n < len(pcs) {
			return false
		}
		skip += n
	}
}

func popProgressNotification(pc *pendingCall) schema.APIProgressNotification {
	notif := pc.progQueue[0]
	copy(pc.progQueue, pc.progQueue[1:])
	pc.progQueue[len(pc.progQueue)-1] = schema.APIProgressNotification{}
	pc.progQueue = pc.progQueue[:len(pc.progQueue)-1]
	return notif
}

func (c *Client) startReentrantProgressLocked(pc *pendingCall) bool {
	if c.progPoolClosed || pc.progCanceled || pc.progActive || len(pc.progQueue) == 0 {
		return false
	}
	if c.reentrantWorkers >= maxReentrantProgressWorkers {
		return false
	}
	if pc.progQueued {
		if idx := slices.Index(c.progReady, pc); idx >= 0 {
			c.progReady = slices.Delete(c.progReady, idx, idx+1)
		}
		pc.progQueued = false
	}
	notif := popProgressNotification(pc)
	pc.progActive = true
	c.reentrantWorkers++
	c.progWG.Add(1)
	go c.runReentrantProgress(pc, notif)
	return true
}

func (c *Client) runReentrantProgress(pc *pendingCall, notif schema.APIProgressNotification) {
	defer c.progWG.Done()
	for {
		c.invokeProgressCallbacks(pc, notif)
		c.progMu.Lock()
		if c.progPoolClosed || pc.progCanceled {
			pc.progActive = false
			pc.progQueue = nil
			pc.closeProgDoneLocked()
			c.reentrantWorkers--
			c.progMu.Unlock()
			return
		}
		if len(pc.progQueue) > 0 {
			notif = popProgressNotification(pc)
			c.progMu.Unlock()
			continue
		}
		pc.progActive = false
		pc.progQueue = nil
		if pc.progClosed {
			pc.closeProgDoneLocked()
		}
		c.reentrantWorkers--
		c.progMu.Unlock()
		return
	}
}

func (c *Client) nextProgressItem() (*pendingCall, schema.APIProgressNotification, bool) {
	c.progMu.Lock()
	defer c.progMu.Unlock()
	for {
		if c.progPoolClosed {
			c.progWorkers--
			return nil, schema.APIProgressNotification{}, false
		}
		if len(c.progReady) > 0 {
			pc := c.progReady[0]
			copy(c.progReady, c.progReady[1:])
			c.progReady[len(c.progReady)-1] = nil
			c.progReady = c.progReady[:len(c.progReady)-1]
			pc.progQueued = false
			if pc.progCanceled || len(pc.progQueue) == 0 {
				pc.progQueue = nil
				if pc.progClosed || pc.progCanceled {
					pc.closeProgDoneLocked()
				}
				continue
			}
			notif := popProgressNotification(pc)
			pc.progActive = true
			return pc, notif, true
		}
		c.progIdle++
		c.progCond.Wait()
		c.progIdle--
	}
}

func (c *Client) completeProgressItem(pc *pendingCall) {
	c.progMu.Lock()
	defer c.progMu.Unlock()
	pc.progActive = false
	if c.progPoolClosed || pc.progCanceled {
		pc.progQueue = nil
		pc.closeProgDoneLocked()
		return
	}
	if len(pc.progQueue) > 0 {
		pc.progQueued = true
		c.progReady = append(c.progReady, pc)
		if c.progIdle > 0 {
			c.progCond.Signal()
		}
		return
	}
	pc.progQueue = nil
	if pc.progClosed {
		pc.closeProgDoneLocked()
	}
}
