package engine

import (
	"container/heap"
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

type snapshotEventItem struct {
	ev  api.WatchEvent
	seq uint64
}

// snapshotEventHeap is a min-heap ordered by watchEventLess so index 0 is
// always the oldest retained event, keeping memory bounded at maxSnapshotEvents
// while merging snapshots across arbitrarily many hosts.
type snapshotEventHeap []snapshotEventItem

func (h snapshotEventHeap) Len() int { return len(h) }

func (h snapshotEventHeap) Less(i, j int) bool {
	if watchEventLess(h[i].ev, h[j].ev) {
		return true
	}
	if watchEventLess(h[j].ev, h[i].ev) {
		return false
	}
	return h[i].seq < h[j].seq
}

func (h snapshotEventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *snapshotEventHeap) Push(x any) {
	*h = append(*h, x.(snapshotEventItem))
}

func (h *snapshotEventHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	*h = old[:n-1]
	return it
}

type boundedSnapshotCollector struct {
	limit int
	seq   uint64
	heap  snapshotEventHeap
}

func newBoundedSnapshotCollector(limit int) *boundedSnapshotCollector {
	return &boundedSnapshotCollector{limit: limit}
}

func (c *boundedSnapshotCollector) AddBatch(events []api.WatchEvent) {
	if c.limit <= 0 {
		return
	}
	for _, ev := range events {
		c.seq++
		item := snapshotEventItem{ev: ev, seq: c.seq}
		if len(c.heap) < c.limit {
			heap.Push(&c.heap, item)
			continue
		}
		if watchEventLess(c.heap[0].ev, ev) {
			c.heap[0] = item
			heap.Fix(&c.heap, 0)
		}
	}
}

func (c *boundedSnapshotCollector) Events() []api.WatchEvent {
	out := make([]api.WatchEvent, len(c.heap))
	for i, it := range c.heap {
		out[i] = it.ev
	}
	sortWatchEvents(out)
	return out
}

func (e *Engine) collectEventsSnapshot(ctx context.Context, hosts []client.Host, singleHost bool, args api.EventsWatchArgs, timeout time.Duration, onError func(host string, err error)) ([]api.WatchEvent, error) {
	if timeout <= 0 {
		timeout = defaultEventSnapshotTimeout
	}
	var mu sync.Mutex
	collector := newBoundedSnapshotCollector(maxSnapshotEvents)
	var firstErr error
	var hostErrs []hostEventErr
	answered := 0

	sem := make(chan struct{}, maxBareLookupConcurrency)
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h client.Host) {
			defer wg.Done()
			hostEvents, err := e.collectHostSnapshotBounded(ctx, sem, h, singleHost, args, timeout)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				hostErrs = append(hostErrs, hostEventErr{host: h.Name, err: err})
				return
			}
			answered++
			collector.AddBatch(hostEvents)
		}(h)
	}
	wg.Wait()
	if answered == 0 && firstErr != nil {
		return nil, firstErr
	}
	reportSnapshotHostErrors(hostErrs, onError)
	return collector.Events(), nil
}

func (e *Engine) collectHostSnapshotBounded(ctx context.Context, sem chan struct{}, h client.Host, singleHost bool, args api.EventsWatchArgs, timeout time.Duration) ([]api.WatchEvent, error) {
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	watchCtx := hctx
	if !singleHost {
		watchCtx = client.WithoutWake(hctx)
	}
	var hostEvents []api.WatchEvent
	err := e.watchHost(watchCtx, h, args, func(ev api.WatchEvent) error {
		if len(hostEvents) >= maxSnapshotEvents {
			cancel()
			return snapshotCapReachedError{}
		}
		hostEvents = append(hostEvents, ev)
		return nil
	})
	var capErr snapshotCapReachedError
	if errors.As(err, &capErr) {
		return hostEvents, nil
	}
	return hostEvents, err
}

func reportSnapshotHostErrors(hostErrs []hostEventErr, onError func(host string, err error)) {
	if onError == nil || len(hostErrs) == 0 {
		return
	}
	sort.SliceStable(hostErrs, func(i, j int) bool { return hostErrs[i].host < hostErrs[j].host })
	for _, he := range hostErrs {
		onError(he.host, he.err)
	}
}

func watchEventLess(a, b api.WatchEvent) bool {
	if !a.Time.Equal(b.Time) {
		return a.Time.Before(b.Time)
	}
	if a.Host != b.Host {
		return a.Host < b.Host
	}
	if a.Session != b.Session {
		return a.Session < b.Session
	}
	return a.Event < b.Event
}

func sortWatchEvents(evs []api.WatchEvent) {
	sort.SliceStable(evs, func(i, j int) bool {
		return watchEventLess(evs[i], evs[j])
	})
}
