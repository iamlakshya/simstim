package host

import (
	"sync"
	"time"
)

// forkReservationRefresher periodically refreshes UpdatedAt on still-unstarted
// admitted StateStarting child manifests under place.lock while copying and
// earlier child startups run, so long copies never let startingReservationWindow
// expire before later children start.
type forkReservationRefresher struct {
	mu       sync.Mutex
	active   map[string]struct{}
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func startForkReservationRefresher(admitted []plannedForkChild) *forkReservationRefresher {
	interval := forkReservationRefreshInterval
	if interval <= 0 || len(admitted) == 0 {
		return nil
	}
	active := make(map[string]struct{}, len(admitted))
	for _, p := range admitted {
		active[p.manifest.ID] = struct{}{}
	}
	r := &forkReservationRefresher{
		active: active,
		stopCh: make(chan struct{}),
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-r.stopCh:
				return
			case <-t.C:
				r.refresh()
			}
		}
	}()
	return r
}

func (r *forkReservationRefresher) refresh() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.active) == 0 {
		return
	}
	ids := make([]string, 0, len(r.active))
	for cid := range r.active {
		ids = append(ids, cid)
	}
	refreshForkChildReservations(ids)
}

// retire removes cid from future refresh ticks after waiting for any in-flight
// tick to finish, so starting or cleaning up cid never races with m.Save().
func (r *forkReservationRefresher) retire(cid string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.active, cid)
	r.mu.Unlock()
}

// stop stops the refresher goroutine and waits for any in-flight tick to exit.
func (r *forkReservationRefresher) stop() {
	if r == nil {
		return
	}
	r.stopOnce.Do(func() {
		close(r.stopCh)
	})
	r.wg.Wait()
}

func refreshForkChildReservations(childIDs []string) {
	unlock, err := lockPlace()
	if err != nil {
		return
	}
	defer unlock()
	for _, cid := range childIDs {
		m, err := LoadManifest(cid)
		if err != nil || m == nil || m.Status.State != StateStarting {
			continue
		}
		_ = m.Save()
	}
}
