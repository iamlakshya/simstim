package host

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestHost2HolderStopIdempotentAndJoinsTick(t *testing.T) {
	home := testhome.TempDir(t, "h2stop")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	oldTick := HolderTickInterval
	HolderTickInterval = 10 * time.Millisecond
	t.Cleanup(func() { HolderTickInterval = oldTick })

	h := newTestHolder(t, "stop2345")
	if err := h.m.Save(); err != nil {
		t.Fatal(err)
	}
	if err := h.listen(); err != nil {
		t.Fatal(err)
	}
	go h.acceptLoop(h.ln, false)
	go h.acceptLoop(h.hookLn, true)
	h.life.tickDone = make(chan struct{})
	go h.tick()

	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			h.stop("stopped in test", n%2 == 1)
		}(i)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent h.stop calls did not complete")
	}
	select {
	case <-h.life.tickDone:
	default:
		t.Fatal("tick goroutine was not joined by stop")
	}
	loaded, err := LoadManifest(h.id)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if loaded.Status.Reason != "stopped in test" {
		t.Fatalf("saved reason = %q, want %q", loaded.Status.Reason, "stopped in test")
	}
}

func TestHost2HolderStepAndSetupDoNotHoldMuDuringEventsLock(t *testing.T) {
	home := testhome.TempDir(t, "h2evlock")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	if err := paths.EnsurePrivateDir(filepath.Dir(paths.EventsLock())); err != nil {
		t.Fatal(err)
	}
	lf, err := os.OpenFile(paths.EventsLock(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX); err != nil {
		t.Fatalf("flock EventsLock: %v", err)
	}
	unlocked := false
	defer func() {
		if !unlocked {
			_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
		}
	}()

	h := newTestHolder(t, "lock2345")
	h.m.Status = Status{State: StateWorking, Since: time.Now().UTC()}
	h.hookSeen = true
	h.hookBusy = false // causes step() -> updateStatus() to transition working -> idle

	stepDone := make(chan struct{})
	go func() {
		defer close(stepDone)
		h.step()
	}()

	// Wait briefly so step() reaches RecordWatchEvent (blocked on EventsLock).
	time.Sleep(40 * time.Millisecond)

	// h.mu must NOT be held while RecordWatchEvent waits on EventsLock.
	muOK := make(chan string, 1)
	go func() {
		h.mu.Lock()
		st := h.m.Status.State
		h.mu.Unlock()
		muOK <- st
	}()
	select {
	case st := <-muOK:
		if st == "" {
			t.Fatal("unexpected empty holder status")
		}
	case <-time.After(time.Second):
		t.Fatal("h.mu remained locked while RecordWatchEvent waited on EventsLock")
	}

	_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
	unlocked = true
	select {
	case <-stepDone:
	case <-time.After(3 * time.Second):
		t.Fatal("step() did not finish after releasing EventsLock")
	}

	evs, err := ReadWatchEvents(h.id, 10)
	if err != nil {
		t.Fatalf("ReadWatchEvents: %v", err)
	}
	if len(evs) == 0 || evs[0].Event != api.EventStateChanged {
		t.Fatalf("watch events = %+v, want state_changed", evs)
	}
}
