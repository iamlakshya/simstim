package host

import (
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/ring"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestRecordPulledRoutesThroughLiveUnwalledHolder(t *testing.T) {
	outsideSessionForTest(t)
	root := testhome.TempDir(t, "rpul")
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	const id = "pullown2"
	m := &Manifest{
		Schema: 1, ID: id, Name: "unwalled-live",
		CreatedAt: time.Now().UTC(),
		Agent:     AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Status:    Status{State: StateWorking, Since: time.Now().UTC()},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	h := &Holder{
		id:       id,
		m:        m,
		log:      slog.New(slog.DiscardHandler),
		ring:     ring.New(4096),
		clients:  map[*hclient]struct{}{},
		exitedCh: make(chan struct{}),
		readDone: make(chan struct{}),
		life:     holderLifecycle{stopCh: make(chan stopReq, 1), doneCh: make(chan struct{})},
	}
	if err := h.listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { h.closeSockets() })
	go h.acceptLoop(h.ln, false)
	go h.acceptLoop(h.hookLn, true)

	const commit = "0123456789abcdef0123456789abcdef01234567"
	if err := RecordPulled(api.PulledArgs{ID: id, Commits: []string{commit}}); err != nil {
		t.Fatalf("RecordPulled: %v", err)
	}
	// A subsequent save from the live holder must preserve the recorded pull.
	if err := h.save(nil, false); err != nil {
		t.Fatalf("holder save: %v", err)
	}
	after, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Pulled) != 1 || after.Pulled[0] != commit {
		t.Fatalf("manifest Pulled after holder save = %v, want [%s]", after.Pulled, commit)
	}
}

func TestRecordPulledUnlocksBeforeHolderRequestOnLiveTransition(t *testing.T) {
	outsideSessionForTest(t)
	root := testhome.TempDir(t, "rptr")
	t.Setenv("HOME", root)
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_RUNTIME_DIR", testhome.TempDir(t, "rt"))

	const id = "pultrn23"
	m := &Manifest{
		Schema: 1, ID: id, Name: "transition-live",
		CreatedAt: time.Now().UTC(),
		Agent:     AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Status:    Status{State: StateStopped, Since: time.Now().UTC()},
	}
	if err := paths.EnsurePrivateDir(paths.SessionDir(id)); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}

	// Hold op.lock while the holder socket is not listening yet so RecordPulled
	// passes its initial alive check and blocks on lockSessionWait.
	unlock, err := lockSession(id)
	if err != nil {
		t.Fatalf("lockSession: %v", err)
	}

	const commit = "fedcba9876543210fedcba9876543210fedcba98"
	errCh := make(chan error, 1)
	go func() {
		errCh <- RecordPulled(api.PulledArgs{ID: id, Commits: []string{commit}})
	}()

	// Wait briefly so RecordPulled is waiting on op.lock, then bring the
	// unwalled holder online before releasing op.lock.
	time.Sleep(30 * time.Millisecond)
	h := &Holder{
		id:       id,
		m:        m,
		log:      slog.New(slog.DiscardHandler),
		ring:     ring.New(4096),
		clients:  map[*hclient]struct{}{},
		exitedCh: make(chan struct{}),
		readDone: make(chan struct{}),
		life:     holderLifecycle{stopCh: make(chan stopReq, 1), doneCh: make(chan struct{})},
	}
	if err := h.listen(); err != nil {
		unlock()
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { h.closeSockets() })
	go h.acceptLoop(h.ln, false)
	go h.acceptLoop(h.hookLn, true)

	unlock()

	select {
	case rerr := <-errCh:
		if rerr != nil {
			t.Fatalf("RecordPulled across live transition failed: %v", rerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RecordPulled deadlocked on op.lock after holder came online")
	}

	after, err := LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Pulled) != 1 || after.Pulled[0] != commit {
		t.Fatalf("manifest Pulled = %v, want [%s]", after.Pulled, commit)
	}
}
