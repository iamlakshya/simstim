package supervisor

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/testhome"
)

type wedgedStopSandbox struct {
	stopErr      error
	stopCalls    atomic.Int32
	killCalls    atomic.Int32
	destroyCalls atomic.Int32
	done         chan struct{}
}

func (*wedgedStopSandbox) Start(context.Context) (net.Conn, error) { return nil, nil }

func (w *wedgedStopSandbox) Stop(context.Context, time.Duration) error {
	w.stopCalls.Add(1)
	return w.stopErr
}

func (w *wedgedStopSandbox) Kill() error {
	w.killCalls.Add(1)
	return nil
}

func (w *wedgedStopSandbox) Wait() Exit {
	<-w.done
	return Exit{Code: 1}
}

func (w *wedgedStopSandbox) Destroy() error {
	w.destroyCalls.Add(1)
	return nil
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("ctl closed") }

func newMinimalStopSupervisor(t *testing.T, id string, sb Sandbox) *Supervisor {
	t.Helper()
	home := testhome.TempDir(t, "stp2-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	now := time.Now().UTC()
	m := &host.Manifest{
		Schema:    1,
		ID:        id,
		Name:      "stop-hardening",
		CreatedAt: now,
		Agent:     host.AgentInfo{Kind: "shell", Argv: []string{"/bin/sh"}},
		Cwd:       home,
		Status:    host.Status{State: host.StateWorking, Since: now},
		Wall:      &host.WallRecord{Level: "microvm", Driver: "chv", MemoryKept: true},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	supConn, guestConn := net.Pipe()
	supLink := link.New(supConn, link.Supervisor, link.Options{})
	t.Cleanup(func() {
		_ = supLink.Close()
		_ = guestConn.Close()
	})

	acceptDone := make(chan struct{})
	close(acceptDone)
	return &Supervisor{
		id:                 id,
		opt:                Options{StopGrace: 40 * time.Millisecond}.withDefaults(),
		sbExitWaitOverride: 40 * time.Millisecond,
		log:                slog.New(slog.DiscardHandler),
		audit:              aud,
		sb:                 sb,
		link:               supLink,
		ctlW:               proto.NewWriter(errWriter{}),
		m:                  m,
		sessions:           map[string]*sandboxSession{id: {id: id, m: m}},
		pending:            map[uint64]ctlPending{},
		conns:              map[net.Conn]struct{}{},
		portGrants:         map[int]*portGrant{},
		doneCh:             make(chan struct{}),
		ctlDone:            make(chan struct{}),
		acceptDone:         acceptDone,
	}
}

func TestShutdownBoundsExitWaitAndContinuesTeardownWhenStopFails(t *testing.T) {
	for _, linkClose := range []bool{false, true} {
		name := "finishStopReq"
		id := "wdg12345"
		if linkClose {
			name = "finishLinkClosed"
			id = "wdg22345"
		}
		t.Run(name, func(t *testing.T) {
			sb := &wedgedStopSandbox{
				stopErr: errors.New("launcher kill failed"),
				done:    make(chan struct{}),
			}
			t.Cleanup(func() { close(sb.done) })
			sup := newMinimalStopSupervisor(t, id, sb)
			sbExit := make(chan Exit, 1)

			errCh := make(chan error, 1)
			go func() {
				if linkClose {
					errCh <- sup.finishLinkClosed(sbExit)
				} else {
					errCh <- sup.finishStopReq(stopRequest{kind: stopKindStop, reason: "test"}, sbExit)
				}
			}()

			select {
			case err := <-errCh:
				if err == nil {
					t.Fatal("expected error when Stop fails and sandbox exit stays unconfirmed")
				}
				if !strings.Contains(err.Error(), "launcher kill failed") || !strings.Contains(err.Error(), "did not confirm exit") {
					t.Fatalf("err = %v, want both stop error and unconfirmed exit", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("%s hung waiting indefinitely on sbExit", name)
			}

			if sb.killCalls.Load() != 1 {
				t.Fatalf("killCalls = %d, want 1 escalation", sb.killCalls.Load())
			}
			if sb.destroyCalls.Load() != 0 {
				t.Fatalf("destroyCalls = %d, want 0 when exit is unconfirmed", sb.destroyCalls.Load())
			}
		})
	}
}

func TestSaveLastRemainsRetryableAndFinishStoppedTailPropagatesErrors(t *testing.T) {
	sb := &wedgedStopSandbox{done: make(chan struct{})}
	close(sb.done)
	const id = "sav12345"
	sup := newMinimalStopSupervisor(t, id, sb)

	// Block manifest writes by replacing manifest.json with a directory.
	mPath := paths.Manifest(id)
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(mPath, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := sup.save(true); err == nil {
		t.Fatal("first save(true) succeeded with directory blocker, want error")
	}

	// Remove blocker: retry must actually persist (s.closed was not prematurely set).
	if err := os.Remove(mPath); err != nil {
		t.Fatal(err)
	}
	sup.mu.Lock()
	sup.m.Status = host.Status{State: host.StateStopped, Since: time.Now().UTC(), Reason: "retried"}
	sup.mu.Unlock()
	if err := sup.save(true); err != nil {
		t.Fatalf("retried save(true) failed: %v", err)
	}
	got, err := host.LoadManifest(id)
	if err != nil {
		t.Fatalf("LoadManifest after retried save(true): %v", err)
	}
	if got.Status.State != host.StateStopped || got.Status.Reason != "retried" {
		t.Fatalf("reloaded status = %+v, want stopped/retried", got.Status)
	}

	// Now verify finishStoppedTail surfaces child save failure.
	const id2 = "sav22345"
	const childID = "chd22345"
	sup2 := newMinimalStopSupervisor(t, id2, sb)
	childM := &host.Manifest{Schema: 1, ID: childID, SandboxOf: id2, Name: "child", Agent: host.AgentInfo{Kind: "shell"}}
	if err := childM.Save(); err != nil {
		t.Fatal(err)
	}
	sup2.sessions[childID] = &sandboxSession{id: childID, m: childM}
	childPath := paths.Manifest(childID)
	if err := os.Remove(childPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(childPath, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(childPath) })

	err = sup2.finishStoppedTail(stopRequest{kind: stopKindStop, reason: "test"}, time.Now(), "stop", "stop", false)
	if err == nil || !strings.Contains(err.Error(), childID) {
		t.Fatalf("finishStoppedTail err = %v, want child save error naming %s", err, childID)
	}
}

func TestKeptStopEventReasonAndStoppedTailClearsStaleFields(t *testing.T) {
	if got := keptStopEventReason("kept session foo: 1 commit that you have not pulled"); got != "unpulled_commits" {
		t.Fatalf("keptStopEventReason(unpulled) = %q, want unpulled_commits", got)
	}
	if got := keptStopEventReason("kept session foo: could not destroy launcher slot (boom)"); got != "cleanup_failed" {
		t.Fatalf("keptStopEventReason(cleanup) = %q, want cleanup_failed", got)
	}

	sb := &wedgedStopSandbox{done: make(chan struct{})}
	close(sb.done)
	const id = "kpt12345"
	sup := newMinimalStopSupervisor(t, id, sb)
	until := time.Now().UTC().Add(time.Hour)
	sup.m.DebugUntil = &until
	sup.m.Run.RespawnCount = 3
	sup.m.Wall.MemoryKept = true

	err := sup.finishStoppedTail(
		stopRequest{kind: stopKindStop, reason: "kept session foo: could not destroy launcher slot (boom)", system: true},
		time.Now(),
		"stop",
		keptStopEventReason("kept session foo: could not destroy launcher slot (boom)"),
		false,
	)
	if err != nil {
		t.Fatalf("finishStoppedTail: %v", err)
	}
	reloaded, err := host.LoadManifest(id)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.DebugUntil != nil || reloaded.Run.RespawnCount != 0 || reloaded.Wall.MemoryKept {
		t.Fatalf("stale fields survived kept stop: DebugUntil=%v RespawnCount=%d MemoryKept=%v",
			reloaded.DebugUntil, reloaded.Run.RespawnCount, reloaded.Wall.MemoryKept)
	}
	aud, _ := os.ReadFile(paths.AuditLog(id))
	if !strings.Contains(string(aud), `"event":"stop"`) {
		t.Fatalf("audit log missing stop event:\n%s", aud)
	}
}
