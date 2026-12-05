package supervisor

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestEventSideEffectsPreserveFIFOWhenSecondCallerDrainsFirst(t *testing.T) {
	home := testhome.TempDir(t, "fxo-")
	runDir := filepath.Join(home, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", runDir)

	const id = "fxo12345"
	m := &host.Manifest{Schema: 1, ID: id, Name: "fifo-setup", Agent: host.AgentInfo{Kind: "shell"}}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	sess := &sandboxSession{id: id, m: m, setupPending: true}
	sup := &Supervisor{
		id:       id,
		log:      slog.New(slog.DiscardHandler),
		audit:    aud,
		m:        m,
		sessions: map[string]*sandboxSession{id: sess},
	}

	nowUTC := time.Now().UTC()

	// Caller 1 (e.g. commitSpawnedChild replay) applies setup_output and enqueues under s.mu,
	// then pauses before calling drainEventSideEffects.
	var fxReplay eventSideEffects
	sup.mu.Lock()
	sup.applyGuestSetupOutput(sess, guest.Event{
		Type:    "setup_output",
		Session: id,
		Lines:   []string{"replayed-line-1"},
	}, nowUTC, &fxReplay)
	sup.enqueueEventSideEffectsLocked(&fxReplay)
	sup.mu.Unlock()

	// Caller 2 (e.g. ctlReadLoop) applies live setup completion, enqueues, and drains FIRST.
	var fxLive eventSideEffects
	sup.mu.Lock()
	sup.applyGuestSetup(sess, guest.Event{
		Type:     "setup",
		Session:  id,
		ExitCode: 0,
		Detail:   "setup.sh",
		Reason:   "setup",
	}, &fxLive)
	sup.enqueueEventSideEffectsLocked(&fxLive)
	sup.mu.Unlock()

	// Caller 2 wins the race to drainEventSideEffects ahead of Caller 1.
	sup.drainEventSideEffects()
	// Caller 1 drains afterward.
	sup.drainEventSideEffects()

	raw, err := os.ReadFile(paths.SetupLog(id))
	if err != nil {
		t.Fatalf("read setup.log: %v", err)
	}
	if !strings.Contains(string(raw), "replayed-line-1") {
		t.Fatalf("setup.log missing replayed output:\n%s", raw)
	}
	sess.setupLogMu.Lock()
	closed := sess.setupLogClosed
	sess.setupLogMu.Unlock()
	if !closed {
		t.Fatal("expected setup log to be closed after setup completion")
	}
}

type failingSetupWriter struct {
	closed atomic.Bool
}

func (*failingSetupWriter) Write([]byte) (int, error) {
	return 0, errors.New("disk full")
}

func (f *failingSetupWriter) Close() error {
	f.closed.Store(true)
	return nil
}

func TestWriteSetupLogLogsErrorAndMarksIncomplete(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	fw := &failingSetupWriter{}
	sess := &sandboxSession{
		id:           "slf12345",
		setupPending: true,
		setupLog:     fw,
	}
	sup := &Supervisor{
		id:  "slf12345",
		log: logger,
	}

	sup.writeSetupLog(sess, []byte("2026-01-01T00:00:00Z line\n"))

	if !fw.closed.Load() {
		t.Fatal("expected broken setupLog writer to be closed after write error")
	}
	sup.mu.Lock()
	truncated := sess.setupLogTruncated
	sup.mu.Unlock()
	if !truncated {
		t.Fatal("expected sess.setupLogTruncated=true after write error")
	}
	if !strings.Contains(logBuf.String(), "setup log write failed") || !strings.Contains(logBuf.String(), "disk full") {
		t.Fatalf("expected warning naming write error, got: %s", logBuf.String())
	}
}
