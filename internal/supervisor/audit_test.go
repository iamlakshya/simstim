package supervisor

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/testhome"
)

func TestAuditLogSurfacesWriteFailures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	aud, err := openAuditLog(path)
	if err != nil {
		t.Fatalf("openAuditLog: %v", err)
	}
	defer aud.Close()

	// Healthy write succeeds with zero errors.
	if err := aud.RecordErr(AuditEntry{Event: "start", Session: "s1"}); err != nil {
		t.Fatalf("healthy RecordErr: %v", err)
	}
	if aud.WriteErrors() != 0 || aud.LastErr() != nil {
		t.Fatalf("expected 0 errors after healthy write, got count=%d err=%v", aud.WriteErrors(), aud.LastErr())
	}

	var gotEvent string
	var gotCount int
	var gotErr error
	aud.SetErrorHandler(func(event string, failures int, err error) {
		gotEvent, gotCount, gotErr = event, failures, err
	})

	// Force a real write failure by closing the underlying file descriptor.
	aud.mu.Lock()
	_ = aud.f.Close()
	aud.mu.Unlock()

	if err := aud.RecordErr(AuditEntry{Event: "policy_allow", Session: "s1"}); err == nil {
		t.Fatal("RecordErr succeeded on closed fd, want write error")
	}
	if gotEvent != "policy_allow" || gotCount != 1 || gotErr == nil {
		t.Fatalf("error handler got (%q, %d, %v), want (policy_allow, 1, non-nil)", gotEvent, gotCount, gotErr)
	}
	if aud.WriteErrors() != 1 || aud.LastErr() == nil {
		t.Fatalf("WriteErrors=%d LastErr=%v, want 1 and non-nil", aud.WriteErrors(), aud.LastErr())
	}

	// Second failure increments count; pending alert fires once.
	aud.Record(AuditEntry{Event: "exec", Session: "s1"})
	if gotEvent != "exec" || gotCount != 2 || aud.WriteErrors() != 2 {
		t.Fatalf("second failure got (%q, %d, total=%d), want (exec, 2, 2)", gotEvent, gotCount, aud.WriteErrors())
	}
	alertErr, ok := aud.TakePendingAlert()
	if !ok || alertErr == nil {
		t.Fatalf("TakePendingAlert = (%v, %v), want (non-nil, true)", alertErr, ok)
	}
	if alertErr2, ok2 := aud.TakePendingAlert(); ok2 || alertErr2 != nil {
		t.Fatalf("second TakePendingAlert = (%v, %v), want (nil, false)", alertErr2, ok2)
	}
}

func TestSupervisorAuditFailureLogsAndEmitsWatchEventWithoutDeadlock(t *testing.T) {
	home := testhome.TempDir(t, "audit-err")
	t.Setenv("HOME", home)
	t.Setenv("XDG_RUNTIME_DIR", home)

	aud, err := openAuditLog(filepath.Join(home, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()
	aud.mu.Lock()
	_ = aud.f.Close()
	aud.mu.Unlock()

	var logBuf bytes.Buffer
	s := &Supervisor{
		id:     "abcd9876",
		opt:    testSupervisorOptions(Options{HeartbeatTimeout: time.Hour, DiskCheckInterval: time.Hour}),
		log:    slog.New(slog.NewTextHandler(&logBuf, nil)),
		audit:  aud,
		m:      &host.Manifest{ID: "abcd9876", Name: "audit-sess", Agent: host.AgentInfo{Kind: "shell"}, Status: host.Status{State: host.StateWorking}},
		lastHB: time.Now(),
	}
	s.audit.SetErrorHandler(s.handleAuditError)

	// Calling Record while holding s.mu must not deadlock handleAuditError.
	s.mu.Lock()
	s.audit.Record(AuditEntry{Event: "link_silent", Session: s.id})
	s.mu.Unlock()

	if !strings.Contains(logBuf.String(), "audit log write failed") {
		t.Fatalf("supervisor log missing audit failure warning:\n%s", logBuf.String())
	}

	// Next supervisor tick drains the pending alert and records a watch event.
	s.step()
	raw, err := os.ReadFile(paths.EventsLog())
	if err != nil {
		t.Fatalf("read watch events log: %v", err)
	}
	if !strings.Contains(string(raw), api.EventSandboxError) || !strings.Contains(string(raw), "audit log write failed") {
		t.Fatalf("watch events log missing audit failure:\n%s", string(raw))
	}
}
