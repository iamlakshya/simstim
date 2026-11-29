package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
)

func TestApplyGuestSetupOutputWritesSetupLogAndRejectsPostSetupForge(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	id := "suo01234"
	now := time.Date(2026, 11, 29, 11, 30, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()

	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "setup-demo",
		Agent:  host.AgentInfo{Kind: "shell"},
	}
	sess := &sandboxSession{id: id, m: m, setupPending: true}
	s := &Supervisor{
		id:       id,
		m:        m,
		log:      host.NewSessionLogger(&logBuf),
		audit:    aud,
		sessions: map[string]*sandboxSession{id: sess},
	}
	defer s.closeAllSetupLogs()

	s.mu.Lock()
	s.applyGuestSetupOutput(sess, guest.Event{
		Type:  "setup_output",
		Lines: []string{"installing deps", "done with setup"},
	}, now)
	s.applyGuestSetup(sess, guest.Event{
		Type:     "setup",
		ExitCode: 0,
		Detail:   "/work/app/setup",
		Reason:   "setup",
	})
	// After setup completes, a forged setup_output event must be ignored.
	s.applyGuestSetupOutput(sess, guest.Event{
		Type:  "setup_output",
		Lines: []string{"FORGED_AGENT_OUTPUT"},
	}, now.Add(time.Second))
	s.mu.Unlock()

	raw, err := os.ReadFile(paths.SetupLog(id))
	if err != nil {
		t.Fatalf("read setup.log: %v", err)
	}
	text := string(raw)
	for _, want := range []string{"2026-11-29T11:30:00Z installing deps", "2026-11-29T11:30:00Z done with setup"} {
		if !strings.Contains(text, want) {
			t.Errorf("setup.log missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "FORGED_AGENT_OUTPUT") {
		t.Errorf("setup.log accepted post-setup forged line:\n%s", text)
	}
	if !strings.Contains(logBuf.String(), "setup finished") {
		t.Errorf("supervisor log missing setup finished:\n%s", logBuf.String())
	}
}

func TestCtlReadLoopSetupBurstDoesNotDropSetupOrEnded(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	id := "sub01234"
	var logBuf bytes.Buffer
	aud, err := openAuditLog(paths.AuditLog(id))
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()

	m := &host.Manifest{
		Schema: 1,
		ID:     id,
		Name:   "burst-demo",
		Agent:  host.AgentInfo{Kind: "shell"},
		Status: host.Status{State: host.StateWorking, Since: time.Now().UTC()},
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	sess := &sandboxSession{id: id, m: m, setupPending: true}

	c1, c2 := net.Pipe()
	supLink := link.New(c1, link.Supervisor, link.Options{})
	defer supLink.Close()
	guestLink := link.New(c2, link.Guest, link.Options{})
	defer guestLink.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	guestCtlCh := make(chan *link.Stream, 1)
	go func() {
		st, _ := guestLink.Accept(ctx)
		guestCtlCh <- st
	}()
	supCtl, err := supLink.Open(ctx, link.KindCtl, nil)
	if err != nil {
		t.Fatalf("supLink.Open: %v", err)
	}
	guestCtl := <-guestCtlCh
	if guestCtl == nil {
		t.Fatal("guestLink.Accept returned nil")
	}

	s := &Supervisor{
		id:       id,
		m:        m,
		log:      host.NewSessionLogger(&logBuf),
		audit:    aud,
		link:     supLink,
		ctl:      supCtl,
		limiter:  newEventLimiter(10),
		pending:  map[uint64]chan proto.Response{},
		sessions: map[string]*sandboxSession{id: sess},
		ctlDone:  make(chan struct{}),
	}
	defer s.closeAllSetupLogs()

	s.wg.Add(1)
	go s.ctlReadLoop()

	w := proto.NewWriter(guestCtl)
	// First verify dense UTF-8 + <>&" line batch parses cleanly through ParseEvent.
	dense := strings.Repeat("─<>&\"\\", 80)
	denseRaw, err := json.Marshal(guest.Event{
		Type:    "setup_output",
		Session: id,
		Lines:   []string{dense, dense, dense},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEvent(denseRaw); err != nil {
		t.Fatalf("ParseEvent rejected dense UTF-8 setup_output (%d bytes): %v", len(denseRaw), err)
	}

	// Burst 35 setup_output events (> MaxCtlEventsPerSec=20 burst, >1000 total lines)
	// immediately followed by setup completion, ended, and a post-setup forged line.
	for i := range 35 {
		lines := make([]string, 32)
		for j := range lines {
			lines[j] = "burst line"
		}
		if i == 0 {
			lines[0] = "FIRST_BURST_LINE"
		}
		if err := w.WriteJSON(proto.TEvent, guest.Event{
			Type:    "setup_output",
			Session: id,
			Lines:   lines,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.WriteJSON(proto.TEvent, guest.Event{
		Type:     "setup",
		Session:  id,
		ExitCode: 0,
		Detail:   "/work/app/setup",
		Reason:   "setup",
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteJSON(proto.TEvent, guest.Event{
		Type:     "ended",
		Session:  id,
		ExitCode: 0,
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteJSON(proto.TEvent, guest.Event{
		Type:    "setup_output",
		Session: id,
		Lines:   []string{"POST_SETUP_FORGED_LINE"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = guestCtl.Close()
	s.wg.Wait()

	s.mu.Lock()
	pendingAfter := sess.setupPending
	stateAfter := m.Status.State
	s.mu.Unlock()
	if pendingAfter {
		t.Fatal("sess.setupPending remained true after setup burst + setup completion")
	}
	if stateAfter != host.StateExited {
		t.Fatalf("m.Status.State = %q, want %q (ended event was dropped by burst)", stateAfter, host.StateExited)
	}
	if !strings.Contains(logBuf.String(), "setup finished") {
		t.Errorf("supervisor log missing setup finished:\n%s", logBuf.String())
	}
	evs, err := host.ReadWatchEvents(id, 50)
	if err != nil {
		t.Fatal(err)
	}
	sawSetupDone, sawEnded := false, false
	for _, ev := range evs {
		if ev.Event == api.EventSetupDone {
			sawSetupDone = true
		}
		if ev.Event == api.EventEnded {
			sawEnded = true
		}
	}
	if !sawSetupDone || !sawEnded {
		t.Fatalf("watch events missing setup_done=%v or ended=%v: %+v", sawSetupDone, sawEnded, evs)
	}
	setupBytes, err := os.ReadFile(paths.SetupLog(id))
	if err != nil {
		t.Fatalf("read setup.log: %v", err)
	}
	text := string(setupBytes)
	if !strings.Contains(text, "FIRST_BURST_LINE") || !strings.Contains(text, "[setup output truncated]") {
		t.Errorf("setup.log missing burst content or truncation marker:\n%s", text[:min(len(text), 400)])
	}
	if strings.Contains(text, "POST_SETUP_FORGED_LINE") {
		t.Errorf("setup.log accepted post-setup forged line after burst")
	}
}
