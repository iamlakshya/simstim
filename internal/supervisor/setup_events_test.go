package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/guest"
	"github.com/iamlakshya/simstim/internal/host"
	"github.com/iamlakshya/simstim/internal/link"
	"github.com/iamlakshya/simstim/internal/paths"
	"github.com/iamlakshya/simstim/internal/proto"
	"github.com/iamlakshya/simstim/internal/redact"
	"github.com/iamlakshya/simstim/internal/testhome"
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

	var fx eventSideEffects
	s.mu.Lock()
	s.applyGuestSetupOutput(sess, guest.Event{
		Type:  "setup_output",
		Lines: []string{"installing deps", "done with setup"},
	}, now, &fx)
	s.applyGuestSetup(sess, guest.Event{
		Type:     "setup",
		ExitCode: 0,
		Detail:   "/work/app/setup",
		Reason:   "setup",
	}, &fx)
	// After setup completes, a forged setup_output event must be ignored.
	s.applyGuestSetupOutput(sess, guest.Event{
		Type:  "setup_output",
		Lines: []string{"FORGED_AGENT_OUTPUT"},
	}, now.Add(time.Second), &fx)
	s.enqueueEventSideEffectsLocked(&fx)
	s.mu.Unlock()
	s.drainEventSideEffects()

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
		pending:  map[uint64]ctlPending{},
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

func TestSupervisorRedactsSetupOutputAndHandleRedact(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("XDG_DATA_HOME", tmp)
	t.Setenv("XDG_RUNTIME_DIR", tmp)

	id := "suo56789"
	const exposedVal = "dummy-secret-4242"
	const escapedVal = `Tok+1/2=A&b<"C"`
	ghp := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	ant := "sk-ant-" + "api03-" + strings.Repeat("Ab12_cd34-", 8) + "Ab12_cd34X"

	m := &host.Manifest{Schema: 1, ID: id, Name: "sec-sup", Agent: host.AgentInfo{Kind: "shell"}}
	sess := &sandboxSession{id: id, m: m, setupPending: true}
	s := &Supervisor{
		id:       id,
		m:        m,
		sessions: map[string]*sandboxSession{id: sess},
	}
	s.rememberSecretMap(map[string]api.Secret{
		"LOGCHK_DUMMY": exposedVal,
		"ESCAPED":      escapedVal,
	})
	defer s.clearSecretRules()

	jsonEsc, _ := json.Marshal(escapedVal)
	urlEsc := url.QueryEscape(escapedVal)
	now := time.Date(2026, 11, 29, 17, 30, 0, 0, time.UTC)

	var fx eventSideEffects
	s.mu.Lock()
	s.applyGuestSetupOutput(sess, guest.Event{
		Type:    "setup_output",
		Session: id,
		Lines: []string{
			"env value: " + exposedVal,
			"json=" + string(jsonEsc) + " url=" + urlEsc,
			"token " + ghp,
			"key " + ant,
		},
	}, now, &fx)
	s.enqueueEventSideEffectsLocked(&fx)
	s.mu.Unlock()
	s.drainEventSideEffects()
	sess.closeSetupLog()

	rawLog, err := os.ReadFile(paths.SetupLog(id))
	if err != nil {
		t.Fatalf("read setup.log: %v", err)
	}
	logText := string(rawLog)
	for _, leak := range []string{exposedVal, escapedVal, urlEsc, ghp, ant} {
		if strings.Contains(logText, leak) {
			t.Errorf("supervisor setup.log leaked %q:\n%s", leak, logText)
		}
	}
	for _, want := range []string{
		redact.Placeholder,
		redact.PlaceholderForPattern("github-pat"),
		redact.PlaceholderForPattern("anthropic-api-key"),
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("supervisor setup.log missing %q:\n%s", want, logText)
		}
	}

	// Verify the fullPeer-only "redact" socket handler redacts lines without
	// returning any raw secret value.
	var respBuf bytes.Buffer
	argsBytes, _ := json.Marshal(host.RedactRequest{
		Lines: []string{
			"msg with " + exposedVal + " and " + urlEsc,
			"tok " + ghp + " " + ant,
		},
	})
	s.handleRedact(proto.NewWriter(&respBuf), proto.Request{ID: 7, Op: "redact", Args: argsBytes})
	f, err := proto.Read(bufio.NewReader(&respBuf))
	if err != nil {
		t.Fatalf("read redact response: %v", err)
	}
	var resp proto.Response
	if err := json.Unmarshal(f.Payload, &resp); err != nil || !resp.OK {
		t.Fatalf("handleRedact response = %+v err=%v", resp, err)
	}
	var rep host.RedactReply
	if err := json.Unmarshal(resp.Result, &rep); err != nil || len(rep.Lines) != 2 {
		t.Fatalf("handleRedact decoded = %+v err=%v", rep, err)
	}
	joined := strings.Join(rep.Lines, "\n")
	for _, leak := range []string{exposedVal, escapedVal, urlEsc, ghp, ant} {
		if strings.Contains(joined, leak) {
			t.Errorf("handleRedact leaked %q:\n%s", leak, joined)
		}
	}
	for _, want := range []string{
		redact.Placeholder,
		redact.PlaceholderForPattern("github-pat"),
		redact.PlaceholderForPattern("anthropic-api-key"),
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("handleRedact missing %q:\n%s", want, joined)
		}
	}
}

// TestSetupEventsWriteAndCloseOutsideSupervisorMutex verifies Agy #10:
// setup.log creation/write/close and watch events run after s.mu is released
// while preserving line redaction, ordering, and post-close immunity.
func TestSetupEventsWriteAndCloseOutsideSupervisorMutex(t *testing.T) {
	home := testhome.TempDir(t, "sio-")
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	const id = "sioa2345"
	m := &host.Manifest{Schema: 1, ID: id, Name: "setup-io", Agent: host.AgentInfo{Kind: "claude"}}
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
	sup.rememberSecretValues("sk-supersecret-token-value-12345")

	// Hold sess.setupLogMu so writeSetupLog blocks on it, then verify sup.mu is
	// immediately acquirable while the setup_output write is waiting on I/O.
	sess.setupLogMu.Lock()
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		sup.applyGuestEvent(guest.Event{
			Type:    "setup_output",
			Session: id,
			Lines:   []string{"hello sk-supersecret-token-value-12345 world"},
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		sup.mu.Lock()
		lines := sess.setupLogLines
		sup.mu.Unlock()
		if lines == 1 {
			break
		}
		if time.Now().After(deadline) {
			sess.setupLogMu.Unlock()
			t.Fatal("sup.mu stayed blocked or setupLogLines did not advance while setupLogMu was held")
		}
		time.Sleep(5 * time.Millisecond)
	}
	sess.setupLogMu.Unlock()
	select {
	case <-evDone:
	case <-time.After(2 * time.Second):
		t.Fatal("applyGuestEvent(setup_output) did not finish after releasing setupLogMu")
	}
	sup.applyGuestEvent(guest.Event{
		Type:     "setup",
		Session:  id,
		ExitCode: 0,
		Reason:   "setup",
		Detail:   "setup.sh",
	})
	// Subsequent setup_output after setup finishes must be ignored.
	sup.applyGuestEvent(guest.Event{
		Type:    "setup_output",
		Session: id,
		Lines:   []string{"must-not-appear"},
	})

	data, err := os.ReadFile(paths.SetupLog(id))
	if err != nil {
		t.Fatalf("read setup.log: %v", err)
	}
	text := string(data)
	if strings.Contains(text, "sk-supersecret-token-value-12345") {
		t.Fatalf("setup.log leaked raw secret:\n%s", text)
	}
	if !strings.Contains(text, "hello ") || strings.Contains(text, "must-not-appear") {
		t.Fatalf("unexpected setup.log contents:\n%s", text)
	}
}
