package host

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iamlakshya/simstim/internal/proto"
)

func TestGuestEventsPreserveCriticalLifecycleAndMarkBroken(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()

	// Fill OS pipe buffer so writeGuestEventsLoop stalls on its first write.
	chunk := make([]byte, 4096)
	for range 256 {
		_ = pw.SetWriteDeadline(time.Now().Add(5 * time.Millisecond))
		if _, werr := pw.Write(chunk); werr != nil {
			break
		}
	}
	_ = pw.SetWriteDeadline(time.Time{})

	g := &guestConfig{events: pw}
	h := &Holder{
		id:    "gevcrit1",
		m:     &Manifest{Schema: 1, ID: "gevcrit1", Status: Status{State: StateWorking}},
		log:   slog.New(slog.DiscardHandler),
		guest: g,
	}

	// Emit one filler event so writeGuestEventsLoop blocks on pw.Write, then queue
	// "started" followed by enough non-critical events to saturate evQueue.
	h.emitGuest(GuestEvent{Type: "activity"})
	// Wait until the writer goroutine pops the filler and blocks on pw.Write.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		g.evMu.Lock()
		n := len(g.evQueue)
		g.evMu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	h.emitGuest(GuestEvent{Type: "started", HolderPID: 100, AgentPID: 101})
	for range guestEventQueue + 20 {
		h.emitGuest(GuestEvent{Type: "activity"})
	}
	// Under full back-pressure, emitGuestStatus and emitGuestAgentID must retain
	// their latest values without prematurely advancing lastSent or losing them.
	h.mu.Lock()
	h.m.Status = Status{State: StateIdle, Source: "hook"}
	h.emitGuestStatus()
	h.m.Status = Status{State: StateNeedsInput, Source: "hook", Reason: "waiting"}
	h.emitGuestStatus()
	h.emitGuestAgentID("conv-final", "hook")
	h.mu.Unlock()

	g.evMu.Lock()
	if g.lastSent.State == StateNeedsInput {
		g.evMu.Unlock()
		t.Fatal("lastSent advanced before coalesced status was delivered")
	}
	g.evMu.Unlock()

	// Emit critical "ended": must evict the oldest non-critical entry in place
	// so "started" stays BEFORE every subsequent event and "ended" arrives last.
	h.emitGuestEnded(proto.Ended{ExitCode: 7})

	// Drain the pipe and close guest events cleanly; verify exact ordering and delivery!
	drained := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(pr)
		drained <- b
	}()
	h.closeGuestEvents()

	raw := <-drained
	var types []string
	var lastStatus GuestEvent
	var lastAgentID string
	sawEnded := false
	for _, line := range strings.Split(string(raw), "\n") {
		idx := strings.IndexByte(line, '{')
		if idx < 0 {
			continue
		}
		var ev GuestEvent
		if json.Unmarshal([]byte(line[idx:]), &ev) != nil {
			continue
		}
		types = append(types, ev.Type)
		switch ev.Type {
		case "status":
			lastStatus = ev
		case "agent_id":
			lastAgentID = ev.AgentID
		case "ended":
			if ev.ExitCode == 7 {
				sawEnded = true
			}
		}
	}
	if !sawEnded {
		t.Fatal("critical ended event was dropped under backpressure")
	}
	startedIdx, endedIdx := -1, -1
	for i, typ := range types {
		if typ == "started" && startedIdx < 0 {
			startedIdx = i
		}
		if typ == "ended" {
			endedIdx = i
		}
	}
	// types[0] is the initial activity filler popped before back-pressure; started must be types[1].
	if startedIdx != 1 || endedIdx != len(types)-1 {
		t.Fatalf("event order corrupted under eviction: startedIdx=%d endedIdx=%d total=%d", startedIdx, endedIdx, len(types))
	}
	if lastStatus.State != StateNeedsInput || lastStatus.Reason != "waiting" {
		t.Fatalf("coalesced final status lost: got %+v, want needs_input/waiting", lastStatus)
	}
	if lastAgentID != "conv-final" {
		t.Fatalf("coalesced agent_id lost: got %q, want conv-final", lastAgentID)
	}

	// Second check: pipe write failure marks evClosed=true instead of leaving a dead queue open.
	pr2, pw2, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 2: %v", err)
	}
	_ = pr2.Close() // cause EPIPE on write
	g2 := &guestConfig{events: pw2}
	h2 := &Holder{
		id:    "gevcrit2",
		log:   slog.New(slog.DiscardHandler),
		guest: g2,
	}
	h2.emitGuest(GuestEvent{Type: "status", State: StateWorking})
	if !waitChanBounded(g2.evDone, 2*time.Second) {
		t.Fatal("writeGuestEventsLoop did not exit on broken pipe")
	}
	g2.evMu.Lock()
	closed := g2.evClosed
	g2.evMu.Unlock()
	if !closed {
		t.Fatal("guest event writer exited on write error without setting evClosed=true")
	}

	// Third check: agent_id and status updates emitted before queue saturation
	// must not be evicted when a critical ended event arrives after saturation.
	t.Run("pre_saturation_agent_id_survives_ended_eviction", func(t *testing.T) {
		pr3, pw3, err := os.Pipe()
		if err != nil {
			t.Fatalf("os.Pipe 3: %v", err)
		}
		defer pr3.Close()

		for range 256 {
			_ = pw3.SetWriteDeadline(time.Now().Add(5 * time.Millisecond))
			if _, werr := pw3.Write(chunk); werr != nil {
				break
			}
		}
		_ = pw3.SetWriteDeadline(time.Time{})

		g3 := &guestConfig{events: pw3}
		h3 := &Holder{
			id:    "gevcrit3",
			m:     &Manifest{Schema: 1, ID: "gevcrit3", Status: Status{State: StateWorking}},
			log:   slog.New(slog.DiscardHandler),
			guest: g3,
		}

		h3.emitGuest(GuestEvent{Type: "activity"})
		for dl := time.Now().Add(time.Second); time.Now().Before(dl); {
			g3.evMu.Lock()
			n := len(g3.evQueue)
			g3.evMu.Unlock()
			if n == 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		h3.emitGuest(GuestEvent{Type: "started", HolderPID: 100, AgentPID: 101})
		h3.mu.Lock()
		h3.m.Status = Status{State: StateNeedsInput, Source: "hook", Reason: "prompt"}
		h3.emitGuestStatus()
		h3.emitGuestAgentID("conv-early", "hook")
		h3.mu.Unlock()
		for range guestEventQueue + 20 {
			h3.emitGuest(GuestEvent{Type: "activity"})
		}
		h3.emitGuestEnded(proto.Ended{ExitCode: 0})

		drained3 := make(chan []byte, 1)
		go func() {
			b, _ := io.ReadAll(pr3)
			drained3 <- b
		}()
		h3.closeGuestEvents()

		var gotID string
		var gotStatus GuestEvent
		var seenTypes []string
		for _, line := range strings.Split(string(<-drained3), "\n") {
			idx := strings.IndexByte(line, '{')
			if idx < 0 {
				continue
			}
			var ev GuestEvent
			if json.Unmarshal([]byte(line[idx:]), &ev) != nil {
				continue
			}
			seenTypes = append(seenTypes, ev.Type)
			if ev.Type == "agent_id" {
				gotID = ev.AgentID
			}
			if ev.Type == "status" {
				gotStatus = ev
			}
		}
		if gotID != "conv-early" {
			t.Fatalf("pre-saturation agent_id evicted: got %q, want conv-early", gotID)
		}
		if gotStatus.State != StateNeedsInput || gotStatus.Reason != "prompt" {
			t.Fatalf("pre-saturation status evicted: got %+v, want needs_input/prompt", gotStatus)
		}
		if len(seenTypes) < 4 || seenTypes[1] != "started" || seenTypes[len(seenTypes)-1] != "ended" {
			t.Fatalf("unexpected lifecycle order: %v", seenTypes)
		}
	})
}

func TestHost2HolderGuestEventsBackpressureAndClose(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	// Fill the pipe buffer completely using a short write deadline so pw stays
	// registered with Go's netpoller (without calling pw.Fd()).
	chunk := bytes.Repeat([]byte("A"), 4096)
	for {
		_ = pw.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
		if _, err := pw.Write(chunk); err != nil {
			break
		}
	}
	_ = pw.SetWriteDeadline(time.Time{})

	g := &guestConfig{events: pw}
	h := newTestHolder(t, "gevt2345")
	h.guest = g

	start := time.Now()
	for range guestEventQueue + 50 {
		h.emitGuest(GuestEvent{Type: "status", State: StateWorking})
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("emitGuest blocked for %v on stalled pipe", elapsed)
	}

	closeStart := time.Now()
	h.closeGuestEvents()
	if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
		t.Fatalf("closeGuestEvents took %v on stalled pipe, want bounded shutdown", elapsed)
	}
}
