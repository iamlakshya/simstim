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
		log:   slog.New(slog.DiscardHandler),
		guest: g,
	}

	// Saturate evCh with non-critical status events while the pipe is stalled.
	for range guestEventQueue + 20 {
		h.emitGuest(GuestEvent{Type: "status", State: StateWorking})
	}
	// Emit a critical terminal lifecycle event ("ended"): must evict a non-critical event rather than dropping.
	h.emitGuestEnded(proto.Ended{ExitCode: 7})

	// Drain the pipe and close guest events cleanly; verify "ended" arrived!
	drained := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(pr)
		drained <- b
	}()
	h.closeGuestEvents()

	raw := <-drained
	sawEnded := false
	for _, line := range strings.Split(string(raw), "\n") {
		idx := strings.IndexByte(line, '{')
		if idx < 0 {
			continue
		}
		var ev GuestEvent
		if json.Unmarshal([]byte(line[idx:]), &ev) == nil && ev.Type == "ended" && ev.ExitCode == 7 {
			sawEnded = true
		}
	}
	if !sawEnded {
		t.Fatal("critical ended event was dropped under status backpressure")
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
