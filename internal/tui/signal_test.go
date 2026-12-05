package tui

import (
	"strings"
	"testing"
	"time"

	"charm.land/lipgloss/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// The trace is coloured like the state: cyan for working, yellow for needs
// input, and faint otherwise, also for an agent that failed.
func TestTraceIsFaintUnlessWorkingOrWaiting(t *testing.T) {
	cases := map[string]lipgloss.Style{
		api.StateWorking: sKey, api.StateNeedsInput: sWarning, api.StateStarting: sFaint,
		api.StateIdle: sFaint, api.StateExited: sFaint, api.StateErrored: sFaint, api.StateLost: sFaint, api.StateStopped: sFaint,
	}
	for state, want := range cases {
		got := traceStyle(client.Session{State: state, OOM: true})
		if got.GetForeground() != want.GetForeground() || got.GetFaint() != want.GetFaint() {
			t.Errorf("the trace of a %s session is not drawn like %v", state, want)
		}
	}
	// As drawn: the row of the killed agent, not selected, has a faint
	// trace, though its state is red.
	hs := endedLab(t, 80, 24)
	flat := strings.Repeat("⣀", traceCells)
	for i, r := range hs.m.rows() {
		if r.s.ID != "g4" {
			continue
		}
		row := hs.m.sessRowView(r, i+1, sessCols(74), false, false)
		if !strings.Contains(row, sDanger.Render(fit("killed", colState))) || !strings.HasSuffix(row, sFaint.Render(flat)) {
			t.Errorf("the killed agent's row is not drawn with a red state and a faint trace: %q", row)
		}
		return
	}
	t.Fatal("no row for the killed agent")
}

func TestNoteActivityClampsFutureTimestampsAndCapsSamples(t *testing.T) {
	be := newFakeBackend()
	be.hosts = []client.Host{{Name: "box", SSH: "dev@box"}}
	hs := newHarness(t, be, 100, 24)
	cur := now
	hs.m.now = func() time.Time { return cur }
	h := hs.m.hostByName("box")

	// A host clock 1 hour ahead must clamp to local now and prune after traceKeep.
	hs.m.noteActivity(h, []client.Session{{
		ID:             "s1",
		State:          api.StateWorking,
		Alive:          true,
		LastActivityAt: cur.Add(time.Hour),
	}})
	ev := hs.m.traces["box"]["s1"]
	if len(ev) != 1 || !ev[0].Equal(cur) {
		t.Fatalf("future timestamp events = %v, want single sample clamped to %v", ev, cur)
	}
	if hs.m.traceIdx.latest.After(cur) {
		t.Fatalf("traceIdx.latest = %v is after local now %v", hs.m.traceIdx.latest, cur)
	}

	// Rapid activity ticks within traceKeep must never grow past maxTraceSamples.
	for i := 1; i <= maxTraceSamples*3; i++ {
		ts := cur.Add(time.Duration(i) * 50 * time.Millisecond)
		cur = ts
		hs.m.noteActivity(h, []client.Session{{
			ID:             "s1",
			State:          api.StateWorking,
			Alive:          true,
			LastActivityAt: ts,
		}})
	}
	if got := len(hs.m.traces["box"]["s1"]); got > maxTraceSamples {
		t.Fatalf("len(traces[box][s1]) = %d, want <= %d", got, maxTraceSamples)
	}

	// Advancing past traceKeep without new activity prunes the clamped samples.
	cur = cur.Add(traceKeep + time.Second)
	hs.m.noteActivity(h, []client.Session{{
		ID:             "s1",
		State:          api.StateIdle,
		Alive:          true,
		LastActivityAt: cur.Add(-traceKeep - time.Second),
	}})
	if len(hs.m.traces["box"]) != 0 || len(hs.m.hostTraces["box"]) != 0 {
		t.Fatalf("expected pruned traces after traceKeep, got traces=%v hostTraces=%v", hs.m.traces["box"], hs.m.hostTraces["box"])
	}
}
