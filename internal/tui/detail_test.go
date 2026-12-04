package tui

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

// When the memory cap stops another process while the agent runs on, the
// session keeps its live state, and the left of the line keeps what the
// agent asks or does. A short note at the right says what the cap did, when
// there is room for it.
func TestRunningSessionNotesAStoppedProcess(t *testing.T) {
	for _, w := range []int{60, 80, 120} {
		be := labBackend()
		s := &be.state["atlas-dev"].sessions[2] // api-tests, working
		s.OOM, s.Reason, s.MemoryCurrent, s.MemoryMax = true, staleMark, 1<<30, gib15
		hs := newHarness(t, be, w, 24)
		hs.m.motion = false
		hs.key("enter", "down")
		// A question that a screen rule found: the session has no reason.
		hs.m.activity[sessKey{"atlas-dev", "s3"}] = activity{text: "Allow command?"}
		out := plainScreen(hs.m)
		line := strings.Split(out, "\n")[hs.m.geo.detailY]
		if !strings.Contains(out, "working  ") || !strings.Contains(out, "enter attach") || !strings.Contains(line, "▸ Allow command?") {
			t.Errorf("at %d columns the session does not keep its live state:\n%s", w, out)
		}
		if cells(line) > w {
			t.Errorf("at %d columns the line is %d cells: %q", w, cells(line), line)
		}
		note := strings.Contains(hs.m.sessionDetail(hs.m.hostByName("atlas-dev"), *hs.m.selected(), hs.m.cw()-2, false), sWarning.Render(capNote))
		if want := w > 60; note != want || note && !strings.Contains(line, "~/src/api · 1 of 1.5 GiB · "+capNote) {
			t.Errorf("at %d columns the note shows: %v, want %v: %q", w, note, want, line)
		}
		hs.key("enter")
		if len(hs.be.attached) != 1 {
			t.Fatal("Enter did not attach to a session whose agent runs")
		}
	}
}

// The cap note never cuts the agent's question: it shows only when the
// question still fits whole, and the line is then as it would be without
// the mark.
func TestCapNoteKeepsTheQuestionWhole(t *testing.T) {
	const question = "Claude needs your permission to use Bash: npm test --coverage"
	line := func(w int, oom bool) string {
		be := labBackend()
		s := &be.state["atlas-dev"].sessions[3] // auth-refactor, needs input
		s.Reason, s.OOM = question, oom
		hs := newHarness(t, be, w, 24)
		hs.m.motion = false
		hs.key("enter")
		if sel := hs.m.selected(); sel == nil || sel.ID != "s4" {
			t.Fatalf("selected %v", sel)
		}
		return strings.Split(plainScreen(hs.m), "\n")[hs.m.geo.detailY]
	}
	if with, without := line(80, true), line(80, false); with != without || strings.Contains(with, capNote) {
		t.Errorf("at 80 columns the note changes the line:\n%q\n%q", with, without)
	}
	if got := line(120, true); !strings.Contains(got, "● "+question+"   ") || !strings.Contains(got, capNote) || cells(got) > 120 {
		t.Errorf("at 120 columns the line is %q", got)
	}
}

// Tips say nothing about the agent's work, but a tool's result under "⎿"
// says what it did.
func TestActivityLineSkipsTips(t *testing.T) {
	screen := "\x1b[2J\x1b[H" +
		"● Loading all 40 files at once\r\n" +
		"  ⎿  Read 31 of 40 files (2.1 GB)\r\n" +
		"  ⎿  Tip: Use /btw to ask a quick side question without interrupting\r\n" +
		"Tip: Press Tab to queue a message\r\n"
	if got := activityLine(renderScreen([]byte(screen), 80, 10)); got != "⎿ Read 31 of 40 files (2.1 GB)" {
		t.Fatalf("activity %q", got)
	}
}

func TestDetailPolicyAndChooseHostHintsFollowKeymap(t *testing.T) {
	netSess := client.Session{
		ID:     "s1",
		State:  api.StateNeedsInput,
		Source: api.NetworkSource,
		Reason: "wants api.example.com",
		Alive:  true,
	}

	// Rebound policy and new-session keys appear in sessionNow and chooseHostFirstToast.
	be := newFakeBackend()
	s := client.DefaultSettings()
	s.Keymap = map[string]any{
		"session: policy": "g",
		"session: new":    "c",
	}
	be.customSettings = &s
	hs := newHarness(t, be, 100, 30)
	_, steps := hs.m.sessionNow(&hostConn{host: client.Host{Name: "box"}}, netSess)
	if len(steps) != 1 || steps[0] != (hint{"g", "policy"}) {
		t.Fatalf("rebound policy steps = %+v, want [{g policy}]", steps)
	}
	hs.m.hosts = nil
	hs.m.toasts.shown = nil
	_ = hs.m.openNewSession()
	if ts := hs.m.toasts.shown; len(ts) == 0 || ts[len(ts)-1].text != "Choose a host, then press c." {
		t.Fatalf("rebound choose-host toast = %+v", ts)
	}

	// Unbinding both omits the policy hint and falls back to "Choose a host first.".
	be2 := newFakeBackend()
	s2 := client.DefaultSettings()
	s2.Keymap = map[string]any{
		"session: policy": "",
		"session: new":    "",
	}
	be2.customSettings = &s2
	hs2 := newHarness(t, be2, 100, 30)
	_, steps2 := hs2.m.sessionNow(&hostConn{host: client.Host{Name: "box"}}, netSess)
	if len(steps2) != 0 {
		t.Fatalf("unbound policy steps = %+v, want empty", steps2)
	}
	hs2.m.hosts = nil
	hs2.m.toasts.shown = nil
	_ = hs2.m.openNewSession()
	if ts := hs2.m.toasts.shown; len(ts) == 0 || ts[len(ts)-1].text != "Choose a host first." {
		t.Fatalf("unbound choose-host toast = %+v", ts)
	}
}
