package tui

import (
	"strings"
	"testing"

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
