package tui

import (
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestDecoyUsedRowAndDetailIndicators(t *testing.T) {
	s := client.Session{
		ID:          "abc123",
		Name:        "work",
		Agent:       "claude",
		State:       api.StateWorking,
		DecoyUsed:   true,
		DecoyDetail: "decoy aws, sent to sts.amazonaws.com",
	}
	m := &Model{}
	h := &hostConn{host: client.Host{Name: "my-vps"}}

	glyph, label := m.look(s)
	if label.s != "decoy used" {
		t.Fatalf("look label = %q, want %q", label.s, "decoy used")
	}
	if glyph.st.GetForeground() != sDanger.GetForeground() || label.st.GetForeground() != sDanger.GetForeground() {
		t.Fatalf("look style foreground = (%v, %v), want sDanger (%v)", glyph.st.GetForeground(), label.st.GetForeground(), sDanger.GetForeground())
	}
	if ts := traceStyle(s); ts.GetForeground() != sDanger.GetForeground() {
		t.Fatalf("traceStyle foreground = %v, want sDanger (%v)", ts.GetForeground(), sDanger.GetForeground())
	}
	nowText, _ := m.sessionNow(h, s)
	if !strings.Contains(nowText, "decoy used") {
		t.Fatalf("sessionNow = %q, want decoy used", nowText)
	}
	notes := sessionDetailNotes(s)
	if !strings.Contains(notes, "decoy aws, sent to sts.amazonaws.com") {
		t.Fatalf("sessionDetailNotes = %q, want decoy detail", notes)
	}
}
