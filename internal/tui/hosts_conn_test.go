package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

func TestReconnect(t *testing.T) {
	hs := home(t, 80, 24)
	h := hs.m.hostByName("atlas-dev")
	gen := h.gen
	hs.be.conn("atlas-dev").Close() // the link drops
	hs.do(nil)
	if h.status != stOffline || h.online() {
		t.Fatalf("status %v after the connection closed", h.status)
	}
	if !strings.Contains(plainScreen(hs.m), "atlas-dev") {
		t.Fatal("the host vanished")
	}
	if n := hs.fire(func(m tea.Msg) bool { r, ok := m.(redialMsg); return ok && r.name == "atlas-dev" }); n != 1 {
		t.Fatalf("%d redials scheduled, want 1", n)
	}
	if !h.online() || h.gen == gen || hs.be.dials["atlas-dev"] != 2 {
		t.Fatalf("not reconnected: status %v, dials %d", h.status, hs.be.dials["atlas-dev"])
	}
	if h.backoff != 0 {
		t.Fatal("the backoff was not reset")
	}
}

func TestBackoff(t *testing.T) {
	var got []time.Duration
	d := time.Duration(0)
	for range 7 {
		d = nextBackoff(d)
		got = append(got, d)
	}
	want := []int{1, 2, 4, 8, 16, 30, 30} // seconds
	for i := range want {
		if got[i] != time.Duration(want[i])*time.Second {
			t.Fatalf("backoff %v", got)
		}
	}
}

func TestOfflineHostShowsTry(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("down", "enter")
	out := plainScreen(hs.m)
	for _, want := range []string{"✕ Cannot reach aws-gpu:", "→ ssh aws-gpu   (check that this works first)", "Retrying in the background."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	hs.key("n")
	if hs.m.modal != nil {
		t.Fatal("a new-session dialog opened on an offline host")
	}
	hasToast(t, hs.m, "Not available: aws-gpu is offline.")
}

func TestStaleListIsIgnored(t *testing.T) {
	hs := home(t, 80, 24)
	h := hs.m.hostByName("atlas-dev")
	before := len(h.sessions)
	h.changes++ // a local edit after the list below was asked for
	_, cmd := hs.m.Update(sessionsMsg{name: h.name(), gen: h.gen, changes: h.changes - 1, list: nil})
	if len(h.sessions) != before {
		t.Fatal("a stale list replaced the sessions")
	}
	hs.do(cmd)
	if len(h.sessions) != before || h.listing {
		t.Fatal("the list was not asked for again")
	}
}
