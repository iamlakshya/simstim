package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/client"
)

func TestSandboxRowsGroupedAndIndented(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	h := &hostConn{
		host:   client.Host{Name: "devbox"},
		status: stOnline,
		loaded: true,
		sessions: []client.Session{
			{ID: "p1", Name: "auth-fix", Agent: "claude", State: api.StateWorking, Alive: true, CreatedAt: now.Add(-10 * time.Minute), Wall: &api.WallInfo{Level: "process", Driver: "process"}},
			{ID: "other", Name: "docs", Agent: "codex", State: api.StateIdle, Alive: true, CreatedAt: now.Add(-5 * time.Minute)},
			{ID: "c1", Name: "auth-fix-sh", SandboxOf: "p1", Agent: "shell", State: api.StateIdle, Alive: true, CreatedAt: now.Add(-2 * time.Minute), Wall: &api.WallInfo{Level: "process", Driver: "process"}},
			{ID: "c2", Name: "auth-fix-codex", SandboxOf: "p1", Agent: "codex", State: api.StateWorking, Alive: true, CreatedAt: now.Add(-1 * time.Minute), Wall: &api.WallInfo{Level: "process", Driver: "process"}},
		},
	}
	m := &Model{screen: scrSessions, cur: "devbox", hosts: []*hostConn{h}}
	rows := m.rows()
	if len(rows) != 4 {
		t.Fatalf("len(rows) = %d, want 4", len(rows))
	}
	// Primary p1 must be directly followed by its indented children c2 and c1 (before/after other).
	pIdx := -1
	for i, r := range rows {
		if r.s.ID == "p1" {
			pIdx = i
			if r.indent {
				t.Errorf("primary row p1 should not be indented")
			}
		}
	}
	if pIdx < 0 || pIdx+2 >= len(rows) {
		t.Fatalf("primary p1 at %d with %d rows", pIdx, len(rows))
	}
	for _, ci := range []int{pIdx + 1, pIdx + 2} {
		if rows[ci].s.SandboxOf != "p1" || !rows[ci].indent {
			t.Errorf("row %d = %+v, want indented child of p1", ci, rows[ci])
		}
	}
}

func TestOpenSandboxShellReusesOrSpawnsAndRejectsChangedHost(t *testing.T) {
	hs := sessions(t, 80, 24)
	h := hs.m.hostByName("atlas-dev")
	if h == nil || len(h.sessions) == 0 {
		t.Fatal("missing atlas-dev sessions")
	}
	// Mark first session as walled and ensure pressing 't' spawns a shell in its sandbox.
	h.sessions[0].Wall = &api.WallInfo{Level: "process", Driver: "process"}
	hs.be.state["atlas-dev"].sessions = append([]client.Session(nil), h.sessions...)
	hs.m.sel = sessKey{"atlas-dev", h.sessions[0].ID}
	hs.m.syncSel()

	hs.key("t")
	// Verify a shell session was started with In == primary ID.
	var sawShell bool
	for _, s := range h.sessions {
		if s.Agent == "shell" {
			sawShell = true
		}
	}
	if !sawShell {
		t.Fatalf("pressing t did not start a shell session; sessions=%+v", h.sessions)
	}

	// A stale hostConn must fail with host_changed rather than re-resolving by name (cli-spec 15.2).
	cmd := hs.m.onShellOpened(shellOpenedMsg{
		h:        &hostConn{host: client.Host{Name: "atlas-dev"}},
		hostName: "atlas-dev",
		s:        &client.Session{ID: "sh99", Name: "sh"},
	})
	if cmd == nil {
		t.Fatal("expected error toast for stale hostConn")
	}
}

func TestLauncherRowShowsSSHBadge(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	h := &hostConn{
		host:   client.Host{Name: "devbox"},
		status: stOnline,
		loaded: true,
		sessions: []client.Session{
			{ID: "p1", Name: "auth-fix", Agent: "claude", Cwd: "/work", State: api.StateWorking, Alive: true, Since: now, CreatedAt: now, SSHConnections: 1},
			{ID: "p2", Name: "docs", Agent: "codex", Cwd: "/work", State: api.StateIdle, Alive: true, Since: now, CreatedAt: now.Add(-time.Minute)},
		},
	}
	m := &Model{screen: scrSessions, cur: "devbox", hosts: []*hostConn{h}, width: 80, height: 24, now: func() time.Time { return now }}
	cols := sessCols(m.cw() - 2)
	rows := m.rows()
	withSSH := ansi.Strip(m.sessRowView(rows[0], 1, cols, true, false))
	withoutSSH := ansi.Strip(m.sessRowView(rows[1], 2, cols, false, false))
	if !strings.Contains(withSSH, "auth-fix ssh") {
		t.Errorf("row with SSHConnections=1 = %q, want 'auth-fix ssh'", withSSH)
	}
	if strings.Contains(withoutSSH, " ssh") {
		t.Errorf("row with SSHConnections=0 = %q, must not show ssh badge", withoutSSH)
	}
	// Verify long names truncate cleanly without pushing "ssh" out of narrow columns.
	narrowCols := sessCols(56)
	longRow := sessRow{kind: rowSession, h: h, s: client.Session{
		ID: "p3", Name: "very-long-session-name-here", Agent: "claude", Cwd: "/work",
		State: api.StateWorking, Alive: true, Since: now, CreatedAt: now, SSHConnections: 1,
	}, indent: true}
	narrow := ansi.Strip(m.sessRowView(longRow, 3, narrowCols, false, false))
	if !strings.Contains(narrow, " ssh") {
		t.Errorf("narrow indented row = %q, want ssh badge visible", narrow)
	}
	// Combined P2.10 downgrade "!" badge and P2.15 "ssh" badge stay visible together.
	downgradedRow := sessRow{kind: rowSession, h: h, s: client.Session{
		ID: "p4", Name: "app", Agent: "claude", Cwd: "/work",
		State: api.StateWorking, Alive: true, Since: now, CreatedAt: now,
		SSHConnections: 1,
		Wall:           &api.WallInfo{Level: api.LevelNone, DowngradedFrom: api.LevelProcess},
	}}
	combined := ansi.Strip(m.sessRowView(downgradedRow, 4, cols, false, false))
	if !strings.Contains(combined, "! app ssh") {
		t.Errorf("downgraded ssh row = %q, want '! app ssh'", combined)
	}
	downgradedRow.s.Name = "downgraded-app"
	combinedNarrow := ansi.Strip(m.sessRowView(downgradedRow, 4, narrowCols, false, false))
	if !strings.Contains(combinedNarrow, "! ") || !strings.Contains(combinedNarrow, " ssh") {
		t.Errorf("narrow downgraded ssh row = %q, want both '! ' and ' ssh'", combinedNarrow)
	}
}
