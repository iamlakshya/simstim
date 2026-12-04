package tui

import "testing"

func TestSearchEveryHost(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("/")
	if hs.m.prompt == nil || hs.m.prompt.mode != promptSearch {
		t.Fatal("/ did not open the search")
	}
	if n := len(hs.m.results()); n != 6 {
		t.Fatalf("an empty search lists %d sessions, want all 6", n)
	}
	hs.typeText("gcp")
	if n := len(hs.m.results()); n != 2 {
		t.Fatalf("a host's name finds %d sessions, want its 2", n)
	}
	hs.key("ctrl+u")
	hs.typeText("bench")
	rs := hs.m.results()
	if len(rs) != 1 || rs[0].s.ID != "g6" {
		t.Fatalf("results %v", rs)
	}
	hs.key("enter")
	if len(hs.be.attached) != 1 || hs.be.attached[0].Session != "g6" || hs.m.cur != "gcp-dev" {
		t.Fatal("enter did not attach the match")
	}
	hs.key("/", "esc")
	if hs.m.prompt != nil {
		t.Fatal("esc did not close the search")
	}
	hs.key("alt+e")
	if n := sessionRows(hs.m.rows()); n != 1 {
		t.Fatalf("alt+e left %d rows on gcp-dev, want 1", n)
	}
}

func TestFolderCompletion(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("n", "ctrl+f", "tab")
	d := hs.m.modal.(*newSession)
	if !d.hints || len(d.suggest) == 0 || d.suggest[0] != "~/src/app" {
		t.Fatalf("an empty folder should show recent folders as hints, got %v (hints %v)", d.suggest, d.hints)
	}
	hs.key("tab") // hints are not taken by Tab: it moves on
	if d.field != 2 {
		t.Fatalf("tab with only hints should move to the name field, field %d", d.field)
	}
	hs.key("shift+tab", "ctrl+u")
	hs.typeText("~/src/a")
	if d.hints || len(d.suggest) != 2 {
		t.Fatalf("typing should list matches, got %v", d.suggest)
	}
	hs.key("tab")
	if got := d.folder.value(); got != "~/src/api/" {
		t.Fatalf("first tab completed to %q", got)
	}
	if d.field != 1 {
		t.Fatal("a completion should stay in the folder field")
	}
}

func TestOtherCommand(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("n", "ctrl+f")
	d := hs.m.modal.(*newSession)
	for d.agent() != otherAgent {
		hs.key("right")
	}
	hs.key("enter") // no command yet: an error, and focus on the command field
	if d.err == nil || d.field != 4 {
		t.Fatalf("starting without a command should ask for one (err %v, field %d)", d.err, d.field)
	}
	hs.typeText("aider --model sonnet")
	hs.key("tab") // command -> folder
	if d.field != 1 {
		t.Fatalf("tab from the command should go to the folder, field %d", d.field)
	}
	hs.key("enter")
	hasCall(t, hs.be, "new atlas-dev agent= argv=[/bin/sh -c exec aider --model sonnet] cwd=~ name= worktree=false size=80x24")
}
