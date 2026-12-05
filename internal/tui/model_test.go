package tui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/iamlakshya/simstim/internal/api"
	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/proto"
)

// toastTexts lists the toasts shown and queued.
func toastTexts(m *Model) []string {
	var out []string
	for _, t := range append(append([]toast(nil), m.toasts.shown...), m.toasts.queue...) {
		out = append(out, t.text)
	}
	return out
}

func hasToast(t *testing.T, m *Model, want string) {
	t.Helper()
	if !slices.Contains(toastTexts(m), want) {
		t.Fatalf("no toast %q; have %q", want, toastTexts(m))
	}
}

func hasCall(t *testing.T, be *fakeBackend, want string) {
	t.Helper()
	if !slices.Contains(be.callList(), want) {
		t.Fatalf("no call %q; have %q", want, be.callList())
	}
}

func TestSessionOrder(t *testing.T) {
	hs := sessions(t, 80, 24)
	var names []string
	for _, r := range hs.m.rows() {
		names = append(names, r.s.Name)
	}
	want := []string{"auth-refactor", "api-tests", "notes", "docs-pass"}
	if !slices.Equal(names, want) {
		t.Fatalf("order %q, want %q", names, want)
	}
}

func TestConnectsAndShowsHosts(t *testing.T) {
	hs := home(t, 80, 24)
	dev, aws := hs.m.hostByName("atlas-dev"), hs.m.hostByName("aws-gpu")
	if !dev.online() || dev.rtt.mid != 9*time.Millisecond || dev.info == nil {
		t.Fatalf("atlas-dev: status %v, round trip %+v, info %v", dev.status, dev.rtt, dev.info)
	}
	if aws.status != stOffline {
		t.Fatalf("aws-gpu status %v, want offline", aws.status)
	}
	if hs.m.screen != scrHosts || hs.m.selectedHost() != dev {
		t.Fatal("the launcher does not open on the hosts, with the first selected")
	}
	if hs.m.preview.key != (sessKey{}) {
		t.Fatal("a preview loaded with no one asking")
	}
	hs.key("enter")
	if hs.m.sel != (sessKey{"atlas-dev", "s4"}) {
		t.Fatalf("selected %v, want the session that needs input", hs.m.sel)
	}
}

func TestQuit(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("q")
	if !hs.quit {
		t.Fatal("q did not quit")
	}

	hs = home(t, 80, 24)
	hs.key("ctrl+c")
	if hs.quit || !hs.m.quitArmed {
		t.Fatal("one ctrl+c quit, or did not arm the chord")
	}
	if !strings.Contains(plainScreen(hs.m), "ctrl+c again to quit") {
		t.Fatal("the footer does not say what the chord does")
	}
	hs.key("esc")
	if hs.quit || hs.m.quitArmed {
		t.Fatal("esc did not cancel the chord")
	}
	hs.key("ctrl+c", "ctrl+c")
	if !hs.quit {
		t.Fatal("ctrl+c ctrl+c did not quit")
	}
}

func TestHostsThenSessions(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("down")
	if h := hs.m.selectedHost(); h.name() != "aws-gpu" {
		t.Fatalf("down selected %v", h.name())
	}
	hs.key("up", "enter")
	if hs.m.screen != scrSessions || hs.m.cur != "atlas-dev" {
		t.Fatalf("enter opened %v %q", hs.m.screen, hs.m.cur)
	}
	if strings.Contains(plainScreen(hs.m), "gcp-dev") {
		t.Fatal("another host shows on the sessions screen")
	}
	hs.key("down")
	if hs.m.sel.id != "s3" {
		t.Fatalf("down selected %v", hs.m.sel)
	}
	hs.key("esc")
	if hs.m.screen != scrHosts || hs.m.selectedHost().name() != "atlas-dev" {
		t.Fatal("esc did not go back to the hosts, on the same host")
	}
	hs.key("l")
	if hs.m.screen != scrSessions {
		t.Fatal("l did not open the host")
	}
	hs.key("h")
	if hs.m.screen != scrHosts {
		t.Fatal("h did not go back")
	}

	// With one host, its sessions are the first screen.
	be := labBackend()
	be.hosts = be.hosts[:1]
	if one := newHarness(t, be, 80, 24); one.m.screen != scrSessions || one.m.cur != "atlas-dev" {
		t.Fatal("one host did not open on its sessions")
	}
}

func TestNewSessionAttaches(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("n")
	p := hs.m.prompt
	if p == nil || p.mode != promptNew || p.host != "atlas-dev" {
		t.Fatalf("n opened %+v", p)
	}
	hs.typeText("cod")
	hs.key("tab") // completes the agent
	if got := p.in.value(); got != "codex" {
		t.Fatalf("tab completed to %q", got)
	}
	hs.typeText(" ~/src/api api-fix +wt")
	hs.key("enter")
	hasCall(t, hs.be, "new atlas-dev agent=codex cwd=~/src/api name=api-fix worktree=true size=80x24")
	if hs.m.prompt != nil {
		t.Fatal("the prompt stayed open")
	}
	if len(hs.be.attached) != 1 || hs.be.attached[0].Session != "n005" {
		t.Fatalf("attached %+v", hs.be.attached)
	}
	o := hs.be.attached[0]
	if o.State != hs.m.attach || !o.Interactive {
		t.Fatalf("attach options %+v", o)
	}
	if hs.m.screen != scrSessions || hs.m.cur != "atlas-dev" || hs.m.sel.id != "n005" {
		t.Fatal("after the detach the launcher is not on the session")
	}
	hasToast(t, hs.m, "Detached. api-fix keeps running on atlas-dev.")
	if hs.m.lastAgent["atlas-dev"] != "codex" {
		t.Fatal("the agent was not remembered")
	}
	hs.key("n")
	if !strings.HasPrefix(hs.m.prompt.in.placeholder, "codex ") {
		t.Fatalf("the next quick start suggests %q", hs.m.prompt.in.placeholder)
	}
}

func TestNewSessionWithTheForm(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("n")
	hs.typeText("codex ~/src/api")
	hs.key("ctrl+f")
	d, ok := hs.m.modal.(*newSession)
	if !ok || hs.m.prompt != nil {
		t.Fatalf("ctrl+f opened %T", hs.m.modal)
	}
	if d.agent() != "codex" || d.folder.value() != "~/src/api" {
		t.Fatalf("the form did not take the line: %q %q", d.agent(), d.folder.value())
	}
	hs.key("tab", "tab")
	hs.typeText("api-fix")
	hs.key("tab", "right", "enter")
	hasCall(t, hs.be, "new atlas-dev agent=codex cwd=~/src/api name=api-fix worktree=true size=80x24")
	if hs.m.modal != nil || len(hs.be.attached) != 1 {
		t.Fatal("the form did not start and attach")
	}
}

func TestQuickStartCompletesFolders(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("n")
	hs.typeText("claude ~/src/a")
	p := hs.m.prompt
	if g := hs.m.ghost(); g != "pi/" {
		t.Fatalf("ghost %q, folders %v", g, p.folders)
	}
	hs.key("tab")
	if got := p.in.value(); got != "claude ~/src/api/" {
		t.Fatalf("tab completed to %q", got)
	}
	if a := quickArgs("shell ~/x my name +wt", []string{"claude", "shell"}, "claude"); a.Agent != "shell" || a.Cwd != "~/x" || a.Name != "my-name" || !a.Worktree {
		t.Fatalf("quickArgs = %+v", a)
	}
}

func TestNewSessionDetached(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("n", "ctrl+enter")
	if len(hs.be.attached) != 0 {
		t.Fatal("ctrl+enter attached")
	}
	hasToast(t, hs.m, "Started app on atlas-dev.")
	if hs.m.sel.id != "n005" || hs.m.screen != scrSessions {
		t.Fatalf("the new session is not selected: %v", hs.m.sel)
	}
}

func TestNewSessionError(t *testing.T) {
	hs := home(t, 80, 24)
	hs.be.state["atlas-dev"].newErr = &client.UserError{Msg: "codex is not installed on this host", Hint: "Install it on the host, then try again."}
	hs.key("n", "enter")
	p := hs.m.prompt
	if p == nil || p.err == nil || p.starting {
		t.Fatalf("the error is not on the prompt: %+v", p)
	}
	out := plainScreen(hs.m)
	if !strings.Contains(out, "✕ Codex is not installed on this host.") || !strings.Contains(out, "→ Install it on the host, then try again.") {
		t.Fatalf("the error or its next step is missing:\n%s", out)
	}
}

func TestAttachKeepsStateAndReportsEnd(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.key("enter")
	hasToast(t, hs.m, "Detached. auth-refactor keeps running on atlas-dev.")
	hs.be.attach = client.AttachResult{Ended: &proto.Ended{ExitCode: 2}}
	hs.key("enter")
	if len(hs.be.attached) != 2 || hs.be.attached[0].State != hs.be.attached[1].State {
		t.Fatal("the two attaches did not share one AttachState")
	}
	if st := hs.m.attach; !st.Valid || st.Key != "atlas-dev/s4" || st.Offset != 200 {
		t.Fatalf("attach state %+v", st)
	}
	hasToast(t, hs.m, "auth-refactor on atlas-dev ended (exit 2).")

	hs.be.attach = client.AttachResult{Reconnects: 1, Missed: 3 << 20}
	hs.key("enter")
	hasToast(t, hs.m, "Reconnected to atlas-dev (missed 3 MiB, replayed).")

	hs.be.attach, hs.be.attachErr = client.AttachResult{}, &client.UserError{Msg: "cannot reach atlas-dev: timed out", Hint: "ssh atlas-dev"}
	hs.key("enter")
	hasToast(t, hs.m, "Cannot reach atlas-dev: timed out.")
}

// An end out of memory says what to try next (AGENTS.md rule 7), and the
// end and its step both show at every size.
func TestAttachOOMSaysWhatToTry(t *testing.T) {
	end := &proto.Ended{ExitCode: 137, Signal: "killed", OOM: true}
	for _, sz := range sizes {
		hs := sessions(t, sz.w, sz.h)
		hs.be.attach = client.AttachResult{Ended: end}
		hs.key("enter")
		out := plainScreen(hs.m)
		if !strings.Contains(out, "● auth-refactor on atlas-dev ended (out of memory).") || !strings.Contains(out, "→ "+hs.m.endHint(end)) {
			t.Fatalf("at %dx%d the end or its next step is missing:\n%s", sz.w, sz.h, out)
		}
	}
}

func TestAttachEndedSession(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.key("end", "enter")
	if len(hs.be.attached) != 0 {
		t.Fatal("attached to an ended session")
	}
	// Its holder has stopped too, so there is no last screen to go to.
	hasToast(t, hs.m, "docs-pass on atlas-dev ended (exit 0), and its holder has stopped.")
}

func TestDeleteConfirm(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.key("down", "d")
	c, ok := hs.m.modal.(*confirm)
	if !ok || c.title != "Delete api-tests?" || !c.danger {
		t.Fatalf("d opened %T", hs.m.modal)
	}
	hs.key("esc")
	if hs.m.modal != nil || slices.ContainsFunc(hs.be.callList(), func(s string) bool { return strings.HasPrefix(s, "delete") }) {
		t.Fatal("esc did not keep the session")
	}
	hs.key("d", "enter")
	hasCall(t, hs.be, "delete atlas-dev s3")
	hasToast(t, hs.m, "Deleted api-tests on atlas-dev. Kept the worktree ~/src/api-tests: it has uncommitted changes.")
	for _, r := range hs.m.rows() {
		if r.s.ID == "s3" {
			t.Fatal("the deleted session is still listed")
		}
	}
	if hs.m.sel.id == "s3" || hs.m.sel == (sessKey{}) {
		t.Fatalf("selection after delete: %v", hs.m.sel)
	}
}

// A delete whose worktree an error kept is a warning, with the host's name
// in it and the step to try under it, not a success.
func TestDeleteKeptWorktreeWarns(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.be.deleted = &client.DeleteResult{Deleted: true,
		Worktree:     "kept the worktree ~/w (branch b): could not check it: could not start git in a scope on this host: Failed to connect to bus",
		WorktreeCode: api.CodeGitScope, WorktreeHint: "Run the host doctor."}
	hs.key("down", "d", "enter")
	want := "Deleted api-tests on atlas-dev. Kept the worktree ~/w (branch b): could not check it: could not start git in a scope on atlas-dev: Failed to connect to bus."
	var found *toast
	for _, x := range append(append([]toast(nil), hs.m.toasts.shown...), hs.m.toasts.queue...) {
		if x.text == want {
			found = &x
		}
	}
	if found == nil || found.kind != toastWarning || found.hint != brand.Name+" host doctor atlas-dev" {
		t.Fatalf("toast = %+v; have %q", found, toastTexts(hs.m))
	}
}

func TestRename(t *testing.T) {
	hs := sessions(t, 80, 24)
	hs.key("r")
	if hs.m.rename == nil {
		t.Fatal("r did not start a rename")
	}
	hs.key("ctrl+u")
	hs.typeText("auth-v2")
	hs.key("enter")
	hasCall(t, hs.be, "rename atlas-dev s4 auth-v2")
	hasToast(t, hs.m, "Renamed auth-refactor to auth-v2 on atlas-dev.")
	if hs.m.rename != nil {
		t.Fatal("the rename stayed open")
	}
	hs.key("r", "esc")
	if hs.m.rename != nil {
		t.Fatal("esc did not cancel")
	}
}

func TestCopyAttachCommand(t *testing.T) {
	hs := sessions(t, 80, 24)
	_, cmd := hs.m.Update(keyMsg("y"))
	if cmd == nil {
		t.Fatal("y returned no command")
	}
	hs.do(cmd)
	hasToast(t, hs.m, "Copied: "+brand.Name+" attach atlas-dev/s4.")
}

func TestPasteSessionID(t *testing.T) {
	hs := home(t, 80, 24)
	hs.send(tea.PasteMsg{Content: "gcp-dev/g2\n"})
	if hs.m.sel != (sessKey{"gcp-dev", "g2"}) || hs.m.screen != scrSessions || hs.m.cur != "gcp-dev" {
		t.Fatalf("paste selected %v", hs.m.sel)
	}
}

func TestRemoveHost(t *testing.T) {
	hs := home(t, 80, 24)
	hs.key("ctrl+o")
	hs.typeText("host remove")
	hs.key("enter", "enter")
	if hs.m.hostByName("atlas-dev") != nil || len(hs.be.hosts) != 2 {
		t.Fatal("the host was not removed")
	}
	hasToast(t, hs.m, "Forgot atlas-dev. Its sessions and the helper stay on the host.")
}

func TestMotion(t *testing.T) {
	env := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	cases := []struct {
		setting string
		env     func(string) string
		want    bool
	}{
		{"auto", env(), true},
		{"auto", env("SSH_CONNECTION", "1.2.3.4 5 6.7.8.9 22"), false},
		{"auto", env("NO_COLOR", "1"), false},
		{"auto", env("TERM", "dumb"), false},
		{"auto", env("TERMINAL_EMULATOR", "JetBrains-JediTerm"), false},
		{"on", env("SSH_CONNECTION", "x"), true},
		{"off", env(), false},
	}
	for _, c := range cases {
		if got := motionOn(c.setting, c.env); got != c.want {
			t.Errorf("motionOn(%q) = %v, want %v", c.setting, got, c.want)
		}
	}
}

func TestFramesOnlyWhenSomethingMoves(t *testing.T) {
	be := labBackend()
	hs := newHarness(t, be, 80, 24)
	if hs.m.frameNeed() != 0 {
		t.Fatal("motion off, yet frames tick")
	}
	hs.m.motion = true
	hs.clock = hs.clock.Add(time.Minute) // the list has long since appeared
	if d := hs.m.frameNeed(); d != slowFrame {
		t.Fatalf("working and waiting sessions tick at %v, want %v", d, slowFrame)
	}
	for _, h := range hs.m.hosts {
		for i := range h.sessions {
			h.sessions[i].State = api.StateIdle
		}
	}
	if d := hs.m.frameNeed(); d != 0 {
		t.Fatalf("an idle screen ticks every %v", d)
	}
	hs.key("?") // a sheet rises
	if d := hs.m.frameNeed(); d != fastFrame {
		t.Fatalf("a sheet rising ticks at %v", d)
	}
}

func TestRunNeedsATerminal(t *testing.T) {
	// Under go test, stdin is not a terminal.
	err := Run(context.Background())
	var ue *client.UserError
	if !errors.As(err, &ue) || ue.Hint == "" {
		t.Fatalf("Run = %v", err)
	}
}
