package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/vt"
	"golang.org/x/term"

	"github.com/iamlakshya/simstim/internal/client"
	"github.com/iamlakshya/simstim/internal/keys"
)

var _ Backend = (*demoBackend)(nil)

func TestDemoBackend(t *testing.T) {
	ctx := context.Background()
	be := newDemoBackend(false)
	hosts, _ := be.LoadHosts(context.Background())
	if len(hosts) != 3 {
		t.Fatalf("got %d hosts, want 3", len(hosts))
	}
	var ue *client.UserError
	if _, err := be.Dial(ctx, client.Host{Name: "hetzner-box"}); !errors.As(err, &ue) {
		t.Fatalf("the offline host dialled: %v", err)
	}
	c, err := be.Dial(ctx, client.Host{Name: "homelab"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	list, _ := c.Sessions(ctx)
	if len(list) != 4 {
		t.Fatalf("got %d sessions, want 4", len(list))
	}
	if screen, _, _, _ := c.Peek(ctx, list[0].ID, 0); len(screen) == 0 {
		t.Fatal("no preview screen")
	}
	if err := c.RenameSession(ctx, list[0].ID, "renamed"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Delete(ctx, list[1].ID); err != nil {
		t.Fatal(err)
	}
	s, _ := c.NewSession(ctx, client.NewArgs{Agent: "claude", Cwd: "~/src/app"})
	list, _ = c.Sessions(ctx)
	if len(list) != 4 || list[0].Name != "renamed" || s.Name != "app" {
		t.Fatalf("after rename, delete and new: %+v", list)
	}
	if hosts, _ := newDemoBackend(true).LoadHosts(context.Background()); len(hosts) != 0 {
		t.Fatal("the empty demo has hosts")
	}
}

// The demo's agent shows what the user types in its input line, with the
// cursor after it, and Enter sends the line into the transcript.
func TestDemoAgentShowsWhatIsTyped(t *testing.T) {
	a := &demoAgent{s: newDemoBackend(false).sessions["homelab"][0]}
	for _, k := range []string{"run the testz", "\x7f", "s", "\x1b[A", "\x01"} {
		a.key([]byte(k))
	}
	if got := a.key([]byte("!")); got != keyTyped {
		t.Errorf("a typed key changed %d, want the input line", got)
	}
	// A typed key draws only the input line, over the screen before it.
	out := a.screen(90, 30) + a.inputRow(90, 30)
	emu := vt.NewEmulator(90, 30)
	_, _ = emu.WriteString(out)
	input := renderScreen([]byte(out), 90, 30).lines[27].String()
	if !strings.HasPrefix(input, "│ > run the tests! ") || !strings.HasSuffix(input, "│") || ansi.StringWidth(input) != 90 {
		t.Errorf("the input line is %q", input)
	}
	if pos := emu.CursorPosition(); pos.Y != 27 || pos.X != 4+len("run the tests!") {
		t.Errorf("the cursor is at %+v, want after the text", pos)
	}
	if got := a.key([]byte("\r")); got != keySent {
		t.Errorf("Enter changed %d, want the transcript", got)
	}
	var text strings.Builder
	shot := renderScreen([]byte(a.screen(90, 30)), 90, 30)
	for _, l := range shot.lines {
		text.WriteString(l.String() + "\n")
	}
	if !strings.Contains(text.String(), " > run the tests!\n\n ∴ Working") {
		t.Errorf("the sent prompt is not in the transcript:\n%s", text.String())
	}
	if input := strings.TrimRight(shot.lines[27].String(), " │"); input != "│ >" {
		t.Errorf("the input line is not empty after Enter: %q", input)
	}
}

// The demo's agent screen fills every row and column, like a real session.
func TestDemoScreenFillsTheTerminal(t *testing.T) {
	be := newDemoBackend(false)
	for _, s := range append(be.sessions["homelab"], be.sessions["gcp-dev"]...) {
		shot := renderScreen([]byte(demoScreen(s, 90, 30)), 90, 30)
		top, bottom := shot.lines[26].String(), shot.lines[29].String()
		if !strings.HasPrefix(top, "╭") || !strings.HasSuffix(top, "╮") || ansi.StringWidth(top) != 90 {
			t.Errorf("%s: the prompt box does not span the width: %q", s.Name, top)
		}
		if !strings.HasSuffix(strings.TrimRight(bottom, " "), s.Agent) {
			t.Errorf("%s: no status line on the last row: %q", s.Name, bottom)
		}
	}
}

func TestDemoMissingSessionReturnsStructuredUserError(t *testing.T) {
	ctx := context.Background()
	be := newDemoBackend(false)
	c, err := be.Dial(ctx, client.Host{Name: "homelab"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	check := func(op string, err error) {
		t.Helper()
		var ue *client.UserError
		if !errors.As(err, &ue) {
			t.Fatalf("%s returned %T (%v), want *client.UserError", op, err, err)
		}
		if ue.Code != "session_not_found" || ue.Kind != client.KindNotFound || ue.Hint == "" {
			t.Errorf("%s error = %+v, want code=session_not_found kind=KindNotFound with hint", op, ue)
		}
	}
	_, err = c.Resume(ctx, client.ResumeArgs{ID: "missing"})
	check("Resume", err)
	_, err = c.Delete(ctx, "missing")
	check("Delete", err)
	_, _, _, err = c.Peek(ctx, "missing", 1024)
	check("Peek", err)
	dc := c.(*demoConn)
	_, err = dc.Stop(ctx, "missing")
	check("Stop", err)
}

func TestDemoWaitsHonourContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	be := newDemoBackend(false)
	if err := be.Install(ctx, client.Host{Name: "homelab"}, client.Platform{OS: "linux", Arch: "amd64"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Install with cancelled ctx = %v, want context.Canceled", err)
	}
	if err := be.Local().SSHWorks(ctx, "homelab"); !errors.Is(err, context.Canceled) {
		t.Fatalf("SSHWorks with cancelled ctx = %v, want context.Canceled", err)
	}
}

func TestDemoAgentUsesKeysFilterForDetach(t *testing.T) {
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devNull.Close() }()

	// Custom detach key ctrl+] detaches on 0x1d and ignores default 0x1c.
	dk, err := keys.Parse("ctrl+]")
	if err != nil {
		t.Fatal(err)
	}
	in := &demoInput{keys: make(chan []byte, 4)}
	in.keys <- []byte{0x1c}
	in.keys <- []byte("hi")
	in.keys <- []byte{0x1d}
	a := &demoAgent{out: devNull, detach: keys.New(dk)}
	a.run(context.Background(), in)
	if got := string(a.input); got != "hi" {
		t.Fatalf("input before custom detach = %q, want %q (default 0x1c should not detach)", got, "hi")
	}

	// Default detach key also matches xterm modifyOtherKeys sequence for Ctrl+\.
	in2 := &demoInput{keys: make(chan []byte, 2)}
	in2.keys <- []byte("\x1b[27;5;92~")
	a2 := &demoAgent{out: devNull}
	a2.run(context.Background(), in2)
}

func TestRunDemoWithUsesOptionsStreamsAndNoColor(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer inR.Close()
	defer inW.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outR.Close()
	defer outW.Close()
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer errR.Close()
	defer errW.Close()

	// 1. Options.In/Out/ErrOut flow into launcherDeps without touching os.Std*.
	deps := (*launcherDeps)(nil).resolveWith(inR, outW, errW)
	if deps.in != inR || deps.out != outW || deps.errOut != errW {
		t.Fatalf("resolveWith = (%v, %v, %v), want injected files", deps.in, deps.out, deps.errOut)
	}

	// 2. RunDemoWith checks the injected streams and passes NoColor into the model.
	var checked []*os.File
	var gotOut io.Writer
	var gotNoColor bool
	err = RunDemoWith(context.Background(), true, Options{
		NoColor: true,
		In:      inR,
		Out:     outW,
		ErrOut:  errW,
		deps: &launcherDeps{
			isTerminal: func(f *os.File) bool {
				checked = append(checked, f)
				return true
			},
			getState: func(int) (*term.State, error) {
				return &term.State{}, nil
			},
			restoreState: func(int, *term.State) error {
				return nil
			},
			runProgram: func(_ context.Context, m tea.Model, _ io.Reader, out io.Writer) error {
				gotOut = out
				if nc, ok := m.(noColorModel); ok {
					gotNoColor = nc.noColorEnabled()
				}
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("RunDemoWith: %v", err)
	}
	if len(checked) != 3 || checked[0] != inR || checked[1] != outW || checked[2] != errW {
		t.Fatalf("isTerminal checked %v, want [inR, outW, errW]", checked)
	}
	if gotOut != outW {
		t.Fatalf("runProgram out = %v, want injected outW", gotOut)
	}
	if !gotNoColor {
		t.Fatal("RunDemoWith did not propagate Options.NoColor into the demo model")
	}

	// 3. Restarted program wrappers (attach and exec handoffs) preserve NoColor.
	for _, want := range []bool{true, false} {
		base := &Model{noColor: want}
		for _, tc := range []struct {
			name string
			m    tea.Model
		}{
			{"resumedModel", timeFrames(&resumedModel{m: base})},
			{"resumedExecModel", timeFrames(&resumedExecModel{m: base})},
		} {
			nc, ok := tc.m.(noColorModel)
			if !ok || nc.noColorEnabled() != want {
				t.Fatalf("%s(noColor=%v): ok=%v noColorEnabled=%v, want %v", tc.name, want, ok, ok && nc.noColorEnabled(), want)
			}
		}
	}
}

func TestDemoAgentBoundsInputAndSent(t *testing.T) {
	a := &demoAgent{s: newDemoBackend(false).sessions["homelab"][0]}
	a.key([]byte(strings.Repeat("a", maxDemoInputRunes+500)))
	if len(a.input) != maxDemoInputRunes {
		t.Fatalf("input length = %d, want %d", len(a.input), maxDemoInputRunes)
	}
	row := a.inputRow(80, 24)
	if !strings.Contains(row, strings.Repeat("a", 74)) {
		t.Fatalf("inputRow did not show tail of capped input: %q", row)
	}
	for i := range maxDemoSent + 25 {
		a.input = nil
		a.key([]byte(fmt.Sprintf("prompt-%d\r", i)))
	}
	if len(a.sent) != maxDemoSent {
		t.Fatalf("sent length = %d, want %d", len(a.sent), maxDemoSent)
	}
	if got := a.sent[len(a.sent)-1]; got != fmt.Sprintf("prompt-%d", maxDemoSent+24) {
		t.Fatalf("last sent = %q", got)
	}
	scr := a.screen(80, 24)
	if !strings.Contains(scr, fmt.Sprintf("prompt-%d", maxDemoSent+24)) {
		t.Fatalf("screen missing latest prompt")
	}
}

func TestDemoRenameMissingSessionReturnsError(t *testing.T) {
	be := newDemoBackend(false)
	c, err := be.Dial(context.Background(), client.Host{Name: "homelab"})
	if err != nil {
		t.Fatal(err)
	}
	var ue *client.UserError
	err = c.RenameSession(context.Background(), "missing-id", "nope")
	if !errors.As(err, &ue) || ue.Code != "session_not_found" {
		t.Fatalf("RenameSession(missing) = %v, want session_not_found UserError", err)
	}
}

// The demo has an agent that the memory cap stopped, for the screenshots
// and for people who try the launcher.
func TestDemoHasAnAgentTheMemoryCapStopped(t *testing.T) {
	be := newDemoBackend(false)
	for _, s := range be.sessions["gcp-dev"] {
		if !s.OOM {
			continue
		}
		if _, label := endLook(s); !ended(s) || !s.Alive || label.s != "out of memory" || endWhy(s) != "stopped at its memory cap of 6 GiB" {
			t.Fatalf("the demo's stopped agent looks like %q, %q", label.s, endWhy(s))
		}
		return
	}
	t.Fatal("no session in the demo was stopped by the memory cap")
}
