package client

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/iamlakshya/simstim/internal/brand"
)

// notified runs notifyOthers over each list in turn and returns what it
// wrote to the terminal.
func notified(t *testing.T, lists ...[]Session) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a := &attacher{o: AttachOptions{Host: Host{Name: "box"}, Session: "mine", Out: f}, obs: newOutputObserver("box")}
	for _, l := range lists {
		if err := a.notifyOthers(t.Context(), l); err != nil {
			t.Fatal(err)
		}
	}
	if a.obs.result().Any() {
		t.Fatalf("client's own notifications were counted by outputObserver: %+v", a.obs.result())
	}
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNotifyOthers(t *testing.T) {
	first := []Session{
		{ID: "mine", Name: "this one", State: "working"},
		{ID: "a", Name: "api", State: "working"},
		{ID: "b", Name: "build", State: "working"},
		{ID: "c", Name: "chat", State: "idle"},
	}
	// The first list only records the states.
	if got := notified(t, first); got != "" {
		t.Fatalf("the first list notified: %q", got)
	}
	next := []Session{
		{ID: "mine", Name: "this one", State: "needs_input"}, // the attached one: the user sees it
		{ID: "a", Name: "api", State: "needs_input", Reason: "Allow; rm -rf?\x07"},
		{ID: "b", Name: "build", State: "errored"},
		{ID: "c", Name: "chat", State: "working"},    // not worth a notification
		{ID: "d", Name: "new", State: "needs_input"}, // unknown before
	}
	got := notified(t, first, next)
	title := brand.DisplayName + " · box"
	want := "\x1b]777;notify;" + title + ";api needs you: Allow  rm -rf?\x1b\\" +
		"\x1b]777;notify;" + title + ";build ended\x1b\\"
	if got != want {
		t.Errorf("notifications = %q, want %q", got, want)
	}
	if strings.Contains(got, "this one") {
		t.Error("the attached session was notified")
	}
}

// TestNotifyCleansHostText checks that a notification carries no control,
// bidirectional, zero-width or tag character that a host sent, so a session
// cannot end the notification early and write to the clipboard.
func TestNotifyCleansHostText(t *testing.T) {
	first := []Session{{ID: "a", Name: "api", State: "working"}}
	next := []Session{{ID: "a", Name: "api\u202egnp.exe", State: "needs_input",
		Reason: "ok\x1b\\\x1b]52;c;aGk=\x07\u009d52;c;aGk=\u009c\u200b\U000e0041"}}
	got := notified(t, first, next)
	title := brand.DisplayName + " · box"
	want := "\x1b]777;notify;" + title + ";apignp.exe needs you: ok\\]52 c aGk=52 c aGk=\x1b\\"
	if got != want {
		t.Errorf("notification = %q, want %q", got, want)
	}
}

// V8: a notice never cuts a character of three or four bytes that frames
// cut in three or four parts.
func TestNoticesWaitForWholeCharacters(t *testing.T) {
	setHome(t)
	for _, char := range []string{"€", "😀"} {
		a, terminal := testAttacher(t)
		a.o.Host.Name = "box"
		for i := range len(char) {
			if err := a.show(t.Context(), []byte(char[i:i+1])); err != nil {
				t.Fatal(err)
			}
			if i < len(char)-1 {
				if err := a.notify(t.Context(), "note"); err != nil {
					t.Fatal(err)
				}
			}
		}
		got := terminal()
		if !bytes.HasPrefix(got, []byte(char)) {
			t.Errorf("%q: a notice cut the character: %q", char, got)
		}
		if n := bytes.Count(got, []byte("note")); n != len(char)-1 {
			t.Errorf("%q: %d notices, want %d", char, n, len(char)-1)
		}
	}
}

// V9: while the output stays inside a sequence, notices of the user's own
// actions all wait, and only notices about other sessions are bounded.
// A notice of the user's own action goes through the text cleaner, as
// text from a host does, but is not cut, so it names every file of a drop.
func TestNoticeIsCleanedNotCut(t *testing.T) {
	setHome(t)
	a, terminal := testAttacher(t)
	a.o.Host.Name = "box"
	if err := a.notify(t.Context(), "uploaded \x1b]52;c;QUFB\a"+strings.Repeat("/a/long/path.png (3 bytes), ", 100)+"last.png (3 bytes)"); err != nil {
		t.Fatal(err)
	}
	got := string(terminal())
	if strings.Contains(got, "\x1b]52") || strings.Contains(got, "\a") {
		t.Errorf("the notice holds a control: %q", got)
	}
	if !strings.Contains(got, "last.png (3 bytes)") {
		t.Error("the notice was cut")
	}
}

func TestNoticesNeverDropUploads(t *testing.T) {
	setHome(t)
	a, terminal := testAttacher(t)
	a.o.Host.Name = "box"
	if err := a.show(t.Context(), []byte("\x1b[38;2;1")); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		if err := a.notify(t.Context(), fmt.Sprintf("uploaded f%d.png (1 bytes)", i)); err != nil {
			t.Fatal(err)
		}
		if err := a.notice(t.Context(), []byte(fmt.Sprintf("\x1b]777;notify;t;other%d\x1b\\", i)), false); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.show(t.Context(), []byte(";2;3m")); err != nil {
		t.Fatal(err)
	}
	got := string(terminal())
	for i := range 20 {
		if !strings.Contains(got, fmt.Sprintf("uploaded f%d.png", i)) {
			t.Errorf("the notice of upload %d was dropped", i)
		}
	}
	if n := strings.Count(got, "other"); n != maxBackground {
		t.Errorf("%d notices about other sessions, want %d", n, maxBackground)
	}
}

// R9: a notice waits until the terminal is between sequences and
// characters, so it never cuts one of the session's.
func TestNoticesWaitForGround(t *testing.T) {
	setHome(t)
	a, terminal := testAttacher(t)
	a.o.Host.Name = "box"
	if err := a.show(t.Context(), []byte("\x1b[38;2;1")); err != nil {
		t.Fatal(err)
	}
	if err := a.notify(t.Context(), "first"); err != nil {
		t.Fatal(err)
	}
	if err := a.show(t.Context(), []byte(";2;3mtext \xc3")); err != nil {
		t.Fatal(err)
	}
	if err := a.notify(t.Context(), "second"); err != nil {
		t.Fatal(err)
	}
	if err := a.show(t.Context(), []byte("\xa9 more")); err != nil {
		t.Fatal(err)
	}
	got := terminal()
	want := "\x1b[38;2;1;2;3mtext \xc3\xa9 more"
	if !bytes.HasPrefix(got, []byte(want)) {
		t.Fatalf("the terminal got %q, want the session's bytes whole first", got)
	}
	if rest := string(got[len(want):]); !strings.Contains(rest, "first") || !strings.Contains(rest, "second") {
		t.Fatalf("the notices did not follow: %q", rest)
	}
	if err := a.notify(t.Context(), "third"); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(terminal(), []byte("third\x1b\\")) {
		t.Fatal("a notice in ground waited")
	}
}
