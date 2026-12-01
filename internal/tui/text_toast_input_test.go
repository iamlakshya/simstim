package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/iamlakshya/simstim/internal/client"
)

func TestErrTextProvidesFallbackHintAndWizardPreservesExplicitDetection(t *testing.T) {
	for _, err := range []error{
		context.DeadlineExceeded,
		errors.New("disk I/O failed"),
		&client.UserError{Msg: "no hint user error"},
	} {
		msg, hint := errText(err)
		if msg == "" || hint == "" {
			t.Errorf("errText(%v) = (%q, %q), want non-empty message and fallback hint", err, msg, hint)
		}
	}

	// wizard.sshErr still substitutes cliHint for bare errors lacking an explicit hint.
	w := newWizard()
	w.host = client.Host{Name: "box", SSH: "me@box"}
	wrapped := w.sshErr(errors.New("plain ssh failure"))
	_, hint := errText(wrapped)
	if !strings.Contains(hint, "host add box") {
		t.Fatalf("wizard.sshErr did not substitute cliHint for bare error: hint=%q", hint)
	}
}

func TestToastStackBoundedAndPreservesErrors(t *testing.T) {
	var ts toastStack
	for i := range 200 {
		ts.push(now, toastInfo, fmt.Sprintf("info-%d", i), "")
	}
	if len(ts.shown) != maxToasts {
		t.Fatalf("shown = %d, want %d", len(ts.shown), maxToasts)
	}
	if len(ts.queue) > maxToastQueue {
		t.Fatalf("queue = %d, exceeds maxToastQueue=%d", len(ts.queue), maxToastQueue)
	}

	// Pushing an error into a full info queue must retain the error.
	ts.push(now, toastError, "critical failure", "Fix the host.")
	if len(ts.queue) != maxToastQueue {
		t.Fatalf("queue len = %d, want %d", len(ts.queue), maxToastQueue)
	}
	foundErr := false
	for _, q := range ts.queue {
		if q.text == "critical failure" {
			foundErr = true
			break
		}
	}
	if !foundErr {
		t.Fatal("error notice was not retained when queue overflowed with info notices")
	}

	// Subsequent info burst must not evict the queued error.
	for i := range 50 {
		ts.push(now, toastInfo, fmt.Sprintf("more-info-%d", i), "")
	}
	foundErr = false
	for _, q := range ts.queue {
		if q.text == "critical failure" {
			foundErr = true
			break
		}
	}
	if !foundErr {
		t.Fatal("queued error was evicted by later info notices")
	}
}

func TestNoticeLinesKeepErrorHeadlineAndDeferHiddenToastExpiry(t *testing.T) {
	be := newFakeBackend()
	clock := now
	m := New(context.Background(), be, Options{Now: func() time.Time { return clock }})
	t.Cleanup(m.Close)

	// 1. A single long error + long hint at narrow width (45 cols) must NEVER drop the error message.
	m.toastErr(&client.UserError{
		Msg:  "cannot reach production-box",
		Hint: "check ssh production-box and verify the remote helper version is installed",
	})
	lines := m.noticeLines(45)
	if len(lines) != noteRows {
		t.Fatalf("noticeLines(45) returned %d lines, want %d", len(lines), noteRows)
	}
	plain := ansi.Strip(lines[0].s) + "\n" + ansi.Strip(lines[1].s)
	if !strings.Contains(plain, "Cannot reach production-box") {
		t.Fatalf("narrow wrapped toast dropped error message:\n%s", plain)
	}
	if !strings.Contains(plain, glyphNext) {
		t.Fatalf("narrow wrapped toast dropped recovery hint:\n%s", plain)
	}

	// 2. Two 2-line toasts pushed together: newest shows first, older waits and does NOT expire unseen.
	m.toasts = toastStack{}
	m.toastNext(toastWarning, "First warning.", "First hint.")
	m.toastNext(toastError, "Second error.", "Second hint.")

	firstFrame := m.noticeLines(80)
	var f1 string
	for _, l := range firstFrame {
		f1 += ansi.Strip(l.s) + "\n"
	}
	if !strings.Contains(f1, "Second error.") {
		t.Fatalf("first frame did not show newest complete toast:\n%s", f1)
	}

	// Expire after toastErrorLife: Second error expires, First warning MUST survive and now render.
	clock = clock.Add(toastErrorLife)
	m.toasts.expire(clock)
	secondFrame := m.noticeLines(80)
	var f2 string
	for _, l := range secondFrame {
		f2 += ansi.Strip(l.s) + "\n"
	}
	if !strings.Contains(f2, "First warning.") || !strings.Contains(f2, "First hint.") {
		t.Fatalf("hidden first toast expired without ever rendering:\n%s", f2)
	}
}

func TestWideCharCellWidthInTruncPathAndInputView(t *testing.T) {
	// 1. truncPath must never overflow cell width or duplicate runes on wide characters.
	got := truncPath("界界界", 5)
	if w := cells(got); w > 5 {
		t.Fatalf("truncPath(%q, 5) = %q (%d cells), want <= 5 cells", "界界界", got, w)
	}
	if got != "界…界" {
		t.Fatalf("truncPath(%q, 5) = %q, want %q", "界界界", got, "界…界")
	}
	if short := truncPath("界界界", 2); cells(short) > 2 {
		t.Fatalf("truncPath(%q, 2) = %q (%d cells), want <= 2 cells", "界界界", short, cells(short))
	}

	// 2. input.view must respect cell width for both focused and unfocused wide strings and keep cursor visible.
	in := newInput("日本語", "")
	unfocused := in.view(4, false)
	if w := cells(unfocused); w > 4 {
		t.Fatalf("unfocused input.view(4) = %q (%d cells), want <= 4 cells", unfocused, w)
	}
	focused := in.view(4, true)
	if w := cells(focused); w > 4 {
		t.Fatalf("focused input.view(4) = %q (%d cells), want <= 4 cells", focused, w)
	}
	if !strings.Contains(focused, "\x1b[7m") {
		t.Fatalf("focused input.view(4) did not render reverse-video cursor: %q", focused)
	}
	if fitted := fit(focused, 4); !strings.Contains(fitted, "\x1b[7m") {
		t.Fatalf("fit(focused, 4) clipped out the cursor cell: %q", fitted)
	}
}
