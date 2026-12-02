package api

import (
	"strings"
	"testing"
)

// A restore result prints on one line. A failure with a hint gets a
// second line that says what to try, for `host restore` and the boot log.
func TestRestoreResultText(t *testing.T) {
	ok := RestoreResult{ID: "abc12345", Name: "app", Action: "restored", Why: "resumed its own session s1"}
	if got, want := ok.Text(), "abc12345   app                  restored  resumed its own session s1\n"; got != want {
		t.Errorf("Text() = %q, want %q", got, want)
	}
	failed := RestoreResult{ID: "abc12345", Name: "app", Action: "failed", Why: "app did not start again", Hint: "Start a new session."}
	want := "abc12345   app                  failed    app did not start again\n    Try: Start a new session.\n"
	if got := failed.Text(); got != want {
		t.Errorf("Text() = %q, want %q", got, want)
	}
	failedNoHint := RestoreResult{ID: "abc12345", Name: "app", Action: "failed", Why: "systemd-run: exit status 1"}
	gotNoHint := failedNoHint.Text()
	if !strings.Contains(gotNoHint, "\n    Try: ") {
		t.Errorf("failed RestoreResult without Hint omitted fallback Try: line: %q", gotNoHint)
	}
}

func TestRestoreResultTextCleansControlsAndRIS(t *testing.T) {
	evil := RestoreResult{
		ID:     "id\x1bc1",
		Name:   "bad\x1bc\x1b[31mname\x07\u202e",
		Action: "failed\r\n",
		Why:    "reason\x1b]0;title\x07\x9b2J",
		Hint:   "Try\x1bcagain\nnext",
	}
	got := evil.Text()
	for _, bad := range []string{"\x1b", "\x07", "\x9b", "\u202e", "\r"} {
		if strings.Contains(got, bad) {
			t.Errorf("RestoreResult.Text() leaked control sequence %q: %q", bad, got)
		}
	}
	// Only the two intentional line-ending newlines should appear.
	if lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n"); len(lines) != 2 {
		t.Errorf("RestoreResult.Text() produced %d lines, want 2: %q", len(lines), got)
	}
}
