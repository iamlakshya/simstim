package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseQuotedAndTailEscapedQuotes(t *testing.T) {
	text, tail, err := parseQuotedAndTail(`"say \" hello" 70ms`)
	if err != nil {
		t.Fatalf("parseQuotedAndTail: %v", err)
	}
	if text != `say " hello` || tail != "70ms" {
		t.Fatalf("got (%q, %q), want (%q, %q)", text, tail, `say " hello`, "70ms")
	}

	text, tail, err = parseQuotedAndTail(`"plain"`)
	if err != nil || text != "plain" || tail != "" {
		t.Fatalf("plain = (%q, %q, %v)", text, tail, err)
	}

	if _, _, err := parseQuotedAndTail(`"bad"trailing`); err == nil {
		t.Fatal("expected error for trailing text without whitespace")
	}
}

func TestScriptValidationAndWriteErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PTY tests require POSIX")
	}
	cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", "cat")
	tm, err := start(cmd, 80, 24)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer tm.close()

	var stdout, stderr bytes.Buffer
	tm.out = &stdout
	tm.errOut = &stderr

	badScripts := []string{
		"sleep bogus",
		"sleep -1s",
		`type "hi" bogus`,
		`type "hi" -5ms`,
		`wait "hi" bogus`,
		`expect "hi" nope`,
		"unknownverb arg",
		"record save out.svg",
		"record start extra",
		"save",
	}
	for _, line := range badScripts {
		err := tm.run(strings.NewReader(line + "\n"))
		var ee *exitError
		if !errors.As(err, &ee) || ee.code != 2 {
			t.Errorf("script %q = %v, want exitError(2)", line, err)
		}
	}

	// Escaped quote inside type and wait parses cleanly and matches output.
	script := "type \"say \\\" hello\\r\" 1ms\nwait \"say \\\" hello\" 2s\n"
	if err := tm.run(strings.NewReader(script)); err != nil {
		t.Fatalf("escaped-quote script failed: %v", err)
	}
	if tm.failed {
		t.Fatalf("escaped-quote wait failed:\n%s", stdout.String())
	}

	// Repeated record start stops and joins the earlier recording without racing.
	if err := tm.do("record", "start"); err != nil {
		t.Fatalf("first record start: %v", err)
	}
	tm.recMu.Lock()
	firstRec := tm.rec
	tm.recMu.Unlock()
	if err := tm.do("record", "start"); err != nil {
		t.Fatalf("second record start: %v", err)
	}
	select {
	case <-firstRec.done:
	case <-time.After(time.Second):
		t.Fatal("first recording goroutine was not stopped when replaced by second record start")
	}

	// Leaving the second recording active must be stopped cleanly by tm.close(),
	// and subsequent writes to the closed PTY must return errors instead of being dropped.
	tm.recMu.Lock()
	secondRec := tm.rec
	tm.recMu.Unlock()
	tm.close()
	select {
	case <-secondRec.done:
	case <-time.After(time.Second):
		t.Fatal("active recording goroutine was not stopped by close()")
	}
	if err := tm.do("send", `"after-close"`); err == nil {
		t.Error("send after close returned nil, want write error")
	}
	if err := tm.do("type", `"x" 1ms`); err == nil {
		t.Error("type after close returned nil, want write error")
	}
}

func TestRunCLIErrorsIncludeTryHint(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Missing command -> exit 2 with Try: hint.
	if code := runCLI(nil, strings.NewReader(""), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "Try:") {
		t.Fatalf("no command = %d, stderr=%q", code, stderr.String())
	}

	// Invalid dimensions -> exit 2 with Try: hint.
	stderr.Reset()
	if code := runCLI([]string{"-cols", "0", "--", "true"}, strings.NewReader(""), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "Try:") {
		t.Fatalf("bad cols = %d, stderr=%q", code, stderr.String())
	}

	// Missing script file -> exit 2 with Try: hint.
	stderr.Reset()
	missingScript := filepath.Join(t.TempDir(), "nope.tape")
	if code := runCLI([]string{"-script", missingScript, "--", "true"}, strings.NewReader(""), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "Try:") {
		t.Fatalf("missing script = %d, stderr=%q", code, stderr.String())
	}

	if runtime.GOOS == "windows" {
		return
	}

	// Script error via -script file -> exit 2 with Try: hint, and file is closed cleanly.
	stderr.Reset()
	badScript := filepath.Join(t.TempDir(), "bad.tape")
	if err := os.WriteFile(badScript, []byte("bogusverb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runCLI([]string{"-script", badScript, "--", "/bin/sh", "-c", "cat"}, strings.NewReader(""), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "Try:") {
		t.Fatalf("bad script = %d, stderr=%q", code, stderr.String())
	}
}

func TestCloseDoesNotDeadlockWithRecordingWhenChildIgnoresReplies(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PTY tests require POSIX")
	}
	// Spawn a child that continuously emits terminal DA/DSR queries without
	// reading its stdin so the PTY input buffer fills and emu.Write stalls
	// holding tm.mu until close() kills the child and closes ptmx.
	cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c",
		`stty raw -echo 2>/dev/null || true; while printf '\033[c\033[6n\033[c\033[6n\033[c\033[6n\033[c\033[6n'; do :; done`)
	tm, err := start(cmd, 80, 24)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := tm.do("record", "start"); err != nil {
		tm.close()
		t.Fatalf("record start: %v", err)
	}
	// Let the child saturate the PTY reply buffer so pump() holds tm.mu.
	time.Sleep(150 * time.Millisecond)

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		tm.close()
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		_ = tm.ptmx.Close()
		t.Fatal("tm.close() deadlocked with active recording while child ignored terminal replies")
	}
}
