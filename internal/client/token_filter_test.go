package client

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestTokenStreamFilterRedactsAndCaptures(t *testing.T) {
	tok := "sk-ant-oat01-AbCdEf0123456789_xyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	input := "Opening browser to sign in...\r\n" +
		"\x1b[32m✓ Long-lived authentication token created successfully!\x1b[0m\r\n" +
		"Your OAuth token (valid for 1 year):\r\n\r\n" +
		"\x1b[1m" + tok + "\x1b[0m\r\n\r\n" +
		"Store this token securely.\r\n" +
		"export CLAUDE_CODE_OAUTH_TOKEN=" + tok + "\r\n"

	// Feed 1 byte at a time to exercise every chunk boundary.
	var out bytes.Buffer
	f := NewTokenStreamFilter("sk-ant-oat01-", &out)
	for i := range len(input) {
		if _, err := f.Write([]byte{input[i]}); err != nil {
			t.Fatal(err)
		}
	}
	f.Flush()

	gotTok, ok := f.Token()
	if !ok || string(gotTok) != tok {
		t.Fatalf("Token() = (%q, %v), want %q", string(gotTok), ok, tok)
	}
	shown := out.String()
	if strings.Contains(shown, "sk-ant-oat01-") || strings.Contains(shown, "AbCdEf0123456789") {
		t.Fatalf("token leaked to terminal output:\n%s", shown)
	}
	if !strings.Contains(shown, "Opening browser to sign in...") || !strings.Contains(shown, "Store this token securely.") {
		t.Fatalf("non-secret prompts missing from output:\n%s", shown)
	}
	if strings.Count(shown, tokenRedactedNotice) != 2 {
		t.Fatalf("redacted notice count = %d, want 2:\n%s", strings.Count(shown, tokenRedactedNotice), shown)
	}

	f.Clear()
	if _, ok := f.Token(); ok {
		t.Fatal("Clear() did not wipe captured token")
	}
}

func TestTokenStreamFilterWrappedLines(t *testing.T) {
	part1 := "sk-ant-oat01-AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555FFFF6666GGGG7777"
	part2 := "HHHH8888_ijkl-9999MNOP0000"
	want := part1 + part2

	input := "Your OAuth token:\r\n" +
		"  " + part1 + "\r\n" +
		"  " + part2 + "\r\n" +
		"Store this token securely.\r\n"

	var out bytes.Buffer
	f := NewTokenStreamFilter("sk-ant-oat01-", &out)
	_, _ = f.Write([]byte(input))
	f.Flush()

	got, ok := f.Token()
	if !ok || string(got) != want {
		t.Fatalf("wrapped Token() = (%q, %v), want %q", string(got), ok, want)
	}
	shown := out.String()
	if strings.Contains(shown, "AAAA1111") || strings.Contains(shown, "HHHH8888") {
		t.Fatalf("wrapped token leaked:\n%s", shown)
	}
	if !strings.Contains(shown, "\r\nStore this token securely.") {
		t.Fatalf("following prose missing preserved CRLF:\n%q", shown)
	}
}

func TestTokenStreamFilterShortWrappedTails(t *testing.T) {
	// Realistic 108-character Claude OAuth token ending with uppercase "AA".
	base93 := "AbCdEf0123456789_xyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz0123456789"
	tokAA := "sk-ant-oat01-" + base93 + "AA"
	if len(tokAA) != 108 {
		t.Fatalf("test token length = %d, want 108", len(tokAA))
	}

	cases := []struct {
		name   string
		tok    string
		split  int
		cols   int
		indent string
	}{
		{name: "106-col wrap AA tail", tok: tokAA, split: 106, cols: 106},
		{name: "107-col wrap single A tail", tok: tokAA, split: 107, cols: 107},
		{name: "104-col wrap Title-case tail", tok: "sk-ant-oat01-" + base93[:91] + "Abcd", split: 104, cols: 104},
		{name: "104-col wrap lowercase tail no cols", tok: "sk-ant-oat01-" + base93[:91] + "abcd", split: 104, cols: 0},
		{name: "indented box wrap QAA tail", tok: "sk-ant-oat01-" + base93[:92] + "QAA", split: 105, cols: 120, indent: "  "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			part1 := tc.tok[:tc.split]
			part2 := tc.tok[tc.split:]
			input := "Your OAuth token:\r\n" +
				tc.indent + part1 + "\r\n" +
				tc.indent + part2 + "\r\n" +
				"Store this token securely.\r\n"

			var out bytes.Buffer
			f := NewTokenStreamFilter("sk-ant-oat01-", &out)
			if tc.cols > 0 {
				f.SetCols(tc.cols)
			}
			_, _ = f.Write([]byte(input))
			f.Flush()

			got, ok := f.Token()
			if !ok || string(got) != tc.tok {
				t.Fatalf("Token() = (%q, %v), want %q", string(got), ok, tc.tok)
			}
			shown := out.String()
			wantOut := "Your OAuth token:\r\n" + tc.indent + tokenRedactedNotice + "\r\nStore this token securely.\r\n"
			if shown != wantOut {
				t.Fatalf("terminal output = %q, want %q (possible tail leak or dropped CR)", shown, wantOut)
			}
		})
	}
}

func TestTokenStreamFilterDuplicateOnNextLine(t *testing.T) {
	tok := "sk-ant-oat01-1234567890abcdefghij1234567890"
	input := tok + "\r\n" + tok + "\r\n"
	var out bytes.Buffer
	f := NewTokenStreamFilter("sk-ant-oat01-", &out)
	_, _ = f.Write([]byte(input))
	f.Flush()

	got, ok := f.Token()
	if !ok || string(got) != tok {
		t.Fatalf("Token() = (%q, %v), want %q", string(got), ok, tok)
	}
	if strings.Contains(out.String(), "1234567890") {
		t.Fatalf("second copy leaked: %q", out.String())
	}
}

func TestTokenStreamFilterIdleFlushAndShortFalsePositive(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	// An immediate FlushIdle right after a chunk split inside the first 1-2
	// prefix bytes must not break prefix matching or leak the token.
	t.Run("chunk split inside prefix resists immediate FlushIdle", func(t *testing.T) {
		tok := "sk-ant-oat01-SplitPrefixSecret_0123456789abcdefghijkl"
		var out bytes.Buffer
		f := NewTokenStreamFilter("sk-ant-oat01-", &out)
		f.now = func() time.Time { return now }

		_, _ = f.Write([]byte("Token: sk"))
		// Ticker fires microseconds later before the next PTY read arrives.
		now = now.Add(10 * time.Millisecond)
		f.FlushIdle(tokenIdleFlushDelay)
		if strings.Contains(out.String(), "sk") {
			t.Fatalf("FlushIdle prematurely emitted prefix bytes: %q", out.String())
		}

		_, _ = f.Write([]byte(tok[2:] + "\r\n"))
		f.Flush()
		got, ok := f.Token()
		if !ok || string(got) != tok {
			t.Fatalf("Token() = (%q, %v), want %q", string(got), ok, tok)
		}
		if strings.Contains(out.String(), "SplitPrefixSecret") || strings.Contains(out.String(), "sk-ant-oat01-") {
			t.Fatalf("token leaked after FlushIdle: %q", out.String())
		}
	})

	// After minIdle of genuine quiet time, a trailing "s" on an interactive
	// prompt flushes cleanly, and tokens under min length are still rejected.
	t.Run("genuine idle flushes prompt char and rejects short token", func(t *testing.T) {
		var out bytes.Buffer
		f := NewTokenStreamFilter("sk-ant-oat01-", &out)
		f.now = func() time.Time { return now }

		_, _ = f.Write([]byte("Press enter or s"))
		f.FlushIdle(tokenIdleFlushDelay)
		if out.String() != "Press enter or " {
			t.Fatalf("FlushIdle flushed before minIdle elapsed: %q", out.String())
		}
		now = now.Add(tokenIdleFlushDelay)
		f.FlushIdle(tokenIdleFlushDelay)
		if out.String() != "Press enter or s" {
			t.Fatalf("FlushIdle did not flush trailing 's' after minIdle: %q", out.String())
		}
		_, _ = f.Write([]byte("\r\nsk-ant-oat01-tooshort\r\n"))
		f.Flush()
		if _, ok := f.Token(); ok {
			t.Fatal("short token under min length was accepted")
		}
	})
}

func TestRunTokenLoginPTYEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PTY test requires unix")
	}
	tok := "sk-ant-oat01-PTYCaptureTest_0123456789abcdefghijklmnopqrstuvwxyz"
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-claude")
	body := `#!/bin/sh
printf 'Open https://claude.ai/oauth/authorize in your browser\r\n'
printf 'Press enter to continue...\r\n'
IFS= read -r _line
printf '\033[32m✓ Long-lived authentication token created successfully!\033[0m\r\n'
printf 'Your OAuth token (valid for 1 year):\r\n'
printf '%s\r\n' '` + tok[:44] + `'
printf '%s\r\n' '` + tok[44:] + `'
printf 'Store this token securely.\r\n'
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}

	// Keep the write end of stdin open to verify RunTokenLogin never hangs on
	// stdin after the child exits.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = pw.Close()
		_ = pr.Close()
	}()
	if _, err := pw.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var out bytes.Buffer
	got, err := RunTokenLogin(ctx, []string{script}, "sk-ant-oat01-", pr, &out)
	if err != nil {
		t.Fatalf("RunTokenLogin: %v", err)
	}
	if string(got) != tok {
		t.Fatalf("captured token = %q, want %q", string(got), tok)
	}
	shown := out.String()
	if strings.Contains(shown, "sk-ant-oat01-") || strings.Contains(shown, "PTYCaptureTest") {
		t.Fatalf("PTY output leaked token:\n%s", shown)
	}
	if !strings.Contains(shown, "https://claude.ai/oauth/authorize") || !strings.Contains(shown, tokenRedactedNotice) {
		t.Fatalf("PTY output missing prompt or redaction:\n%s", shown)
	}
}
