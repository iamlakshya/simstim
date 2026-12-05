package main

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// run follows the script, one line at a time.
func (t *term) run(in io.Reader) error {
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		verb, rest, _ := strings.Cut(line, " ")
		if err := t.do(verb, rest); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read the script: %w", err)
	}
	return nil
}

func (t *term) do(verb, rest string) error {
	switch verb {
	case "send":
		s, tail, err := parseQuotedAndTail(rest)
		if err != nil || tail != "" {
			return &exitError{code: 2, msg: fmt.Sprintf("bad send %q", rest), hint: `Use a Go-quoted string, for example: send "hello\r".`}
		}
		if _, err := t.ptmx.Write([]byte(s)); err != nil {
			return fmt.Errorf("send: write to terminal: %w", err)
		}
	case "type":
		return t.typeText(rest)
	case "sleep":
		arg := strings.TrimSpace(rest)
		d, err := time.ParseDuration(arg)
		if err != nil || d < 0 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad sleep duration %q", rest), hint: "Pass a non-negative Go duration, for example: sleep 500ms."}
		}
		time.Sleep(d)
	case "wait", "expect":
		return t.wait(verb, rest)
	case "shot":
		if strings.TrimSpace(rest) != "" {
			return &exitError{code: 2, msg: fmt.Sprintf("unexpected arguments for shot: %q", rest), hint: "Write shot on its own line with no arguments."}
		}
		fmt.Fprint(t.stdout(), "----\n"+t.screen()+"----\n")
	case "record":
		return t.record(rest)
	case "save":
		path := strings.TrimSpace(rest)
		if path == "" {
			return &exitError{code: 2, msg: "save requires an output path", hint: "Pass a file path, for example: save out.svg."}
		}
		return t.save(path)
	default:
		return &exitError{code: 2, msg: fmt.Sprintf("unknown script command %q", verb), hint: ttyshotScriptHint}
	}
	return nil
}

// typeText types "text" [delay] one key at a time, as a person types.
func (t *term) typeText(rest string) error {
	text, tail, err := parseQuotedAndTail(rest)
	if err != nil {
		return &exitError{code: 2, msg: fmt.Sprintf("bad type %q: %v", rest, err), hint: `Pass a Go-quoted string and optional delay, for example: type "hello" 70ms.`}
	}
	delay := 70 * time.Millisecond
	if tail != "" {
		d, perr := time.ParseDuration(tail)
		if perr != nil || d < 0 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad type delay %q", tail), hint: `Pass a non-negative Go duration, for example: type "hello" 70ms.`}
		}
		delay = d
	}
	for _, r := range text {
		if _, err := t.ptmx.Write([]byte(string(r))); err != nil {
			return fmt.Errorf("type: write to terminal: %w", err)
		}
		time.Sleep(delay)
	}
	return nil
}

// wait waits until the screen matches "regex" [timeout]; expect checks once.
func (t *term) wait(verb, rest string) error {
	pat, tail, err := parseQuotedAndTail(rest)
	if err != nil {
		return &exitError{code: 2, msg: fmt.Sprintf("bad pattern %q", rest), hint: `Pass a Go-quoted regular expression, for example: wait "ready" 5s.`}
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return &exitError{code: 2, msg: fmt.Sprintf("bad pattern %q: %v", pat, err), hint: "Fix the regular expression syntax and try again."}
	}
	timeout := 10 * time.Second
	if verb == "expect" {
		timeout = 0
	}
	if tail != "" {
		d, perr := time.ParseDuration(tail)
		if perr != nil || d < 0 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad %s timeout %q", verb, tail), hint: fmt.Sprintf(`Pass a non-negative Go duration, for example: %s "ready" 5s.`, verb)}
		}
		timeout = d
	}
	deadline := time.Now().Add(timeout)
	for !re.MatchString(t.screen()) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	switch {
	case !re.MatchString(t.screen()):
		fmt.Fprintf(t.stdout(), "FAIL %s %q\n%s", verb, pat, t.screen())
		t.failed = true
	case verb == "expect":
		fmt.Fprintf(t.stdout(), "PASS %q\n", pat)
	}
	return nil
}

// record handles record start, and record save <picture.svg> [<cast>] [hold].
func (t *term) record(rest string) error {
	args := strings.Fields(rest)
	if len(args) == 0 {
		return &exitError{code: 2, msg: fmt.Sprintf("bad record %q", rest), hint: "Use record start or record save <out.svg> [out.cast] [hold]."}
	}
	switch args[0] {
	case "start":
		if len(args) != 1 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad record %q", rest), hint: "Write record start with no extra arguments."}
		}
		t.recMu.Lock()
		prev := t.rec
		t.rec = nil
		t.recMu.Unlock()
		if prev != nil {
			prev.stopAndWait()
		}
		next := startRecording(t.emu, &t.mu)
		t.recMu.Lock()
		t.rec = next
		t.recMu.Unlock()
		return nil
	case "save":
		if len(args) < 2 || len(args) > 4 {
			return &exitError{code: 2, msg: fmt.Sprintf("bad record %q", rest), hint: "Use record save <out.svg> [out.cast] [hold]."}
		}
		cast, hold, err := parseRecordSaveArgs(args[2:])
		if err != nil {
			return &exitError{code: 2, msg: fmt.Sprintf("bad record %q: %v", rest, err), hint: "Use record save <out.svg> [out.cast] [hold] with a non-negative hold duration."}
		}
		t.recMu.Lock()
		r := t.rec
		t.rec = nil
		t.recMu.Unlock()
		if r == nil {
			return &exitError{code: 2, msg: "record save without an active recording", hint: "Call record start before record save."}
		}
		truncated, err := r.save(args[1], cast, t.cols, t.rows, hold)
		if err != nil {
			return err
		}
		if truncated && cast != "" {
			fmt.Fprintf(t.stderr(), "ttyshot: recording output exceeded %d MiB; cast %s was truncated\n", maxCastBytes>>20, cast)
		}
		return nil
	default:
		return &exitError{code: 2, msg: fmt.Sprintf("bad record %q", rest), hint: "Use record start or record save <out.svg> [out.cast] [hold]."}
	}
}

// parseQuotedAndTail extracts a leading Go-quoted string from rest using
// strconv.QuotedPrefix and returns the unquoted string plus any trimmed
// trailing argument separated by whitespace.
func parseQuotedAndTail(rest string) (string, string, error) {
	s := strings.TrimSpace(rest)
	prefix, err := strconv.QuotedPrefix(s)
	if err != nil {
		return "", "", fmt.Errorf("quoted string: %w", err)
	}
	text, err := strconv.Unquote(prefix)
	if err != nil {
		return "", "", fmt.Errorf("unquote string: %w", err)
	}
	tail := s[len(prefix):]
	if tail != "" && tail[0] != ' ' && tail[0] != '\t' {
		return "", "", fmt.Errorf("unexpected trailing text %q after quoted string", tail)
	}
	return text, strings.TrimSpace(tail), nil
}

func parseRecordSaveArgs(extra []string) (cast string, hold time.Duration, err error) {
	hold = 2 * time.Second
	seenHold := false
	for _, a := range extra {
		if d, derr := time.ParseDuration(a); derr == nil {
			if seenHold {
				return "", 0, fmt.Errorf("duplicate hold duration %q", a)
			}
			if d < 0 {
				return "", 0, fmt.Errorf("negative hold duration %q", a)
			}
			hold = d
			seenHold = true
			continue
		}
		if cast != "" {
			return "", 0, fmt.Errorf("unexpected extra argument %q", a)
		}
		cast = a
	}
	return cast, hold, nil
}
