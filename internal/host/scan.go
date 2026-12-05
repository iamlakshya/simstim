package host

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/iamlakshya/simstim/internal/api"
)

// oscStatus is a session status reported passively by a terminal sequence
// (OSC 7501 or OSC 133).
type oscStatus struct {
	state  string
	reason string
	clear  bool
}

// scanner watches a session's output for signals, without changing it.
// It finds the bell, desktop notifications (OSC 9, OSC 99 and OSC 777),
// progress reports (OSC 9;4), program status sequences (OSC 7501) and shell
// prompt marks (OSC 133). It keeps its state across chunks.
type scanner struct {
	state          int
	osc            []byte
	oscTrunc       bool
	title          string // the last window title (OSC 0 or 2)
	status7501     oscStatus
	cmdExitCode    int
	hasCmdExitCode bool
}

const (
	sNormal = iota
	sEsc
	sOSC
	sOSCEsc
	sCSI       // inside CSI (ESC [ ... 0x40-0x7e)
	sString    // inside DCS, APC, PM or SOS (terminated by ST ESC \, CAN or SUB)
	sStringEsc // after ESC inside a control string
)

// outSignal is something the scanner found.
type outSignal int

const (
	sigBell outSignal = iota + 1
	sigNotify
	sigProgressBusy
	sigProgressDone
	sigTitle
	sigStatus7501
	sigPromptStart
	sigPromptEnd
	sigCmdStart
	sigCmdDone
)

const (
	maxOSC             = 512
	maxStatusReasonLen = 200
)

// feed scans p and calls fn for each signal. After sigTitle, s.title holds the
// new title; after sigStatus7501, s.status7501 holds the parsed status; after
// sigCmdDone, s.cmdExitCode and s.hasCmdExitCode hold the command exit code.
func (s *scanner) feed(p []byte, fn func(outSignal)) {
	for _, c := range p {
		s.feedByte(c, fn)
	}
}

// isControlCancel reports whether b is CAN (0x18) or SUB (0x1a), which abort
// an in-progress CSI, OSC or control string per ECMA-48 / VT500. Shared with
// screen_route.go so both stream consumers cancel sequences identically.
func isControlCancel(b byte) bool {
	return b == 0x18 || b == 0x1a
}

func (s *scanner) resetOSC() {
	s.osc = s.osc[:0]
	s.oscTrunc = false
	s.state = sNormal
}

func (s *scanner) feedByte(c byte, fn func(outSignal)) {
	switch s.state {
	case sNormal:
		switch c {
		case 0x1b:
			s.state = sEsc
		case 0x07:
			fn(sigBell)
		}
	case sEsc:
		s.feedEsc(c)
	case sCSI:
		if c == 0x1b {
			s.state = sEsc
		} else if isControlCancel(c) || (c >= 0x40 && c <= 0x7e) {
			s.state = sNormal
		}
	case sString:
		s.feedString(c)
	case sStringEsc:
		s.feedStringEsc(c, fn)
	case sOSC:
		s.feedOSC(c, fn)
	case sOSCEsc:
		switch {
		case c == '\\':
			s.endOSC(fn)
		case isControlCancel(c):
			s.resetOSC()
		default:
			s.state = sEsc
			s.feedByte(c, fn)
		}
	}
}

func (s *scanner) feedEsc(c byte) {
	switch c {
	case 0x1b:
		s.state = sEsc
	case ']':
		s.state = sOSC
		s.osc = s.osc[:0]
		s.oscTrunc = false
	case '[':
		s.state = sCSI
	case 'P', '_', '^', 'X':
		s.state = sString
	default:
		s.state = sNormal
	}
}

func (s *scanner) feedString(c byte) {
	switch {
	case c == 0x1b:
		s.state = sStringEsc
	case isControlCancel(c):
		s.state = sNormal
	}
}

func (s *scanner) feedStringEsc(c byte, fn func(outSignal)) {
	switch {
	case c == '\\' || isControlCancel(c):
		s.state = sNormal
	default:
		s.state = sEsc
		s.feedByte(c, fn)
	}
}

func (s *scanner) feedOSC(c byte, fn func(outSignal)) {
	switch {
	case c == 0x07:
		s.endOSC(fn)
	case c == 0x1b:
		s.state = sOSCEsc
	case isControlCancel(c):
		s.resetOSC()
	default:
		if len(s.osc) < maxOSC {
			s.osc = append(s.osc, c)
		} else {
			s.oscTrunc = true
		}
	}
}

func (s *scanner) endOSC(fn func(outSignal)) {
	s.state = sNormal
	o := s.osc
	switch {
	case hasPrefix(o, "0;"), hasPrefix(o, "2;"):
		s.title = string(o[2:])
		fn(sigTitle)
	case hasPrefix(o, "9;4;"):
		// OSC 9;4;state;progress. State 0 means done.
		if len(o) > 4 && o[4] == '0' {
			fn(sigProgressDone)
		} else {
			fn(sigProgressBusy)
		}
	case hasPrefix(o, "777;notify"):
		fn(sigNotify)
	case hasPrefix(o, "9;"):
		// iTerm2-style OSC 9;text is a notification. ConEmu uses OSC 9;<number>;…
		// for other commands (for example 9;9 to report the folder), which are not.
		if len(o) > 2 && !conEmuCommand(o[2:]) {
			fn(sigNotify)
		}
	case hasPrefix(o, "99;"):
		// Kitty's notification protocol. "p=?" in the metadata is a capability query.
		meta, _, _ := strings.Cut(string(o[3:]), ";")
		if !strings.Contains(meta, "p=?") {
			fn(sigNotify)
		}
	case hasPrefix(o, "7501;"):
		if st, ok := parseOSC7501(o[5:], s.oscTrunc); ok {
			s.status7501 = st
			fn(sigStatus7501)
		}
	case hasPrefix(o, "133;"):
		s.parseOSC133(o[4:], fn)
	}
}

// parseOSC7501 parses an OSC 7501 Program Status Protocol payload:
// key=value pairs separated by ':' (or ';'), with state=idle|working|done|
// blocked|error|clear and optional kind=permission|question|auth and msg/title.
// A capability query ("?") is ignored.
func parseOSC7501(raw []byte, truncated bool) (oscStatus, bool) {
	body := strings.TrimSpace(string(raw))
	if body == "" || body == "?" {
		return oscStatus{}, false
	}
	pairs := splitOSC7501Pairs(body)
	var rawState, kind, msg, title, id string
	for i, part := range pairs {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		lastTrunc := truncated && i == len(pairs)-1
		switch k {
		case "state":
			rawState = strings.ToLower(v)
		case "kind":
			kind = strings.ToLower(v)
		case "msg":
			if !lastTrunc {
				msg = v
			}
		case "title":
			if !lastTrunc {
				title = v
			}
		case "id":
			id = v
		}
	}
	// Scoped subtask updates (id=<subtask>) do not replace the session-level
	// root status; ignore set and clear uniformly so a subtask never overwrites
	// or stalls the session state.
	if id != "" {
		return oscStatus{}, false
	}
	state, clearState, ok := mapOSC7501State(rawState)
	if !ok {
		return oscStatus{}, false
	}
	if clearState {
		return oscStatus{clear: true}, true
	}
	text := decodeOSC7501Text(msg)
	if text == "" {
		text = decodeOSC7501Text(title)
	}
	return oscStatus{
		state:  state,
		reason: formatOSC7501Reason(state, kind, text),
	}, true
}

func splitOSC7501Pairs(body string) []string {
	colon := strings.IndexByte(body, ':')
	semi := strings.IndexByte(body, ';')
	switch {
	case colon >= 0 && (semi < 0 || colon < semi):
		return strings.Split(body, ":")
	case semi >= 0:
		return strings.Split(body, ";")
	default:
		return []string{body}
	}
}

func mapOSC7501State(raw string) (state string, clearState, ok bool) {
	switch raw {
	case "working":
		return StateWorking, false, true
	case "idle", "done":
		return StateIdle, false, true
	case "blocked":
		return StateNeedsInput, false, true
	case "error":
		return StateErrored, false, true
	case "clear":
		return "", true, true
	default:
		return "", false, false
	}
}

func formatOSC7501Reason(state, kind, text string) string {
	switch state {
	case StateNeedsInput:
		k := api.CleanText(kind, 32)
		switch {
		case k != "" && text != "":
			return api.CleanText(k+": "+text, maxStatusReasonLen)
		case k != "":
			return k
		default:
			return text
		}
	case StateErrored:
		return text
	default:
		return ""
	}
}

// decodeOSC7501Text decodes a base64-encoded UTF-8 OSC 7501 msg or title field,
// falling back to plain text when the value is not valid printable base64, and
// cleans the result for safe display.
func decodeOSC7501Text(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if decoded, ok := tryDecodeBase64Text(raw); ok {
		return api.CleanText(decoded, maxStatusReasonLen)
	}
	return api.CleanText(raw, maxStatusReasonLen)
}

func tryDecodeBase64Text(raw string) (string, bool) {
	if len(raw) < 4 || len(raw)%4 == 1 {
		return "", false
	}
	urlSafe, padded := false, false
	for i := range len(raw) {
		c := raw[i]
		switch {
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/':
		case c == '-' || c == '_':
			urlSafe = true
		case c == '=':
			padded = true
		default:
			return "", false
		}
	}
	enc := base64.RawStdEncoding
	switch {
	case urlSafe && padded:
		enc = base64.URLEncoding
	case urlSafe:
		enc = base64.RawURLEncoding
	case padded:
		enc = base64.StdEncoding
	}
	b, err := enc.DecodeString(raw)
	if err != nil || len(b) == 0 || !utf8.Valid(b) {
		return "", false
	}
	s := string(b)
	for _, r := range s {
		if !unicode.IsPrint(r) && (!padded || (r != '\n' && r != '\r' && r != '\t')) {
			return "", false
		}
	}
	return s, true
}

// parseOSC133 parses FinalTerm shell integration prompt marks (A, B, C, D[;exit]).
func (s *scanner) parseOSC133(raw []byte, fn func(outSignal)) {
	mark, args, _ := strings.Cut(string(raw), ";")
	switch strings.TrimSpace(mark) {
	case "A":
		fn(sigPromptStart)
	case "B":
		fn(sigPromptEnd)
	case "C":
		fn(sigCmdStart)
	case "D":
		codeStr, _, _ := strings.Cut(args, ";")
		codeStr = strings.TrimSpace(codeStr)
		s.cmdExitCode = 0
		s.hasCmdExitCode = false
		if codeStr != "" {
			if n, err := strconv.Atoi(codeStr); err == nil {
				s.cmdExitCode = n
				s.hasCmdExitCode = true
			}
		}
		fn(sigCmdDone)
	}
}

func hasPrefix(b []byte, p string) bool {
	return len(b) >= len(p) && string(b[:len(p)]) == p
}

// conEmuCommand reports whether an OSC 9 payload (after "9;") is a ConEmu
// numeric command such as "9;/path", rather than notification text.
func conEmuCommand(p []byte) bool {
	isDigit := p[0] >= '0' && p[0] <= '9'
	return isDigit && (len(p) == 1 || p[1] == ';')
}
