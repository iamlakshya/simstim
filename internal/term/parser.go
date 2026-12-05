// Package term understands just enough of a terminal byte stream to keep the
// user's terminal clean: it tracks the modes a session turns on, builds the
// sequences that reset or restore them, and removes terminal queries from
// replayed history. It never changes live bytes.
package term

import "bytes"

// Kind is the kind of a token.
type Kind int

// Token kinds.
const (
	Text   Kind = iota // printable text and C0 controls
	CSI                // ESC [ … final
	OSC                // ESC ] … BEL or ST
	DCS                // ESC P … ST
	StrSeq             // APC, PM or SOS: ESC _ / ESC ^ / ESC X … ST
	Esc                // other two- or three-byte ESC sequences
)

// Token is one complete piece of the stream.
type Token struct {
	Kind Kind
	Raw  []byte // the exact bytes, including introducer and terminator
	// For CSI:
	Prefix       byte   // '?', '>', '<' or '=' (0 if none)
	Params       []byte // parameter bytes after the prefix
	Intermediate []byte
	Final        byte
	// For OSC, DCS and string sequences: the payload without introducer and terminator.
	Payload []byte
}

// Parser splits a stream into tokens. It keeps incomplete sequences across calls.
type Parser struct {
	buf []byte
}

const maxSeq = 64 << 10 // a sequence longer than this is passed through as text

// Feed adds p and calls fn for every complete token. Incomplete sequences stay
// buffered until the next call.
func (ps *Parser) Feed(p []byte, fn func(Token)) {
	b, buffered := ps.prepare(p)
	i := 0
	textStart := 0
	nextST := -1 // index of the next ST ("\x1b\\") in b, or -2 when none remains
	for i < len(b) {
		next := bytes.IndexByte(b[i:], 0x1b)
		if next < 0 {
			i = len(b)
			break
		}
		i += next
		n, tok, ok := parseEsc(b, i, &nextST)
		if !ok {
			if len(b)-i > maxSeq {
				// Give up on a runaway sequence: treat the ESC as text.
				i++
				continue
			}
			break // incomplete; keep it for the next call
		}
		if tok.Kind == Text {
			i += n
			continue
		}
		if i > textStart {
			fn(Token{Kind: Text, Raw: b[textStart:i]})
		}
		fn(tok)
		i += n
		textStart = i
	}
	if i >= len(b) {
		if len(b) > textStart {
			fn(Token{Kind: Text, Raw: b[textStart:]})
		}
		ps.finish(b, len(b), buffered)
		return
	}
	if i > textStart {
		fn(Token{Kind: Text, Raw: b[textStart:i]})
	}
	ps.finish(b, i, buffered)
}

func (ps *Parser) prepare(p []byte) ([]byte, bool) {
	if len(ps.buf) == 0 {
		return p, false
	}
	ps.buf = append(ps.buf, p...)
	return ps.buf, true
}

func (ps *Parser) finish(b []byte, i int, buffered bool) {
	if i >= len(b) {
		if buffered {
			ps.buf = ps.buf[:0]
		}
		return
	}
	if buffered {
		n := copy(ps.buf, b[i:])
		ps.buf = ps.buf[:n]
		return
	}
	ps.buf = append(ps.buf[:0], b[i:]...)
}

// feedTracker advances the parser over p and delivers only the complete tokens
// a Tracker cares about, skipping text spans and untracked CSI sequences
// without constructing Token values or making indirect callbacks.
func (ps *Parser) feedTracker(p []byte, t *Tracker) {
	b, buffered := ps.prepare(p)
	i := 0
	nextST := -1
	for i < len(b) {
		next := bytes.IndexByte(b[i:], 0x1b)
		if next < 0 {
			i = len(b)
			break
		}
		i += next
		if i+1 >= len(b) {
			break
		}
		if b[i+1] == '[' {
			n, complete := feedTrackerCSI(b[i:], t)
			if !complete {
				if len(b)-i > maxSeq {
					i++
					continue
				}
				break
			}
			i += n
			continue
		}
		n, tok, ok := parseEsc(b, i, &nextST)
		if !ok {
			if len(b)-i > maxSeq {
				i++
				continue
			}
			break
		}
		switch tok.Kind {
		case OSC:
			t.oscToken(tok)
		case Esc:
			t.escToken(tok)
		default:
		}
		i += n
	}
	ps.finish(b, i, buffered)
}

func feedTrackerCSI(b []byte, t *Tracker) (int, bool) {
	limit := min(len(b), maxSeq)
	j := 2
	var prefix byte
	if j < limit && (b[j] == '?' || b[j] == '>' || b[j] == '<' || b[j] == '=') {
		prefix = b[j]
		j++
	}
	ps := j
	for j < limit && b[j] >= 0x30 && b[j] <= 0x3f {
		j++
	}
	is := j
	for j < limit && b[j] >= 0x20 && b[j] <= 0x2f {
		j++
	}
	if j >= limit {
		return 0, false
	}
	final := b[j]
	if final < 0x40 || final > 0x7e {
		return j, true
	}
	switch final {
	case 'h', 'l', 'u', 'q', 'r', 'p':
		t.csiToken(Token{Kind: CSI, Prefix: prefix, Params: b[ps:is], Intermediate: b[is:j], Final: final})
	case 'm', 'n':
		if prefix == '>' {
			t.csiToken(Token{Kind: CSI, Prefix: prefix, Params: b[ps:is], Intermediate: b[is:j], Final: final})
		}
	}
	return j + 1, true
}

func findST(b []byte, from int, nextST *int) int {
	if *nextST == -2 {
		return -1
	}
	if *nextST >= from {
		return *nextST
	}
	rel := bytes.Index(b[from:], []byte{0x1b, '\\'})
	if rel < 0 {
		*nextST = -2
		return -1
	}
	*nextST = from + rel
	return *nextST
}

// Pending reports whether an incomplete sequence is buffered.
func (ps *Parser) Pending() bool { return len(ps.buf) > 0 }

// Flush returns any buffered bytes as text, and empties the buffer.
func (ps *Parser) Flush() []byte {
	if len(ps.buf) == 0 {
		return nil
	}
	b := append([]byte(nil), ps.buf...)
	ps.buf = ps.buf[:0]
	return b
}

// parseEsc parses one sequence starting at b[start] == ESC.
// It returns the length, the token and whether the sequence was complete.
func parseEsc(b []byte, start int, nextST *int) (int, Token, bool) {
	sub := b[start:]
	if len(sub) < 2 {
		return 0, Token{}, false
	}
	switch sub[1] {
	case '[':
		return parseCSI(sub)
	case ']':
		return parseOSC(sub)
	case 'P':
		return parseSTString(b, start, DCS, nextST)
	case '_', '^', 'X':
		return parseSTString(b, start, StrSeq, nextST)
	default:
		// ESC with intermediates (0x20–0x2f) then a final byte, or a simple ESC x.
		limit := min(len(sub), maxSeq)
		j := 1
		for j < limit && sub[j] >= 0x20 && sub[j] <= 0x2f {
			j++
		}
		if j >= limit {
			return 0, Token{}, false
		}
		if sub[j] == 0x1b {
			return j, Token{Kind: Text, Raw: sub[:j]}, true
		}
		return j + 1, Token{Kind: Esc, Raw: sub[:j+1], Final: sub[j], Intermediate: sub[1:j]}, true
	}
}

func parseCSI(b []byte) (int, Token, bool) {
	limit := min(len(b), maxSeq)
	j := 2
	t := Token{Kind: CSI}
	if j < limit && (b[j] == '?' || b[j] == '>' || b[j] == '<' || b[j] == '=') {
		t.Prefix = b[j]
		j++
	}
	ps := j
	for j < limit && b[j] >= 0x30 && b[j] <= 0x3f {
		j++
	}
	t.Params = b[ps:j]
	is := j
	for j < limit && b[j] >= 0x20 && b[j] <= 0x2f {
		j++
	}
	t.Intermediate = b[is:j]
	if j >= limit {
		return 0, Token{}, false
	}
	if b[j] < 0x40 || b[j] > 0x7e {
		return j, Token{Kind: Text, Raw: b[:j]}, true
	}
	t.Final = b[j]
	t.Raw = b[:j+1]
	return j + 1, t, true
}

// parseOSC parses an OSC string that ends with BEL or ST (ESC \).
// An OSC string also ends at any other ESC, as a terminal ends it: the ESC
// then starts the next token, so an OSC token never holds a second sequence.
func parseOSC(b []byte) (int, Token, bool) {
	limit := min(len(b), maxSeq)
	for j := 2; j < limit; j++ {
		switch b[j] {
		case 0x07:
			return j + 1, Token{Kind: OSC, Raw: b[:j+1], Payload: b[2:j]}, true
		case 0x1b:
			if j+1 >= len(b) {
				return 0, Token{}, false
			}
			if b[j+1] == '\\' {
				if j+2 > maxSeq {
					return 0, Token{}, false
				}
				return j + 2, Token{Kind: OSC, Raw: b[:j+2], Payload: b[2:j]}, true
			}
			return j, Token{Kind: OSC, Raw: b[:j], Payload: b[2:j]}, true
		}
	}
	return 0, Token{}, false
}

// parseSTString parses a DCS or string sequence (APC, PM, SOS) ending with ST (ESC \).
func parseSTString(b []byte, start int, kind Kind, nextST *int) (int, Token, bool) {
	st := findST(b, start+2, nextST)
	if st < 0 {
		return 0, Token{}, false
	}
	n := st + 2 - start
	if n > maxSeq {
		return 0, Token{}, false
	}
	return n, Token{Kind: kind, Raw: b[start : st+2], Payload: b[start+2 : st]}, true
}

// Ints parses semicolon-separated decimal parameters. Missing values are -1.
// Colon sub-parameters are cut off (only the main value is kept).
func Ints(params []byte) []int {
	return appendInts(nil, params)
}

func appendInts(out []int, params []byte) []int {
	cur, have, sub := 0, false, false
	for _, c := range params {
		switch {
		case c == ';':
			if have {
				out = append(out, cur)
			} else {
				out = append(out, -1)
			}
			cur, have, sub = 0, false, false
		case c == ':':
			sub = true
		case c >= '0' && c <= '9' && !sub:
			cur = cur*10 + int(c-'0')
			have = true
		}
	}
	if have {
		out = append(out, cur)
	} else if len(params) > 0 {
		out = append(out, -1)
	}
	return out
}
