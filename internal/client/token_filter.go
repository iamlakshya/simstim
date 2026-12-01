package client

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	tokenRedactedNotice   = "[token captured]"
	minTokenSuffixLen     = 20
	maxTokenTotalLen      = 512
	maxPendingPrefixBytes = 256
	maxWrapRawBytes       = maxTokenTotalLen + 256
	maxWrapIndent         = 4
	tokenIdleFlushDelay   = 75 * time.Millisecond
)

type ansiState int

const (
	ansiNormal ansiState = iota
	ansiEsc
	ansiCSI
	ansiOSC
	ansiOSCEsc
)

type captureState int

const (
	stateScan captureState = iota
	stateToken
	stateWrap
)

// TokenStreamFilter relays a command's terminal output to out while capturing
// any token starting with prefix and redacting it before it reaches out.
// It handles arbitrary chunk splits, ANSI escape sequences, and line-wrapped
// tokens in narrow PTYs.
type TokenStreamFilter struct {
	mu          sync.Mutex
	prefix      string
	out         io.Writer
	now         func() time.Time
	cols        int
	col         int
	prevLineCol int
	lastWrite   time.Time
	state       captureState
	ansi        ansiState
	pending     []byte // raw bytes buffered while matching prefix
	matched     int    // visible prefix bytes matched so far
	tokenBuf    []byte // active candidate token
	wrapRaw     []byte // raw bytes buffered after CR/LF during token capture
	wrapVis     []byte // visible bytes seen on candidate continuation line
	wrapSpaces  int    // leading spaces on candidate continuation line
	captured    []byte // best complete token seen
}

// NewTokenStreamFilter builds a filter that captures tokens starting with
// prefix and writes redacted terminal output to out.
func NewTokenStreamFilter(prefix string, out io.Writer) *TokenStreamFilter {
	return &TokenStreamFilter{prefix: prefix, out: out, now: time.Now}
}

// SetCols records the active PTY width in columns so lines wrapped at the
// right margin are recognised as token continuations.
func (f *TokenStreamFilter) SetCols(cols int) {
	if cols < 0 {
		return
	}
	f.mu.Lock()
	f.cols = cols
	f.mu.Unlock()
}

func (f *TokenStreamFilter) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

// Write filters p and relays non-token bytes to out.
func (f *TokenStreamFilter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(p) > 0 {
		f.lastWrite = f.clock()
	}
	for _, b := range p {
		f.step(b)
	}
	return len(p), nil
}

// FlushIdle releases short non-token prefix candidates (like a trailing "s" on
// a prompt) once no output has arrived for at least minIdle, so interactive
// prompts never appear truncated while chunk splits inside a token prefix stay
// intact.
func (f *TokenStreamFilter) FlushIdle(minIdle time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.state != stateScan || f.matched == 0 || f.matched > 2 {
		return
	}
	if f.lastWrite.IsZero() || f.clock().Sub(f.lastWrite) < minIdle {
		return
	}
	f.emitRaw(f.pending)
	f.pending = f.pending[:0]
	f.matched = 0
}

// Flush finishes any buffered prefix or token state at EOF.
func (f *TokenStreamFilter) Flush() {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch f.state {
	case stateScan:
		if len(f.pending) > 0 {
			f.emitRaw(f.pending)
			f.pending = f.pending[:0]
			f.matched = 0
		}
	case stateToken:
		f.finishToken()
	case stateWrap:
		f.resolveWrapAtBoundary(true)
		f.finishToken()
	}
}

// Token returns a copy of the captured token, if a valid one was seen.
func (f *TokenStreamFilter) Token() ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.captured) < len(f.prefix)+minTokenSuffixLen {
		return nil, false
	}
	cp := make([]byte, len(f.captured))
	copy(cp, f.captured)
	return cp, true
}

// Clear zeroes any secret token bytes retained in memory.
func (f *TokenStreamFilter) Clear() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.tokenBuf)
	clear(f.captured)
	clear(f.pending)
	clear(f.wrapRaw)
	clear(f.wrapVis)
	f.tokenBuf = nil
	f.captured = nil
	f.pending = nil
	f.wrapRaw = nil
	f.wrapVis = nil
}

func (f *TokenStreamFilter) step(b byte) {
	inEscape := f.advanceANSI(b)
	switch f.state {
	case stateScan:
		f.stepScan(b, inEscape)
	case stateToken:
		f.stepToken(b, inEscape)
	case stateWrap:
		f.stepWrap(b, inEscape)
	}
	f.updateCol(b, inEscape)
}

func (f *TokenStreamFilter) updateCol(b byte, inEscape bool) {
	if inEscape {
		return
	}
	switch {
	case b == '\r' || b == '\n':
		f.col = 0
	case b == '\t':
		f.col += 8 - (f.col % 8)
	case b >= 0x20 && b != 0x7f && (b < 0x80 || b >= 0xc0):
		f.col++
	}
}

func (f *TokenStreamFilter) advanceANSI(b byte) bool {
	switch f.ansi {
	case ansiNormal:
		if b == 0x1b {
			f.ansi = ansiEsc
			return true
		}
		return false
	case ansiEsc:
		switch b {
		case '[':
			f.ansi = ansiCSI
		case ']':
			f.ansi = ansiOSC
		default:
			f.ansi = ansiNormal
		}
		return true
	case ansiCSI:
		if b >= 0x40 && b <= 0x7e {
			f.ansi = ansiNormal
		}
		return true
	case ansiOSC:
		switch b {
		case 0x07:
			f.ansi = ansiNormal
		case 0x1b:
			f.ansi = ansiOSCEsc
		}
		return true
	case ansiOSCEsc:
		f.ansi = ansiNormal
		return true
	default:
		f.ansi = ansiNormal
		return false
	}
}

func (f *TokenStreamFilter) stepScan(b byte, inEscape bool) {
	if f.matched == 0 {
		if !inEscape && len(f.prefix) > 0 && b == f.prefix[0] {
			f.pending = append(f.pending[:0], b)
			f.matched = 1
			if f.matched == len(f.prefix) {
				f.enterToken()
			}
			return
		}
		f.emitByte(b)
		return
	}
	f.pending = append(f.pending, b)
	if inEscape || b == '\r' || b == '\n' {
		if len(f.pending) > maxPendingPrefixBytes {
			f.emitRaw(f.pending)
			f.pending = f.pending[:0]
			f.matched = 0
		}
		return
	}
	if b == f.prefix[f.matched] {
		f.matched++
		if f.matched == len(f.prefix) {
			f.enterToken()
		}
		return
	}
	// Prefix mismatch: emit buffered bytes except check whether b starts a new match.
	if len(f.prefix) > 0 && b == f.prefix[0] {
		f.emitRaw(f.pending[:len(f.pending)-1])
		f.pending = append(f.pending[:0], b)
		f.matched = 1
		return
	}
	f.emitRaw(f.pending)
	f.pending = f.pending[:0]
	f.matched = 0
}

func (f *TokenStreamFilter) enterToken() {
	f.pending = f.pending[:0]
	f.matched = 0
	f.state = stateToken
	clear(f.tokenBuf)
	f.tokenBuf = append(f.tokenBuf[:0], f.prefix...)
	f.emitRaw([]byte(tokenRedactedNotice))
}

func (f *TokenStreamFilter) stepToken(b byte, inEscape bool) {
	if inEscape {
		return
	}
	if isTokenChar(b) && len(f.tokenBuf) < maxTokenTotalLen {
		f.tokenBuf = append(f.tokenBuf, b)
		return
	}
	if b == '\r' || b == '\n' {
		f.state = stateWrap
		f.prevLineCol = f.col
		f.wrapRaw = append(f.wrapRaw[:0], b)
		f.wrapVis = f.wrapVis[:0]
		f.wrapSpaces = 0
		return
	}
	f.finishToken()
	f.stepScan(b, false)
}

func (f *TokenStreamFilter) stepWrap(b byte, inEscape bool) {
	f.wrapRaw = append(f.wrapRaw, b)
	if len(f.wrapRaw) > maxWrapRawBytes {
		raw := append([]byte(nil), f.wrapRaw...)
		f.finishToken()
		f.replayScan(raw)
		return
	}
	if inEscape {
		return
	}
	if b == '\r' {
		return
	}
	if b == '\n' {
		if len(f.wrapVis) == 0 && bytes.Count(f.wrapRaw, []byte{'\n'}) >= 2 {
			// Blank line ends token capture cleanly.
			raw := append([]byte(nil), f.wrapRaw...)
			f.finishToken()
			f.replayScan(raw)
			return
		}
		if len(f.wrapVis) > 0 {
			f.resolveWrapAtBoundary(false)
		}
		return
	}
	if len(f.wrapVis) == 0 && b == ' ' && f.wrapSpaces < maxWrapIndent {
		f.wrapSpaces++
		return
	}
	if !isTokenChar(b) {
		// Non-token character on the next line (space in prose, punctuation, etc.):
		// this line is not a wrapped token continuation.
		raw := append([]byte(nil), f.wrapRaw...)
		f.finishToken()
		f.replayScan(raw)
		return
	}
	f.wrapVis = append(f.wrapVis, b)
	if len(f.tokenBuf)+len(f.wrapVis) > maxTokenTotalLen {
		raw := append([]byte(nil), f.wrapRaw...)
		f.finishToken()
		f.replayScan(raw)
	}
}

func (f *TokenStreamFilter) resolveWrapAtBoundary(eof bool) {
	chunk := string(f.wrapVis)
	if looksLikeTokenContinuation(f.prefix, f.tokenBuf, chunk, f.wrapSpaces, f.prevLineCol, f.cols) && len(f.tokenBuf)+len(chunk) <= maxTokenTotalLen {
		hadCR := bytes.Contains(f.wrapRaw, []byte{'\r'})
		f.tokenBuf = append(f.tokenBuf, f.wrapVis...)
		f.prevLineCol = f.wrapSpaces + len(f.wrapVis)
		clear(f.wrapRaw)
		clear(f.wrapVis)
		f.wrapRaw = f.wrapRaw[:0]
		f.wrapVis = f.wrapVis[:0]
		f.wrapSpaces = 0
		if !eof {
			// Keep watching in case the token wraps onto a third line,
			// preserving CRLF for raw TTY mode if the following line is prose.
			if hadCR {
				f.wrapRaw = append(f.wrapRaw, '\r', '\n')
			} else {
				f.wrapRaw = append(f.wrapRaw, '\n')
			}
		}
		return
	}
	raw := append([]byte(nil), f.wrapRaw...)
	f.finishToken()
	f.replayScan(raw)
}

func (f *TokenStreamFilter) finishToken() {
	if len(f.tokenBuf) >= len(f.prefix)+minTokenSuffixLen && len(f.tokenBuf) > len(f.captured) {
		clear(f.captured)
		f.captured = append(f.captured[:0], f.tokenBuf...)
	}
	clear(f.tokenBuf)
	f.tokenBuf = f.tokenBuf[:0]
	clear(f.wrapRaw)
	clear(f.wrapVis)
	f.wrapRaw = f.wrapRaw[:0]
	f.wrapVis = f.wrapVis[:0]
	f.wrapSpaces = 0
	f.state = stateScan
}

func (f *TokenStreamFilter) replayScan(raw []byte) {
	savedANSI := f.ansi
	f.ansi = ansiNormal
	for _, b := range raw {
		f.step(b)
	}
	f.ansi = savedANSI
}

func (f *TokenStreamFilter) emitRaw(p []byte) {
	if f.out != nil && len(p) > 0 {
		_, _ = f.out.Write(p)
	}
}

func (f *TokenStreamFilter) emitByte(b byte) {
	if f.out != nil {
		_, _ = f.out.Write([]byte{b})
	}
}

func isTokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

// looksLikeTokenContinuation distinguishes a wrapped base64url token fragment
// from a short standalone English word or a second copy of the token.
func looksLikeTokenContinuation(prefix string, soFar []byte, line string, wrapSpaces, prevLineCol, cols int) bool {
	if line == "" || (prefix != "" && strings.HasPrefix(line, prefix)) {
		return false
	}
	if cols > 0 && prevLineCol >= cols && wrapSpaces == 0 {
		return true
	}
	hasDigitOrPunct := strings.ContainsAny(line, "0123456789_-")
	hasUpper := strings.IndexFunc(line, func(r rune) bool { return r >= 'A' && r <= 'Z' }) >= 0
	hasLower := strings.IndexFunc(line, func(r rune) bool { return r >= 'a' && r <= 'z' }) >= 0
	isTitleWord := line[0] >= 'A' && line[0] <= 'Z' && strings.ToLower(line[1:]) == line[1:]
	mixedCase := hasUpper && hasLower && !isTitleWord
	if hasDigitOrPunct || mixedCase {
		return true
	}
	if len(soFar) >= 60 && (wrapSpaces == 0 || len(line) <= 8) {
		return true
	}
	return len(soFar) < 80 && len(line) >= 8
}
