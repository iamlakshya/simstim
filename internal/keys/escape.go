package keys

import "bytes"

// escTail tracks an already-emitted escape prefix at the end of a read so a
// split across read boundaries never matches the sequence's trailing byte as a
// standalone watched key.
type escTail uint8

const (
	escNone     escTail = iota
	escAfterESC         // lone ESC went out at the end of the previous read
	escInCSI            // ESC [ (and optional CSI body bytes) went out; waiting for CSI final byte
	escInSS3            // ESC O went out; waiting for one SS3 final byte (0x40..0x7e)
)

// resume continues an escape or paste-start sequence whose prefix already went
// out at the end of an earlier read. It returns the index in s.b where normal
// scanning resumes.
func (f *Filter) resume(s *scan) int {
	if f.inPaste || len(s.b) == 0 || (f.sent == 0 && f.esc == escNone) {
		return 0
	}
	switch f.esc {
	case escInSS3:
		f.esc = escNone
		if s.b[0] >= 0x40 && s.b[0] <= 0x7e {
			return 1
		}
		return 0
	case escInCSI:
		return f.resumeCSI(s, 0)
	case escAfterESC:
		return f.resumeAfterESC(s)
	default:
		f.sent = 0
		return 0
	}
}

func (f *Filter) resumeAfterESC(s *scan) int {
	b0 := s.b[0]
	switch {
	case b0 == '[':
		f.esc = escInCSI
		f.csiSent = 1 // ESC went out previously; '[' is at s.b[0]
		return f.resumeCSI(s, 1)
	case b0 == 'O':
		f.sent = 0
		if len(s.b) == 1 {
			f.esc = escInSS3
			return 1
		}
		f.esc = escNone
		if s.b[1] >= 0x40 && s.b[1] <= 0x7e {
			return 2
		}
		return 1
	case b0 >= 0x20 && b0 <= 0x7f:
		f.sent = 0
		f.esc = escNone
		return 1
	default:
		f.sent = 0
		f.esc = escNone
		return 0
	}
}

// resumeCSI continues an already-emitted CSI prefix. csiBodyStart is 1 when
// s.b[0] is the opening '[' (transitioning from escAfterESC) and 0 when '['
// already went out in a previous read.
func (f *Filter) resumeCSI(s *scan, csiBodyStart int) int {
	if f.sent > 0 {
		sent := f.sent
		rest := pasteStart[sent:]
		n := min(len(rest), len(s.b))
		if bytes.Equal(s.b[:n], rest[:n]) {
			if n < len(rest) {
				// Still a possible bracketed paste start: pass these bytes out too.
				f.sent = sent + n
				f.csiSent += n
				return n
			}
			f.inPaste = true
			f.esc = escNone
			f.csiSent = 0
			s.passStart = n
			return n
		}
		f.sent = 0
	}
	f.csiSent += csiBodyStart
	for j := csiBodyStart; j < len(s.b); j++ {
		c := s.b[j]
		if c >= 0x40 && c <= 0x7e {
			f.esc = escNone
			f.csiSent = 0
			return j + 1
		}
		if c < 0x20 || c > 0x7e {
			f.esc = escNone
			f.csiSent = 0
			return j
		}
		f.csiSent++
		if f.csiSent >= maxCSILen {
			f.esc = escNone
			f.csiSent = 0
			return j + 1
		}
	}
	return len(s.b)
}

// csiLen measures the CSI sequence at b. complete is false when more bytes are
// needed. valid is false when the bytes are not a well-formed CSI or exceed
// maxCSILen; then n bytes should pass through untouched.
func csiLen(b []byte) (n int, complete, valid bool) {
	for j := 2; j < len(b); j++ {
		c := b[j]
		if c >= 0x40 && c <= 0x7e {
			return j + 1, true, true
		}
		if c < 0x20 || c > 0x7e {
			return j, true, false
		}
		if j+1 >= maxCSILen {
			return j + 1, true, false
		}
	}
	return 0, false, false
}
