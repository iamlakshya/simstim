package bundle

import (
	"bytes"
	"unicode"
	"unicode/utf8"
)

func (s *Scrubber) replacePhrases(b []byte) []byte {
	if len(s.phrases) == 0 || len(b) == 0 {
		return b
	}
	low, sameOffsets := toLowerBytes(b)
	for _, p := range s.phrases {
		next, changed := s.replaceBoundedFold(b, low, sameOffsets, p, tokenStart, tokenEnd)
		if changed {
			b = next
			low, sameOffsets = toLowerBytes(b)
		}
	}
	return b
}

// toLowerBytes returns bytes.ToLower(b) and reports whether every rune keeps
// its UTF-8 byte length when lowercased, so byte offsets in low match b.
func toLowerBytes(b []byte) ([]byte, bool) {
	low := bytes.ToLower(b)
	if len(low) != len(b) {
		return low, false
	}
	for i := 0; i < len(b); {
		if b[i] < utf8.RuneSelf {
			i++
			continue
		}
		r, sz := utf8.DecodeRune(b[i:])
		if (r == utf8.RuneError && sz == 1) || utf8.RuneLen(unicode.ToLower(r)) != sz {
			return low, false
		}
		i += sz
	}
	return low, true
}

// replaceBoundedFold replaces each case-insensitive occurrence of p.value in b
// that starts and ends where the two boundary predicates allow, reusing the
// precomputed lowercase copy low.
func (s *Scrubber) replaceBoundedFold(b, low []byte, sameOffsets bool, p placed, start, end func([]byte, int) bool) ([]byte, bool) {
	needle := p.lower
	if len(needle) == 0 {
		needle = bytes.ToLower(p.value)
	}
	if len(needle) == 0 {
		return b, false
	}
	first := bytes.Index(low, needle)
	if first < 0 {
		return b, false
	}
	if sameOffsets {
		return s.replaceBoundedIndexed(b, low, needle, first, p, start, end)
	}
	return s.replaceBoundedRunes(b, needle, p, start, end)
}

func (s *Scrubber) replaceBoundedIndexed(b, low, needle []byte, first int, p placed, start, end func([]byte, int) bool) ([]byte, bool) {
	var out []byte
	i, pos, changed := 0, first, false
	for {
		e := pos + len(needle)
		if start(b, pos) && end(b, e) {
			out = append(append(out, b[i:pos]...), p.ph...)
			s.counts[p.kind]++
			i, pos, changed = e, e, true
		} else {
			_, sz := utf8.DecodeRune(b[pos:])
			pos += max(sz, 1)
		}
		if pos >= len(low) {
			break
		}
		j := bytes.Index(low[pos:], needle)
		if j < 0 {
			break
		}
		pos += j
	}
	if !changed {
		return b, false
	}
	return append(out, b[i:]...), true
}

func (s *Scrubber) replaceBoundedRunes(b, needle []byte, p placed, start, end func([]byte, int) bool) ([]byte, bool) {
	lowerRunes := []rune(string(needle))
	var out []byte
	i, pos, changed := 0, 0, false
	for pos < len(b) {
		e, ok := matchLowerRunesAt(b, pos, lowerRunes)
		if ok && start(b, pos) && end(b, e) {
			out = append(append(out, b[i:pos]...), p.ph...)
			s.counts[p.kind]++
			i, pos, changed = e, e, true
			continue
		}
		_, sz := utf8.DecodeRune(b[pos:])
		pos += max(sz, 1)
	}
	if !changed {
		return b, false
	}
	return append(out, b[i:]...), true
}

func matchLowerRunesAt(b []byte, pos int, lower []rune) (int, bool) {
	cur := pos
	for _, want := range lower {
		if cur >= len(b) {
			return 0, false
		}
		r, sz := utf8.DecodeRune(b[cur:])
		if unicode.ToLower(r) != want {
			return 0, false
		}
		cur += sz
	}
	return cur, true
}
