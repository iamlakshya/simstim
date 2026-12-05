package redact

import (
	"bytes"
	"regexp/syntax"
)

func mayMatchHints(b []byte, hints [][]byte) bool {
	if len(hints) == 0 {
		return true
	}
	for _, h := range hints {
		if bytes.Contains(b, h) {
			return true
		}
	}
	return false
}

// patternLiteralHints extracts a sound set of required literal substrings from
// raw (at least one must appear in any matching input) so common non-secret
// lines skip full RE2 scans. Returns nil when no selective literal exists.
func patternLiteralHints(raw string) [][]byte {
	parsed, err := syntax.Parse(raw, syntax.Perl)
	if err != nil {
		return nil
	}
	return extractHints(parsed.Simplify())
}

func extractHints(re *syntax.Regexp) [][]byte {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase != 0 || len(re.Rune) == 0 {
			return nil
		}
		return [][]byte{[]byte(string(re.Rune))}
	case syntax.OpCharClass:
		return smallCharClassHints(re)
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return extractHints(re.Sub[0])
		}
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return extractHints(re.Sub[0])
		}
	case syntax.OpConcat:
		return bestConcatHints(re.Sub)
	case syntax.OpAlternate:
		return alternateHints(re.Sub, extractHints)
	default:
		return nil
	}
	return nil
}

// leadingHints returns a sound set of literals that must appear at the very
// start of any match of re, allowing an immediately preceding exact literal
// run in an OpConcat to concatenate with them.
func leadingHints(re *syntax.Regexp) [][]byte {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase != 0 || len(re.Rune) == 0 {
			return nil
		}
		return [][]byte{[]byte(string(re.Rune))}
	case syntax.OpCharClass:
		return smallCharClassHints(re)
	case syntax.OpCapture, syntax.OpPlus:
		if len(re.Sub) == 1 {
			return leadingHints(re.Sub[0])
		}
	case syntax.OpRepeat:
		if re.Min >= 1 && len(re.Sub) == 1 {
			return leadingHints(re.Sub[0])
		}
	case syntax.OpConcat:
		if len(re.Sub) > 0 {
			return leadingHints(re.Sub[0])
		}
	case syntax.OpAlternate:
		return alternateHints(re.Sub, leadingHints)
	default:
		return nil
	}
	return nil
}

func smallCharClassHints(re *syntax.Regexp) [][]byte {
	if re.Flags&syntax.FoldCase != 0 {
		return nil
	}
	var out [][]byte
	for i := 0; i+1 < len(re.Rune); i += 2 {
		for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
			out = append(out, []byte(string(r)))
			if len(out) > 6 {
				return nil
			}
		}
	}
	return out
}

func bestConcatHints(subs []*syntax.Regexp) [][]byte {
	var best [][]byte
	bestMinLen := 0
	var run [][]byte
	consider := func(cand [][]byte) {
		if len(cand) == 0 {
			return
		}
		minLen := minHintLen(cand)
		if best == nil || isBetterHint(cand, minLen, best, bestMinLen) {
			best, bestMinLen = cand, minLen
		}
	}
	for _, sub := range subs {
		exact := isExactNode(sub)
		if len(run) > 0 {
			lead := leadingHints(sub)
			if len(lead) > 0 && len(run)*len(lead) <= 8 {
				joined := joinHints(run, lead)
				consider(joined)
				if exact {
					run = joined
					continue
				}
			}
			run = nil
		}
		cand := extractHints(sub)
		consider(cand)
		if exact && len(cand) > 0 {
			run = cand
		}
	}
	return best
}

func isExactNode(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral, syntax.OpCharClass:
		return true
	case syntax.OpCapture:
		return len(re.Sub) == 1 && isExactNode(re.Sub[0])
	case syntax.OpAlternate:
		for _, s := range re.Sub {
			if !isExactNode(s) {
				return false
			}
		}
		return len(re.Sub) > 0
	default:
		return false
	}
}

func joinHints(a, b [][]byte) [][]byte {
	out := make([][]byte, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			buf := make([]byte, 0, len(x)+len(y))
			buf = append(buf, x...)
			buf = append(buf, y...)
			out = append(out, buf)
		}
	}
	return out
}

func isBetterHint(cand [][]byte, candMin int, best [][]byte, bestMin int) bool {
	if (candMin >= 3) != (bestMin >= 3) {
		return candMin >= 3
	}
	if len(cand) != len(best) {
		return len(cand) < len(best)
	}
	return candMin > bestMin
}

func minHintLen(hints [][]byte) int {
	m := len(hints[0])
	for _, h := range hints[1:] {
		if len(h) < m {
			m = len(h)
		}
	}
	return m
}

func alternateHints(subs []*syntax.Regexp, fn func(*syntax.Regexp) [][]byte) [][]byte {
	if len(subs) == 0 {
		return nil
	}
	var out [][]byte
	for _, sub := range subs {
		h := fn(sub)
		if len(h) == 0 {
			return nil
		}
		out = append(out, h...)
	}
	return out
}
