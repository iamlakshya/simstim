package term

import "bytes"

// Sanitizer removes terminal queries from replayed history. Replay is history,
// not a live conversation: the local terminal must not answer old questions,
// or its answers would reach the agent as typed input.
type Sanitizer struct {
	p Parser
}

// Feed returns p without queries. Incomplete sequences are kept for the next call.
func (s *Sanitizer) Feed(p []byte) []byte {
	var out bytes.Buffer
	s.p.Feed(p, func(t Token) {
		if !IsQuery(t) {
			out.Write(t.Raw)
		}
	})
	return out.Bytes()
}

// Flush returns any buffered incomplete sequence, unchanged.
func (s *Sanitizer) Flush() []byte { return s.p.Flush() }

// Pending reports whether an incomplete escape sequence is buffered.
func (s *Sanitizer) Pending() bool { return s.p.Pending() }

// IsQuery reports whether a token asks the terminal for a reply.
func IsQuery(t Token) bool {
	switch t.Kind {
	case CSI:
		switch t.Final {
		case 'c': // DA1, DA2, DA3
			return len(t.Intermediate) == 0
		case 'n': // DSR and private DSR; CSI > 4 n is a mode reset, not a query
			return t.Prefix == 0 || t.Prefix == '?'
		case 'q': // XTVERSION
			return t.Prefix == '>' && len(t.Intermediate) == 0
		case 'u': // kitty keyboard query
			return t.Prefix == '?'
		case 'p': // DECRQM
			return bytes.Equal(t.Intermediate, []byte("$"))
		case 't': // window reports; 22 and 23 are the title stack, which we keep
			v := Ints(t.Params)
			if len(v) > 0 {
				switch v[0] {
				case 11, 13, 14, 15, 16, 18, 19, 20, 21:
					return true
				}
			}
		}
		return false
	case OSC:
		return isOSCQuery(t.Payload)
	case DCS:
		// XTGETTCAP (DCS + q) and DECRQSS (DCS $ q).
		return bytes.HasPrefix(t.Payload, []byte("+q")) || bytes.HasPrefix(t.Payload, []byte("$q"))
	case StrSeq:
		// Kitty graphics queries (APC G with a=q).
		return bytes.HasPrefix(t.Payload, []byte("G")) && bytes.Contains(t.Payload, []byte("a=q"))
	default:
		return false
	}
}

// isOSCQuery reports whether an OSC payload asks the terminal for a reply.
// Commands that carry arbitrary text (such as titles and notifications) never
// ask for a reply and are kept unchanged even when their text ends with "?".
func isOSCQuery(payload []byte) bool {
	num, rest, ok := bytes.Cut(payload, []byte(";"))
	if !ok {
		return false
	}
	switch string(num) {
	case "4", "5":
		// Palette and special colour queries: idx;val pairs where a value is "?".
		return oscPairHasQuery(rest)
	case "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "60", "61":
		// Dynamic colour queries (10..19) and allowed-operations queries (60..61).
		return oscFieldHasQuery(rest)
	case "21":
		// Kitty colour query: key=? pairs.
		return oscKVHasQuery(rest)
	case "22", "50":
		// Pointer shape (22;?, 22;?name) and font (50;?, 50;?#n) queries.
		return bytes.HasPrefix(rest, []byte("?"))
	case "52":
		// Clipboard query: OSC 52 ; selection ; ?
		_, data, hasData := bytes.Cut(rest, []byte(";"))
		return hasData && bytes.Equal(data, []byte("?"))
	case "99":
		// Kitty's notification protocol asks for capabilities with p=? in its metadata.
		meta, _, _ := bytes.Cut(rest, []byte(";"))
		for part := range bytes.SplitSeq(meta, []byte(":")) {
			if bytes.Equal(part, []byte("p=?")) {
				return true
			}
		}
	}
	return false
}

func oscFieldHasQuery(rest []byte) bool {
	for field := range bytes.SplitSeq(rest, []byte(";")) {
		if bytes.Equal(field, []byte("?")) {
			return true
		}
	}
	return false
}

func oscPairHasQuery(rest []byte) bool {
	i := 0
	for field := range bytes.SplitSeq(rest, []byte(";")) {
		if i%2 == 1 && bytes.Equal(field, []byte("?")) {
			return true
		}
		i++
	}
	return false
}

func oscKVHasQuery(rest []byte) bool {
	for field := range bytes.SplitSeq(rest, []byte(";")) {
		if bytes.HasSuffix(field, []byte("=?")) {
			return true
		}
	}
	return false
}
