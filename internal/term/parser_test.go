package term

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func collect(chunks ...string) []Token {
	var p Parser
	var out []Token
	for _, c := range chunks {
		p.Feed([]byte(c), func(t Token) {
			t.Raw = append([]byte(nil), t.Raw...)
			out = append(out, t)
		})
	}
	return out
}

func TestParserSplitsSequences(t *testing.T) {
	toks := collect("ab\x1b[?2004h", "cd\x1b]0;title\x07", "\x1b[3", "1mx")
	var kinds []Kind
	var raw []string
	for _, tk := range toks {
		kinds = append(kinds, tk.Kind)
		raw = append(raw, string(tk.Raw))
	}
	want := []string{"ab", "\x1b[?2004h", "cd", "\x1b]0;title\x07", "\x1b[31m", "x"}
	if strings.Join(raw, "|") != strings.Join(want, "|") {
		t.Fatalf("raw = %q", raw)
	}
	if kinds[1] != CSI || kinds[3] != OSC {
		t.Fatalf("kinds = %v", kinds)
	}
}

// A terminal ends an OSC string at any ESC. So a title cannot hide a second
// sequence, such as a clipboard write that the client would send again.
func TestOSCEndsAtAnyEsc(t *testing.T) {
	toks := collect("\x1b]2;t", "\x1b]52;c;QUFB\x07x\x1b]0;u\x1b[1m")
	var raw []string
	for _, tk := range toks {
		raw = append(raw, string(tk.Raw))
	}
	want := []string{"\x1b]2;t", "\x1b]52;c;QUFB\x07", "x", "\x1b]0;u", "\x1b[1m"}
	if strings.Join(raw, "|") != strings.Join(want, "|") {
		t.Fatalf("raw = %q, want %q", raw, want)
	}
	tr := NewTracker()
	tr.Feed([]byte("\x1b]2;t\x1b]52;c;QUFB\x07"))
	if got := string(tr.M.Title); got != "\x1b]2;t\x1b\\" {
		t.Errorf("title = %q, want the title alone, ended with ST", got)
	}
	// An ESC at the end of a part may start ST: the parser waits for the next.
	if toks := collect("\x1b]2;t\x1b"); len(toks) != 0 {
		t.Errorf("an OSC string that may go on became %q", toks[0].Raw)
	}
}

// The parser must never lose or reorder bytes, whatever the chunking.
func TestParserPreservesBytes(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	pieces := []string{
		"hello ", "\x1b[?1049h", "\x1b[>1u", "\x1b]11;?\x1b\\", "\x1bP+q544e\x1b\\",
		"\x1b=", "日本語", "\x1b[38;2;10;20;30m", "\r\n", "\x07",
		"\x1b[?2004", "\x1b(", "\x1b",
	}
	for round := range 200 {
		var stream []byte
		for range 50 {
			stream = append(stream, pieces[rng.Intn(len(pieces))]...)
		}
		var p Parser
		var got []byte
		for i := 0; i < len(stream); {
			n := 1 + rng.Intn(9)
			if i+n > len(stream) {
				n = len(stream) - i
			}
			p.Feed(stream[i:i+n], func(t Token) { got = append(got, t.Raw...) })
			i += n
		}
		got = append(got, p.Flush()...)
		if !bytes.Equal(got, stream) {
			t.Fatalf("round %d: bytes changed\n got %q\nwant %q", round, got, stream)
		}
	}
}

// An ESC inside an interrupted CSI or ESC sequence must start the next token
// rather than being consumed as a final byte and hiding the following sequence.
func TestParserEscDoesNotSwallowNextSequence(t *testing.T) {
	cases := []struct {
		name      string
		in        string
		wantText  string
		wantQuery string
	}{
		{"csi_interrupted_by_esc", "\x1b[?2004\x1b[6n", "\x1b[?2004", "\x1b[6n"},
		{"csi_interrupted_by_ctrl", "a\x1b[?2004\x07\x1b[6n", "a\x1b[?2004\x07", "\x1b[6n"},
		{"double_esc", "\x1b\x1b[6n", "\x1b", "\x1b[6n"},
		{"esc_intermediate_then_esc", "\x1b(\x1b[6n", "\x1b(", "\x1b[6n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			toks := collect(tc.in)
			if len(toks) != 2 || toks[0].Kind != Text || string(toks[0].Raw) != tc.wantText ||
				toks[1].Kind != CSI || string(toks[1].Raw) != tc.wantQuery {
				t.Fatalf("toks = %+v", toks)
			}
			var s Sanitizer
			got := string(s.Feed([]byte(tc.in))) + string(s.Flush())
			if got != tc.wantText {
				t.Fatalf("sanitizer kept %q, want %q", got, tc.wantText)
			}
		})
	}
}

// Repeated unterminated DCS/StrSeq prefixes must run in linear time and stay
// byte-exact.
func TestParserUnterminatedDCSLinearTime(t *testing.T) {
	payload := bytes.Repeat([]byte("\x1bP"), 128<<10) // 256 KiB
	start := time.Now()
	var p Parser
	var got []byte
	p.Feed(payload, func(tok Token) { got = append(got, tok.Raw...) })
	// Feed a few extra 4 KiB chunks to exercise incremental rollover past maxSeq.
	extra := bytes.Repeat([]byte("\x1b_"), 2<<10)
	want := append([]byte(nil), payload...)
	for range 8 {
		want = append(want, extra...)
		p.Feed(extra, func(tok Token) { got = append(got, tok.Raw...) })
	}
	got = append(got, p.Flush()...)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("unterminated DCS/APC feed took %v, want linear time", elapsed)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("bytes changed: got %d bytes, want %d bytes", len(got), len(want))
	}
}

// An oversized DCS sequence ending with ST beyond maxSeq must be abandoned as
// text while still parsing a valid DCS within maxSeq.
func TestParserCapsDCSAtMaxSeq(t *testing.T) {
	over := append([]byte("\x1bP"), bytes.Repeat([]byte("a"), maxSeq)...)
	over = append(over, []byte("\x1b\\")...)
	var p Parser
	var kinds []Kind
	var got []byte
	p.Feed(over, func(tok Token) {
		kinds = append(kinds, tok.Kind)
		got = append(got, tok.Raw...)
	})
	got = append(got, p.Flush()...)
	if !bytes.Equal(got, over) {
		t.Fatalf("bytes changed for overlong DCS")
	}
	for _, k := range kinds {
		if k == DCS {
			t.Fatalf("overlong DCS was parsed as DCS token instead of text")
		}
	}
}

func TestInts(t *testing.T) {
	cases := map[string][]int{"": nil, "1;2": {1, 2}, ";5": {-1, 5}, "118:86;5": {118, 5}, "4": {4}}
	for in, want := range cases {
		got := Ints([]byte(in))
		if len(got) != len(want) {
			t.Fatalf("Ints(%q) = %v", in, got)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("Ints(%q) = %v", in, got)
			}
		}
	}
}
