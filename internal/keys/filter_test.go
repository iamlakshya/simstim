package keys

import (
	"bytes"
	"math/rand"
	"testing"
)

var (
	detach = Key{Code: '\\', Mods: ModCtrl}
	paste  = Key{Code: 'v', Mods: ModCtrl}
)

func feedAll(f *Filter, chunks ...[]byte) []Piece {
	var out []Piece
	for _, c := range chunks {
		out = append(out, f.Feed(c)...)
	}
	if b := f.Flush(); len(b) > 0 {
		out = append(out, Piece{Kind: Pass, Raw: b})
	}
	return out
}

func joined(ps []Piece) []byte {
	var b []byte
	for _, p := range ps {
		b = append(b, p.Raw...)
	}
	return b
}

func TestMatchesEveryEncoding(t *testing.T) {
	cases := []struct {
		in      string
		idx     int
		release bool
	}{
		{"\x1c", 0, false},
		{"\x1b[92;5u", 0, false},
		{"\x1b[92;5:1u", 0, false},
		{"\x1b[92;5:3u", 0, true},
		{"\x1b[92;69u", 0, false},  // caps lock
		{"\x1b[92;133u", 0, false}, // num lock
		{"\x1b[92:124;5u", 0, false},
		{"\x1b[27;5;92~", 0, false},
		{"\x16", 1, false},
		{"\x1b[118;5u", 1, false},
		{"\x1b[27;5;118~", 1, false},
	}
	for _, c := range cases {
		f := New(detach, paste)
		ps := feedAll(f, []byte("a"+c.in+"b"))
		if len(ps) != 3 || ps[1].Kind != Match || ps[1].Index != c.idx || ps[1].Release != c.release {
			t.Errorf("%q: got %+v", c.in, ps)
		}
		if !bytes.Equal(joined(ps), []byte("a"+c.in+"b")) {
			t.Errorf("%q: bytes changed", c.in)
		}
	}
}

func TestPassesOtherKeys(t *testing.T) {
	for _, in := range []string{"\x1b[118;6u", "\x1b[97;5u", "\x01", "\x1b[13;2u", "\x1b[A", "\x1bOA", "\x1b[?1u", "\x1bv", "\x1b[27;6;92~"} {
		f := New(detach, paste)
		ps := feedAll(f, []byte(in))
		for _, p := range ps {
			if p.Kind != Pass {
				t.Errorf("%q: unexpected %+v", in, p)
			}
		}
		if !bytes.Equal(joined(ps), []byte(in)) {
			t.Errorf("%q: bytes changed to %q", in, joined(ps))
		}
	}
}

func TestPasteIsCollectedWhole(t *testing.T) {
	f := New(detach, paste)
	ps := feedAll(f, []byte("x\x1b[200~/Users/me/a.png\x16"), []byte(" b\x1b[20"), []byte("1~y"))
	if len(ps) != 3 || ps[1].Kind != Paste || string(ps[1].Text) != "/Users/me/a.png\x16 b" {
		t.Fatalf("got %+v", ps)
	}
	if string(joined(ps)) != "x\x1b[200~/Users/me/a.png\x16 b\x1b[201~y" {
		t.Fatalf("bytes changed: %q", joined(ps))
	}
}

// A lone ESC at the end of a read is the Esc key: it goes out in the same
// call, and the flush timer has nothing left to send.
func TestLoneEscGoesAtOnce(t *testing.T) {
	for _, in := range []string{"\x1b", "a\x1b", "\x1b\x1b", "\x1b[A\x1b", "\x1b[1\x1b"} {
		f := New(detach, paste)
		ps := f.Feed([]byte(in))
		if string(joined(ps)) != in || len(f.buf) != 0 {
			t.Errorf("%q: got %+v, holds %q", in, ps, f.buf)
		}
		if b := f.Flush(); len(b) != 0 || f.Pending() {
			t.Errorf("%q: the flush sent %q, pending=%v", in, b, f.Pending())
		}
	}
}

// The start of a CSI is held. If nothing follows, the flush timer sends it
// unchanged. If the rest follows, the key is found whole.
func TestUnfinishedCSIIsHeld(t *testing.T) {
	f := New(detach, paste)
	ps := f.Feed([]byte("a\x1b[1"))
	if string(joined(ps)) != "a" || !f.Pending() {
		t.Fatalf("got %+v pending=%v", ps, f.Pending())
	}
	if b := f.Flush(); string(b) != "\x1b[1" || f.Pending() {
		t.Fatalf("the flush sent %q, pending=%v", b, f.Pending())
	}
	ps = feedAll(New(detach, paste), []byte("\x1b[92;"), []byte("5u"))
	if len(ps) != 1 || ps[0].Kind != Match || string(ps[0].Raw) != "\x1b[92;5u" {
		t.Fatalf("a key split inside its CSI: got %+v", ps)
	}
}

// The filter does not find a key that a read splits right after its ESC. That
// ESC went out at once, and to take the rest would leave the agent a stray Esc.
// Every byte goes on, unchanged and in order. Legacy Ctrl+\ and Ctrl+V have no
// ESC to split after.
func TestSplitAfterEscPassesThrough(t *testing.T) {
	altV := Key{Code: 'v', Mods: ModAlt} // the image paste key on Windows
	for _, in := range []string{"\x1b[92;5u", "\x1b[92;5:3u", "\x1b[118;5u", "\x1b[118;5:2u", "\x1b[27;5;92~", "\x1b[27;5;118~", "\x1bv"} {
		ps := feedAll(New(detach, paste, altV), []byte(in[:1]), []byte(in[1:]))
		for _, p := range ps {
			if p.Kind != Pass {
				t.Errorf("%q split after its ESC: unexpected %+v", in, p)
			}
		}
		if string(joined(ps)) != in {
			t.Errorf("%q split after its ESC: bytes changed to %q", in, joined(ps))
		}
		// In one read, the same bytes are the key.
		if ps := feedAll(New(detach, paste, altV), []byte(in)); len(ps) != 1 || ps[0].Kind != Match {
			t.Errorf("%q in one read: got %+v", in, ps)
		}
	}
}

// A paste's start marker is found wherever a read splits it, so the keys in
// the paste are never taken. Split right after its ESC, the paste passes
// through as it came, since that ESC already went out.
func TestSplitPasteStart(t *testing.T) {
	const in = "x\x1b[200~a\x1cb\x16c\x1b[201~y"
	cases := []struct {
		cuts  []int
		whole bool // a Paste piece, which can be rewritten
	}{
		{[]int{2}, false},
		{[]int{2, 3}, false},
		{[]int{2, 4, 6}, false},
		{[]int{2, 7}, false},
		{[]int{2, 13}, false},
		{[]int{4}, true},
		{[]int{3, 6}, true},
	}
	for _, c := range cases {
		var chunks [][]byte
		from := 0
		for _, at := range append(c.cuts, len(in)) {
			chunks = append(chunks, []byte(in[from:at]))
			from = at
		}
		ps := feedAll(New(detach, paste), chunks...)
		pastes := 0
		for _, p := range ps {
			if p.Kind == Match {
				t.Errorf("cuts %v: a key in the paste was taken: %+v", c.cuts, p)
			}
			if p.Kind == Paste {
				pastes++
			}
		}
		if (pastes == 1) != c.whole || string(joined(ps)) != in {
			t.Errorf("cuts %v: got %+v", c.cuts, ps)
		}
	}
	// After the flush timer, the ESC was the Esc key, and "[200~" is typed
	// text: the keys after it are found.
	f := New(detach, paste)
	ps := f.Feed([]byte("\x1b"))
	f.Flush()
	ps = append(ps, f.Feed([]byte("[200~\x1c"))...)
	if len(ps) != 3 || ps[2].Kind != Match || string(joined(ps)) != "\x1b[200~\x1c" {
		t.Errorf("after the flush: got %+v", ps)
	}
}

// Whatever the chunking, the filter must keep every byte, in order. It must
// find exactly the watched keys, except those that a read splits right after
// their ESC.
func TestSplitStreams(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	type piece struct {
		s     string
		match bool
	}
	vocab := []piece{
		{"hello", false}, {"\x1b[A", false}, {"\x1b[13;2u", false}, {"日本", false}, {"\r", false},
		{"\x1b[92;5u", true}, {"\x1c", true}, {"\x1b[118;5:1u", true}, {"\x1b[27;5;118~", true},
		{"\x1b[200~pasted \x1c text\x1b[201~", false},
	}
	for round := range 2000 {
		var stream []byte
		var escKeys []int // where each watched key that starts with ESC begins
		want := 0
		for range 20 {
			p := vocab[rng.Intn(len(vocab))]
			if p.match {
				want++
				if p.s[0] == 0x1b {
					escKeys = append(escKeys, len(stream))
				}
			}
			stream = append(stream, p.s...)
		}
		f := New(detach, paste)
		var chunks [][]byte
		cut := map[int]bool{} // where a read begins
		for i := 0; i < len(stream); {
			n := 1 + rng.Intn(12)
			if i+n > len(stream) {
				n = len(stream) - i
			}
			chunks = append(chunks, stream[i:i+n])
			i += n
			cut[i] = true
		}
		for _, at := range escKeys {
			if cut[at+1] {
				want--
			}
		}
		ps := feedAll(f, chunks...)
		got := 0
		for _, p := range ps {
			if p.Kind == Match {
				got++
			}
		}
		if !bytes.Equal(joined(ps), stream) {
			t.Fatalf("round %d: bytes changed\n got %q\nwant %q", round, joined(ps), stream)
		}
		if got != want {
			t.Fatalf("round %d: %d matches, want %d", round, got, want)
		}
	}
}

func TestParse(t *testing.T) {
	for in, want := range map[string]Key{"ctrl+\\": detach, "Ctrl+V": paste, "alt+v": {Code: 'v', Mods: ModAlt}} {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := Parse("hyper+x"); err == nil {
		t.Error("expected an error for an unknown modifier")
	}
}

func FuzzFilter(f *testing.F) {
	for _, s := range []string{"a\x1c", "\x1b[92;5u", "\x1b[200~x\x1b[201~", "\x1b", "\x1b[", "\x1b[27;5;118~"} {
		f.Add([]byte(s), uint8(3))
	}
	f.Add([]byte("a\x1b[200~\x1c\x1b[201~\x1b[1"), uint8(1))
	f.Add([]byte("\x1b[200~x\x1b[201~\x1bv\x1b"), uint8(0x31))
	f.Fuzz(func(t *testing.T, data []byte, step uint8) {
		// The low bits of step give the size of each read, and the high bits
		// after which reads the flush timer fires.
		n, flushes := int(step%16)+1, step>>4
		flt := New(detach, paste)
		var ps []Piece
		for i, k := 0, 0; i < len(data); i, k = i+n, k+1 {
			end := min(i+n, len(data))
			ps = append(ps, flt.Feed(data[i:end])...)
			checkFed(t, flt, ps, data[:end])
			if flushes&(1<<(k%4)) != 0 {
				ps = append(ps, Piece{Kind: Pass, Raw: flt.Flush()})
			}
		}
		ps = append(ps, Piece{Kind: Pass, Raw: flt.Flush()})
		// An unfinished paste is still held by the filter; that is fine.
		if flt.inPaste {
			return
		}
		if !bytes.Equal(joined(ps), data) {
			t.Fatalf("bytes changed: got %q want %q", joined(ps), data)
		}
	})
}

// checkFed checks the filter after each read: no byte is lost, doubled or
// moved, and it holds back only an unfinished CSI. A lone ESC never waits.
func checkFed(t *testing.T, flt *Filter, ps []Piece, fed []byte) {
	t.Helper()
	out := joined(ps)
	if flt.inPaste {
		if !bytes.HasPrefix(fed, out) {
			t.Fatalf("in a paste, sent %q of %q", out, fed)
		}
		return
	}
	if !bytes.Equal(append(out, flt.buf...), fed) {
		t.Fatalf("sent %q and held %q of %q", out, flt.buf, fed)
	}
	// A paste over MaxPaste stays in inPaste until the closing marker, so held
	// bytes outside a paste are always an unfinished CSI below maxCSILen.
	if held := flt.buf; len(held) > 0 {
		if _, complete, _ := csiLen(held); len(held) < 2 || held[0] != 0x1b || held[1] != '[' || complete || len(held) >= maxCSILen {
			t.Fatalf("holds %q, which is not a bounded unfinished CSI", held)
		}
	}
}

func TestOversizedPasteSuppressesShortcutsUntilEnd(t *testing.T) {
	big := bytes.Repeat([]byte("a"), MaxPaste+32)
	f := New(detach, paste)
	chunks := [][]byte{
		[]byte("\x1b[200~"),
		big,
		[]byte("\x1c\x16\x1b[92;5u\x1b[27;5;118~"),
		[]byte("\x1b[20"),
		[]byte("1~\x1c"),
	}
	ps := feedAll(f, chunks...)
	wantStream := bytes.Join(chunks, nil)
	if !bytes.Equal(joined(ps), wantStream) {
		t.Fatalf("bytes changed: len(got)=%d len(want)=%d", len(joined(ps)), len(wantStream))
	}
	var matches []Piece
	for _, p := range ps {
		if p.Kind == Paste {
			t.Fatalf("oversized paste emitted Paste piece")
		}
		if p.Kind == Match {
			matches = append(matches, p)
		}
	}
	// Only the trailing Ctrl+\ after the closing marker should match.
	if len(matches) != 1 || matches[0].Index != 0 || string(matches[0].Raw) != "\x1c" {
		t.Fatalf("matches = %+v, want one trailing detach match", matches)
	}

	// Oversized paste in a single chunk passes through with no matches either.
	single := append(append([]byte("\x1b[200~"), big...), []byte("\x1c\x1b[201~")...)
	ps2 := feedAll(New(detach, paste), single)
	for _, p := range ps2 {
		if p.Kind != Pass {
			t.Fatalf("single oversized paste emitted non-Pass piece: %+v", p)
		}
	}
	if !bytes.Equal(joined(ps2), single) {
		t.Fatalf("single oversized paste changed bytes")
	}
}

func TestIncompleteCSIIsBounded(t *testing.T) {
	f := New(detach, paste)
	var out []Piece
	var want []byte
	feed := func(b []byte) {
		want = append(want, b...)
		out = append(out, f.Feed(b)...)
		if len(f.buf) >= maxCSILen {
			t.Fatalf("buffered %d bytes, want < %d", len(f.buf), maxCSILen)
		}
	}
	feed([]byte("\x1b["))
	chunk := bytes.Repeat([]byte("1"), 1024)
	for range 16 {
		feed(chunk)
	}
	if f.Pending() {
		t.Fatalf("filter stayed pending after overlong CSI (buf=%d)", len(f.buf))
	}
	feed([]byte("\x1c"))
	if !bytes.Equal(joined(out), want) {
		t.Fatalf("bytes changed after overlong CSI")
	}
	if len(out) == 0 || out[len(out)-1].Kind != Match || out[len(out)-1].Index != 0 {
		t.Fatalf("last piece = %+v, want detach match after overlong CSI", out[len(out)-1])
	}
}

func TestLegacyMatchesCtrlQuestionAndSingleByteKey(t *testing.T) {
	ctrlQ, err := Parse("ctrl+?")
	if err != nil {
		t.Fatalf("Parse(ctrl+?): %v", err)
	}
	plainQ, err := Parse("q")
	if err != nil {
		t.Fatalf("Parse(q): %v", err)
	}
	f := New(ctrlQ, plainQ)
	ps := feedAll(f, []byte("a\x7fbqc"))
	wantKinds := []Kind{Pass, Match, Pass, Match, Pass}
	if len(ps) != len(wantKinds) {
		t.Fatalf("pieces = %+v, want %d pieces", ps, len(wantKinds))
	}
	for i, wk := range wantKinds {
		if ps[i].Kind != wk {
			t.Fatalf("piece[%d] = %+v, want kind %v", i, ps[i], wk)
		}
	}
	if ps[1].Index != 0 || string(ps[1].Raw) != "\x7f" {
		t.Fatalf("ctrl+? match = %+v", ps[1])
	}
	if ps[3].Index != 1 || string(ps[3].Raw) != "q" {
		t.Fatalf("plain q match = %+v", ps[3])
	}
	if string(joined(ps)) != "a\x7fbqc" {
		t.Fatalf("bytes changed: %q", joined(ps))
	}

	// Unmatched legacy Alt, SS3 and CSI sequences pass through whole without
	// matching their trailing byte as a standalone watched key, including across
	// every read split point.
	splitCases := []string{"\x1bq", "x\x1bqy", "\x1b\x7f", "\x1bOq", "x\x1bOqy", "\x1b[q", "\x1b[1;5q", "x\x1b[1;5qy"}
	for _, in := range splitCases {
		checkAllPass := func(label string, chunks ...[]byte) {
			ps := feedAll(New(ctrlQ, plainQ), chunks...)
			for _, p := range ps {
				if p.Kind != Pass {
					t.Errorf("%q (%s): unexpected non-Pass piece %+v", in, label, p)
				}
			}
			if string(joined(ps)) != in {
				t.Errorf("%q (%s): bytes changed to %q", in, label, joined(ps))
			}
		}
		checkAllPass("whole", []byte(in))
		for cut := 1; cut < len(in); cut++ {
			checkAllPass("1-cut", []byte(in[:cut]), []byte(in[cut:]))
		}
		for c1 := 1; c1 < len(in)-1; c1++ {
			for c2 := c1 + 1; c2 < len(in); c2++ {
				checkAllPass("2-cut", []byte(in[:c1]), []byte(in[c1:c2]), []byte(in[c2:]))
			}
		}
		var byteChunks [][]byte
		for i := range len(in) {
			byteChunks = append(byteChunks, []byte{in[i]})
		}
		checkAllPass("byte-by-byte", byteChunks...)
	}

	// A watched key right after a split unmatched sequence still matches once.
	for _, tc := range []struct {
		seq   string
		trail string
	}{
		{"\x1bq", "q"},
		{"\x1bOq", "q"},
		{"\x1b[1;5q", "q"},
	} {
		in := tc.seq + tc.trail
		var byteChunks [][]byte
		for i := range len(in) {
			byteChunks = append(byteChunks, []byte{in[i]})
		}
		ps := feedAll(New(plainQ), byteChunks...)
		matches := 0
		for _, p := range ps {
			if p.Kind == Match {
				matches++
			}
		}
		if matches != 1 || string(joined(ps)) != in {
			t.Errorf("%q byte-by-byte: matches=%d bytes=%q, want 1 match and %q", in, matches, joined(ps), in)
		}
	}

	// After Flush clears an incomplete SS3 or ESC prefix, a following watched key matches.
	for _, prefix := range []string{"\x1b", "\x1bO"} {
		f := New(plainQ)
		ps := f.Feed([]byte(prefix))
		if string(joined(ps)) != prefix || !f.Pending() {
			t.Fatalf("after %q: ps=%+v pending=%v", prefix, ps, f.Pending())
		}
		if b := f.Flush(); len(b) != 0 || f.Pending() {
			t.Fatalf("Flush after %q: got %q pending=%v", prefix, b, f.Pending())
		}
		ps = f.Feed([]byte("q"))
		if len(ps) != 1 || ps[0].Kind != Match || string(ps[0].Raw) != "q" {
			t.Fatalf("after %q + Flush + q: got %+v", prefix, ps)
		}
	}

	// ESC or ESC O followed by another ESC or a legacy C0 control key still parses
	// the second key normally, both in one read and across splits.
	for _, tc := range []struct {
		chunks [][]byte
		want   string
	}{
		{[][]byte{[]byte("\x1b\x1c")}, "\x1c"},
		{[][]byte{[]byte("\x1b"), []byte("\x1c")}, "\x1c"},
		{[][]byte{[]byte("\x1bO"), []byte("\x1c")}, "\x1c"},
		{[][]byte{[]byte("\x1b"), []byte("O"), []byte("\x1c")}, "\x1c"},
		{[][]byte{[]byte("\x1b\x1b[92;5u")}, "\x1b[92;5u"},
		{[][]byte{[]byte("\x1b"), []byte("\x1b[92;5u")}, "\x1b[92;5u"},
		{[][]byte{[]byte("\x1bO"), []byte("\x1b[92;5u")}, "\x1b[92;5u"},
	} {
		ps := feedAll(New(detach), tc.chunks...)
		last := ps[len(ps)-1]
		if last.Kind != Match || string(last.Raw) != tc.want {
			t.Errorf("chunks %q: got %+v, want trailing Match(%q)", tc.chunks, ps, tc.want)
		}
	}
}
