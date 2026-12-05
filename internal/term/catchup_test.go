package term

import "testing"

func TestCatchup(t *testing.T) {
	var c Catchup
	c.History(9)
	// History loses its queries; live output passes byte for byte.
	show, fresh := c.Feed(0, []byte("hist\x1b[cAB")) // bytes 0 to 9
	if string(show) != "histAB" || string(fresh) != "hist\x1b[cAB" || c.Offset != 9 {
		t.Errorf("history: show %q fresh %q offset %d", show, fresh, c.Offset)
	}
	show, _ = c.Feed(9, []byte("live\x1b[c")) // bytes 9 to 16
	if string(show) != "live\x1b[c" || c.Offset != 16 {
		t.Errorf("live: show %q offset %d", show, c.Offset)
	}
	// A frame the terminal already shows is skipped, and an overlap trimmed.
	if show, fresh := c.Feed(9, []byte("live")); show != nil || fresh != nil {
		t.Errorf("duplicate: %q %q", show, fresh)
	}
	show, fresh = c.Feed(13, []byte("\x1b[cXY")) // bytes 13 to 18
	if string(show) != "XY" || string(fresh) != "XY" || c.Offset != 18 {
		t.Errorf("overlap: show %q fresh %q offset %d", show, fresh, c.Offset)
	}
	// A frame that straddles the end of history: only its history part is cleaned.
	c.History(23)
	show, _ = c.Feed(18, []byte("ab\x1b[cd\x1b[c")) // history to 23, then live
	if string(show) != "abd\x1b[c" || c.Offset != 27 {
		t.Errorf("straddle: show %q offset %d", show, c.Offset)
	}
	// Empty live chunk returns nil without moving Offset; a live gap advances Offset.
	if show, fresh := c.Feed(27, nil); show != nil || fresh != nil || c.Offset != 27 {
		t.Errorf("empty live: show=%q fresh=%q offset=%d", show, fresh, c.Offset)
	}
	if show, fresh := c.Feed(40, []byte("gap")); string(show) != "gap" || string(fresh) != "gap" || c.Offset != 43 {
		t.Errorf("live gap: show=%q fresh=%q offset=%d", show, fresh, c.Offset)
	}
}

func TestCatchupReconnectPreservesPendingSanitizer(t *testing.T) {
	var c Catchup
	c.Reset(0, 10)
	// First chunk ends mid-escape inside history; sanitizer holds "\x1b[31".
	show1, _ := c.Feed(0, []byte("\x1b[31"))
	if len(show1) != 0 || c.Offset != 4 || !c.Pending() {
		t.Fatalf("first chunk: show=%q offset=%d pending=%v", show1, c.Offset, c.Pending())
	}
	// Replay reconnect extends history without discarding buffered escape bytes.
	c.History(12)
	show2, _ := c.Feed(4, []byte("mX\x1b[6nY"))
	if string(show2) != "\x1b[31mXY" || c.Offset != 11 || c.Pending() {
		t.Fatalf("after reconnect: show=%q offset=%d pending=%v, want %q offset 11 pending=false", show2, c.Offset, c.Pending(), "\x1b[31mXY")
	}

	// If reconnect moves Live to Offset while bytes are buffered, live output still gets them.
	var c2 Catchup
	c2.Reset(0, 10)
	_, _ = c2.Feed(0, []byte("\x1b[31"))
	if !c2.Pending() {
		t.Fatal("c2.Pending() = false, want true while history escape is buffered")
	}
	c2.History(4)
	show, _ := c2.Feed(4, []byte("mZ"))
	if string(show) != "\x1b[31mZ" || c2.Pending() {
		t.Fatalf("live after pending history: show=%q pending=%v, want %q pending=false", show, c2.Pending(), "\x1b[31mZ")
	}

	// Reset starts a fresh stream and discards earlier partial bytes.
	var c3 Catchup
	c3.Reset(0, 10)
	_, _ = c3.Feed(0, []byte("\x1b[31"))
	c3.Reset(50, 60)
	if c3.Pending() {
		t.Fatal("c3.Pending() = true after Reset, want false")
	}
	show, _ = c3.Feed(50, []byte("fresh"))
	if string(show) != "fresh" || c3.Offset != 55 {
		t.Fatalf("after Reset: show=%q offset=%d", show, c3.Offset)
	}
}
