package keyread

import (
	"context"
	"strings"
	"testing"
)

// A bracketed paste is one key, Paste, with its text whole: a line break,
// ctrl+c and esc in it are text. It may come in many reads, however late.
// What looks like the start of its end but is not stays text.
func TestAPasteIsOneKey(t *testing.T) {
	src := newFake()
	src.entered = make(chan struct{}, 64)
	r := New(src)
	got := make(chan Key, 1)
	// The first part is there before the read starts: six reads of a byte
	// for ESC [200~, one block for "a\nre", and a block read that waits.
	src.write("\x1b[200~a\nre")
	go func() {
		k, err := r.ReadKey(context.Background())
		if err != nil {
			t.Error(err)
		}
		got <- k
	}()
	if !started(src, 8) {
		t.Fatalf("the read after the first part of the paste never started: %+v", first(t, got, "a paste"))
	}
	src.write("st\x1b[20x\r\x1b[201~y")
	if k := first(t, got, "a paste"); k.Kind != Paste || k.Text != "a\nrest\x1b[20x\r" {
		t.Fatalf("a paste: %+v", k)
	}
	if k := keys(t, r, 1); k[0] != (Key{Kind: Rune, Rune: 'y'}) {
		t.Errorf("the key after the paste: %+v", k[0])
	}
}

// A paste whose end never comes has a way out: ctrl+c in it is the key
// ctrl+c, a cancel, and what comes after it is the next key.
func TestCtrlCEndsAPaste(t *testing.T) {
	src := newFake()
	r := New(src)
	src.write("\x1b[200~half a paste\x03y")
	if k := keys(t, r, 2); k[0].Kind != CtrlC || k[1] != (Key{Kind: Rune, Rune: 'y'}) {
		t.Errorf("ESC [200~, text, ctrl+c and y: %+v", k)
	}
}

// A paste keeps MaxPaste bytes, reads the rest to its end, and the key
// after it is itself.
func TestAPasteIsCapped(t *testing.T) {
	src := newFake()
	r := New(src)
	go func() {
		src.write("\x1b[200~")
		src.write(strings.Repeat("x", MaxPaste+100))
		src.write("\x1b[201~y")
	}()
	if k := keys(t, r, 2); k[0].Kind != Paste || len(k[0].Text) != MaxPaste || k[1] != (Key{Kind: Rune, Rune: 'y'}) {
		t.Errorf("a paste of %d bytes: %v, %d bytes kept, then %+v", MaxPaste+100, k[0].Kind, len(k[0].Text), k[1])
	}
}

// OneLine keeps what a typed key gives: no line break, U+2028 and U+2029
// too, and no control or hidden character.
func TestOneLine(t *testing.T) {
	for in, want := range map[string]string{
		"a\nrest\x03\r\tz":      "arestz",
		"ab\u202ecd":            "abcd", // right-to-left override
		"ab\u200bcd":            "abcd", // zero-width space
		"ab\ufeffcd":            "abcd", // byte order mark
		"ab\u2028cd\u2029ef":    "abcdef",
		"ab\U000E0041cd":        "abcd", // tag A
		"ab\u00adcd":            "abcd", // soft hyphen
		"\x1b[31mred\u0085line": "[31mredline",
		"é 世 𝄞":                 "é 世 𝄞",
		"a\ufffdb":              "ab",  // a pasted replacement character
		"a\xffb":                "ab",  // a byte that is no rune
		"xyz\xc3":               "xyz", // a rune that MaxPaste cut
	} {
		if got := OneLine(in); got != want {
			t.Errorf("OneLine(%q) = %q, want %q", in, got, want)
		}
	}
}
