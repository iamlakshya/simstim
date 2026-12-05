package client

import (
	"bytes"
	"strings"
	"testing"
)

func TestC1UnicodeSpansKeepControlsAndChunkBoundaries(t *testing.T) {
	text := []byte("plain \x1b[31m日本語 ❝ ✓ →\x1b[0m")
	cases := []struct {
		name string
		in   []byte
		want []byte
	}{
		{"complete text", text, text},
		{"non-C1 C2 character", []byte("a\u00a0b"), []byte("a\u00a0b")},
		{"replacement character", []byte("a\ufffdb"), []byte("a\ufffdb")},
		{"invalid lead before C1", []byte{0xe2, 0x9d, '5', '2'}, []byte{0xe2, 0x1b, ']', '5', '2'}},
		{"invalid non-C1 byte", []byte{'a', 0xff, 'b'}, []byte{'a', 0xff, 'b'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertC1EverySplit(t, tc.in, tc.want)
		})
	}
	for c := byte(0x80); c <= 0x9f; c++ {
		want := append(append(bytes.Clone(text), 0x1b, c-0x40), text...)
		for _, control := range [][]byte{{c}, {0xc2, c}} {
			input := append(append(bytes.Clone(text), control...), text...)
			assertC1EverySplit(t, input, want)
		}
	}
}

func assertC1EverySplit(t *testing.T, input, want []byte) {
	t.Helper()
	for cut := range len(input) + 1 {
		var tr c1Translator
		got := bytes.Clone(tr.translate(input[:cut]))
		got = append(got, tr.translate(input[cut:])...)
		if !bytes.Equal(got, want) || len(tr.pend) != 0 {
			t.Fatalf("split %d of %x: got %x, pending %x; want %x", cut, input, got, tr.pend, want)
		}
	}
}

func TestPasteGuardUnicodeSpansStillRecordClipboardWrites(t *testing.T) {
	prefix := strings.Repeat("日本語 ❝ ✓ →\x1b[31mtext\x1b[0m ", 64)
	for _, write := range []string{
		osc52(victim),
		"\u009d52;c;" + b64(victim) + "\u009c",
		string([]byte{0xe2, 0x9d}) + "52;c;" + b64(victim) + string([]byte{0x9c}),
	} {
		for cut := range len(write) + 1 {
			r := newTestReader()
			r.observe(t.Context(), []byte(prefix+write[:cut]))
			r.observe(t.Context(), []byte(write[cut:]+prefix))
			if !r.seen(victim) {
				t.Fatalf("Unicode output hid a clipboard write at split %d: %q", cut, write)
			}
		}
	}
}

func TestC1IndexMatchesReference(t *testing.T) {
	refC1Index := func(b []byte) int {
		for i := 0; i < len(b); {
			c1, n, ok := c1At(b[i:])
			if c1 || !ok {
				return i
			}
			i += n
		}
		return -1
	}

	samples := [][]byte{
		nil,
		[]byte("plain ascii 0123456789"),
		[]byte("日本語 ✓ ───── →"),
		// Every 2-byte boundary: C0..DF with valid, invalid, and truncated tails.
		{0xC0, 0x80}, {0xC1, 0xBF}, {0xC2}, {0xC2, 0x80}, {0xC2, 0x9F}, {0xC2, 0xA0}, {0xC2, 0xBF}, {0xC2, 'x'},
		{0xC3}, {0xC3, 0x80}, {0xC3, 'a'}, {0xC3, 0x9D}, {0xDF, 0xBF}, {0xDF, 0x7F}, {0xDF},
		// 3-byte boundaries: E0 overlong/valid, E1..EC, ED surrogate/valid, EE..EF, invalid & truncated.
		{0xE0, 0x80, 0x80}, {0xE0, 0x9F, 0xBF}, {0xE0, 0xA0, 0x80}, {0xE0, 0xA0},
		{0xE1, 0x80, 0x80}, {0xE2, 0x9C, 0x93}, {0xE2, 0x9D, '5', '2'}, {0xE2, 0x9C}, {0xE2},
		{0xED, 0x9F, 0xBF}, {0xED, 0xA0, 0x80}, {0xED, 0xBF, 0xBF}, {0xED, 0x9F},
		{0xEF, 0xBF, 0xBF}, {0xEF, 0x80, 'x'}, {0xEF, 0x80},
		// 4-byte boundaries and raw bytes 0x80..0xFF.
		{0xF0, 0x9F, 0x98, 0x80}, {0xF0, 0x80, 0x80, 0x80}, {0xF0, 0x9F, 0x98},
		{0xF4, 0x8F, 0xBF, 0xBF}, {0xF4, 0x90, 0x80, 0x80}, {0xF5, 0x80, 0x80, 0x80},
		{'a', 0x80, 'b'}, {'a', 0x9D, 'b'}, {'a', 0x9F, 'b'}, {'a', 0xA0, 'b'}, {'a', 0xFF, 'b'},
	}
	prefixes := [][]byte{{}, []byte("1234567"), []byte("12345678"), []byte("123456789")}
	for _, pfx := range prefixes {
		for _, s := range samples {
			in := append(bytes.Clone(pfx), s...)
			if got, want := c1Index(in), refC1Index(in); got != want {
				t.Fatalf("c1Index(%x) = %d, want %d", in, got, want)
			}
		}
	}
}
