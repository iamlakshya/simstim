package ring

import (
	"sync"
	"testing"
)

func TestTailBufferBoundsAndNonPositiveLimits(t *testing.T) {
	for _, limit := range []int{-10, -1, 0} {
		tb := NewTailBuffer(limit)
		n, err := tb.Write([]byte("hello"))
		if err != nil || n != 5 {
			t.Fatalf("limit=%d Write = (%d, %v), want (5, nil)", limit, n, err)
		}
		if got := tb.String(); got != "" {
			t.Fatalf("limit=%d String = %q, want empty", limit, got)
		}
	}

	tb := NewTailBuffer(6)
	if tb.ring != nil || tb.String() != "" {
		t.Fatalf("empty TailBuffer allocated ring or non-empty string: ring=%v string=%q", tb.ring, tb.String())
	}
	_, _ = tb.Write([]byte("01234"))
	if tb.ring == nil {
		t.Fatal("TailBuffer did not delegate writes to Ring")
	}
	_, _ = tb.Write([]byte("56789"))
	if got := tb.String(); got != "456789" {
		t.Fatalf("String = %q, want 456789", got)
	}
	for _, b := range []byte("XYZ") {
		_, _ = tb.Write([]byte{b})
	}
	if got := tb.String(); got != "789XYZ" {
		t.Fatalf("String after single-byte wrap writes = %q, want 789XYZ", got)
	}
	_, _ = tb.Write([]byte("abcdefghij"))
	if got := tb.String(); got != "efghij" {
		t.Fatalf("String after oversized write = %q, want efghij", got)
	}

	var zero TailBuffer
	if n, err := zero.Write([]byte("ignored")); err != nil || n != 7 || zero.String() != "" {
		t.Fatalf("zero TailBuffer = (%d, %v, %q), want (7, nil, \"\")", n, err, zero.String())
	}

	conc := NewTailBuffer(8)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				_, _ = conc.Write([]byte("abcd"))
				_ = conc.String()
			}
		}()
	}
	wg.Wait()
	if got := len(conc.String()); got != 8 {
		t.Fatalf("concurrent len = %d, want 8", got)
	}
}
