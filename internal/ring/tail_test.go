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
	_, _ = tb.Write([]byte("01234"))
	_, _ = tb.Write([]byte("56789"))
	if got := tb.String(); got != "456789" {
		t.Fatalf("String = %q, want 456789", got)
	}
	_, _ = tb.Write([]byte("abcdefghij"))
	if got := tb.String(); got != "efghij" {
		t.Fatalf("String after oversized write = %q, want efghij", got)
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
