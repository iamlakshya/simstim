package egress

import (
	"testing"
	"time"
)

func TestRegistryCacheBoundsAndExpiryEviction(t *testing.T) {
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	c := newRegistryCache[int](3, 1000)

	// Expired entries are deleted on lookup and on insertion pressure.
	c.put("a", 1, 100, base.Add(time.Minute), base)
	c.put("b", 2, 100, base.Add(time.Minute), base)
	c.put("c", 3, 100, base.Add(10*time.Minute), base)

	if _, ok := c.get("a", base.Add(2*time.Minute)); ok {
		t.Fatal("expected expired entry a to miss")
	}
	if _, stillPresent := c.entries["a"]; stillPresent {
		t.Fatal("expected expired entry a to be deleted from map on miss")
	}

	// Inserting at capacity prunes expired b before evicting live c.
	c.put("d", 4, 100, base.Add(10*time.Minute), base.Add(2*time.Minute))
	c.put("e", 5, 100, base.Add(10*time.Minute), base.Add(2*time.Minute))
	if _, stillB := c.entries["b"]; stillB {
		t.Fatal("expected expired entry b to be reclaimed before live eviction")
	}
	if len(c.entries) != 3 {
		t.Fatalf("cache len = %d, want 3 (c, d, e)", len(c.entries))
	}

	// Touch c so d becomes oldest, then insert f -> evicts d (keeps c, e, f).
	if v, ok := c.get("c", base.Add(3*time.Minute)); !ok || v != 3 {
		t.Fatalf("get(c) = (%d, %v), want (3, true)", v, ok)
	}
	c.put("f", 6, 100, base.Add(10*time.Minute), base.Add(3*time.Minute))
	if len(c.entries) != 3 {
		t.Fatalf("cache len after entry cap eviction = %d, want 3", len(c.entries))
	}
	if _, hasD := c.entries["d"]; hasD {
		t.Fatal("expected LRU entry d to be evicted")
	}

	// Byte cap evicts older entries to stay within maxBytes, and skips entries larger than maxBytes.
	cb := newRegistryCache[int](100, 250)
	cb.put("x1", 1, 100, base.Add(time.Hour), base)
	cb.put("x2", 2, 100, base.Add(time.Hour), base)
	cb.put("x3", 3, 100, base.Add(time.Hour), base)
	if cb.usedBytes > 250 || len(cb.entries) != 2 {
		t.Fatalf("byte-capped cache usedBytes=%d len=%d, want <=250 and len=2", cb.usedBytes, len(cb.entries))
	}
	cb.put("huge", 99, 500, base.Add(time.Hour), base)
	if _, hasHuge := cb.entries["huge"]; hasHuge {
		t.Fatal("expected oversized entry exceeding maxBytes not to be cached")
	}
}
