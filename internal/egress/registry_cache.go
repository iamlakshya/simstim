package egress

import "time"

const (
	maxRegistryMapCacheEntries    = 512
	maxRegistryMapCacheBytes      = 32 << 20
	maxRegistryCratesCacheEntries = 4096
	maxRegistryCratesCacheBytes   = 2 << 20
)

type registryCacheEntry[V any] struct {
	val       V
	expiresAt time.Time
	lastUsed  uint64
	estBytes  int64
}

type registryCache[V any] struct {
	entries    map[string]registryCacheEntry[V]
	maxEntries int
	maxBytes   int64
	usedBytes  int64
	seq        uint64
}

func newRegistryCache[V any](maxEntries int, maxBytes int64) registryCache[V] {
	return registryCache[V]{
		entries:    map[string]registryCacheEntry[V]{},
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
	}
}

func (c *registryCache[V]) get(key string, now time.Time) (V, bool) {
	e, ok := c.entries[key]
	if !ok {
		var zero V
		return zero, false
	}
	if !now.Before(e.expiresAt) {
		delete(c.entries, key)
		c.usedBytes = max(c.usedBytes-e.estBytes, 0)
		var zero V
		return zero, false
	}
	c.seq++
	e.lastUsed = c.seq
	c.entries[key] = e
	return e.val, true
}

func (c *registryCache[V]) put(key string, val V, estBytes int64, expiresAt, now time.Time) {
	estBytes = max(estBytes, 1)
	if old, ok := c.entries[key]; ok {
		delete(c.entries, key)
		c.usedBytes = max(c.usedBytes-old.estBytes, 0)
	}
	if c.maxEntries <= 0 || c.maxBytes <= 0 || estBytes > c.maxBytes {
		c.pruneExpired(now)
		return
	}
	if len(c.entries) >= c.maxEntries || c.usedBytes+estBytes > c.maxBytes {
		c.pruneExpired(now)
	}
	for len(c.entries) > 0 && (len(c.entries) >= c.maxEntries || c.usedBytes+estBytes > c.maxBytes) {
		c.evictOldest()
	}
	c.seq++
	c.entries[key] = registryCacheEntry[V]{
		val:       val,
		expiresAt: expiresAt,
		lastUsed:  c.seq,
		estBytes:  estBytes,
	}
	c.usedBytes += estBytes
}

func (c *registryCache[V]) pruneExpired(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			delete(c.entries, k)
			c.usedBytes = max(c.usedBytes-e.estBytes, 0)
		}
	}
}

func (c *registryCache[V]) evictOldest() {
	var oldestKey string
	var oldestSeq uint64
	first := true
	for k, e := range c.entries {
		if first || e.lastUsed < oldestSeq {
			oldestKey = k
			oldestSeq = e.lastUsed
			first = false
		}
	}
	if !first {
		c.usedBytes = max(c.usedBytes-c.entries[oldestKey].estBytes, 0)
		delete(c.entries, oldestKey)
	}
}

func estimatePublishMapBytes(key string, m map[string]time.Time) int64 {
	n := int64(len(key)) + 128
	for k := range m {
		n += int64(len(k)) + 64
	}
	return n
}
