package web

import (
	"sync"
	"time"
)

// A map whose entries expire. Expired entries go on the next put, and past maxEntries the whole map starts over,
// so keys that come from users can't grow it without bound.
type ttlCache[V any] struct {
	maxEntries int
	mu         sync.Mutex
	entries    map[string]ttlEntry[V]
}

type ttlEntry[V any] struct {
	value V
	until time.Time
}

func newTTLCache[V any](maxEntries int) *ttlCache[V] {
	return &ttlCache[V]{maxEntries: maxEntries, entries: map[string]ttlEntry[V]{}}
}

func (c *ttlCache[V]) get(key string, now time.Time) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	return entry.value, ok && now.Before(entry.until)
}

func (c *ttlCache[V]) put(key string, value V, now time.Time, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, entry := range c.entries {
		if !now.Before(entry.until) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= c.maxEntries {
		clear(c.entries)
	}
	c.entries[key] = ttlEntry[V]{value: value, until: now.Add(ttl)}
}
