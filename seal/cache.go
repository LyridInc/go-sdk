package seal

import (
	"strconv"
	"sync"
	"time"
)

// keyCache holds opened account keys in memory for a short time, so that a
// service asks the key service once per account and not once per object.
// It hands out copies: a caller may wipe what it got, and an entry may be
// wiped on expiry, without one disturbing the other.
type keyCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	now     func() time.Time
	entries map[string]*cacheEntry
	swept   time.Time
}

// sweepEvery is how often expired keys are wiped from memory, whether or
// not anyone asks for them again.
const sweepEvery = 30 * time.Second

// sweepLocked wipes every expired entry, at most once per sweepEvery.
func (c *keyCache) sweepLocked() {
	now := c.now()
	if now.Sub(c.swept) < sweepEvery {
		return
	}
	c.swept = now
	for id, e := range c.entries {
		if !now.Before(e.expires) {
			wipe(e.key)
			delete(c.entries, id)
		}
	}
}

type cacheEntry struct {
	account string
	key     []byte
	expires time.Time
}

func newKeyCache(ttl time.Duration, max int, now func() time.Time) *keyCache {
	return &keyCache{ttl: ttl, max: max, now: now, entries: make(map[string]*cacheEntry)}
}

func cacheID(account string, class Class, version int) string {
	return account + "\x00" + string(class) + "\x00" + strconv.Itoa(version)
}

func (c *keyCache) get(account string, class Class, version int) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked()
	id := cacheID(account, class, version)
	e, ok := c.entries[id]
	if !ok {
		return nil, false
	}
	if !c.now().Before(e.expires) {
		wipe(e.key)
		delete(c.entries, id)
		return nil, false
	}
	out := make([]byte, len(e.key))
	copy(out, e.key)
	return out, true
}

func (c *keyCache) put(account string, class Class, version int, key []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked()
	id := cacheID(account, class, version)
	if old, ok := c.entries[id]; ok {
		wipe(old.key)
		delete(c.entries, id)
	}
	if len(c.entries) >= c.max {
		c.evictLocked()
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	c.entries[id] = &cacheEntry{account: account, key: cp, expires: c.now().Add(c.ttl)}
}

// evictLocked removes every expired entry, and if the cache is still full,
// the entry that expires first.
func (c *keyCache) evictLocked() {
	now := c.now()
	var oldestID string
	var oldest time.Time
	for id, e := range c.entries {
		if !now.Before(e.expires) {
			wipe(e.key)
			delete(c.entries, id)
			continue
		}
		if oldestID == "" || e.expires.Before(oldest) {
			oldestID, oldest = id, e.expires
		}
	}
	if len(c.entries) >= c.max && oldestID != "" {
		wipe(c.entries[oldestID].key)
		delete(c.entries, oldestID)
	}
}

func (c *keyCache) forget(account string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, e := range c.entries {
		if e.account == account {
			wipe(e.key)
			delete(c.entries, id)
		}
	}
}

func (c *keyCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
