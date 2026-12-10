// Package syncutil provides small, domain-independent concurrency primitives.
package syncutil

import (
	"context"
	"sync"
)

type keyedEntry struct {
	sem   chan struct{}
	users int // holders + waiters; entry is evicted only when users reaches 0
}

// KeyedMutex provides per-key mutual exclusion with reference-counted eviction.
// An entry is removed from the internal map only once all holders and waiters
// for that key have released it, preventing a concurrent remover from evicting
// an entry while another goroutine is still queued on or holding it.
type KeyedMutex struct {
	mu      sync.Mutex
	entries map[string]*keyedEntry
}

// Lock acquires the mutex for key and returns an idempotent unlock function.
func (k *KeyedMutex) Lock(key string) func() {
	entry := k.acquireEntry(key)
	entry.sem <- struct{}{}
	return k.makeUnlock(key, entry)
}

// Acquire waits for the mutex for key until acquired or ctx is canceled.
// On success, it returns an idempotent unlock function.
func (k *KeyedMutex) Acquire(ctx context.Context, key string) (func(), error) {
	if ctx == nil {
		return k.Lock(key), nil
	}
	entry := k.acquireEntry(key)
	select {
	case entry.sem <- struct{}{}:
		return k.makeUnlock(key, entry), nil
	case <-ctx.Done():
		k.releaseEntry(key, entry)
		return nil, ctx.Err()
	}
}

func (k *KeyedMutex) acquireEntry(key string) *keyedEntry {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.entries == nil {
		k.entries = make(map[string]*keyedEntry)
	}
	entry := k.entries[key]
	if entry == nil {
		entry = &keyedEntry{sem: make(chan struct{}, 1)}
		k.entries[key] = entry
	}
	entry.users++
	return entry
}

func (k *KeyedMutex) makeUnlock(key string, entry *keyedEntry) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			<-entry.sem
			k.releaseEntry(key, entry)
		})
	}
}

func (k *KeyedMutex) releaseEntry(key string, entry *keyedEntry) {
	k.mu.Lock()
	defer k.mu.Unlock()
	entry.users--
	if entry.users == 0 && k.entries[key] == entry {
		delete(k.entries, key)
	}
}
