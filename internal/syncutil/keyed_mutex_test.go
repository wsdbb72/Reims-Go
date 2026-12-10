package syncutil

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyedMutexExclusionAndEviction(t *testing.T) {
	var km KeyedMutex
	const workers = 12
	var (
		inCritical atomic.Int32
		maxSeen    atomic.Int32
		wg         sync.WaitGroup
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := km.Lock("vm-a")
			defer unlock()
			cur := inCritical.Add(1)
			if cur > maxSeen.Load() {
				maxSeen.Store(cur)
			}
			time.Sleep(2 * time.Millisecond)
			inCritical.Add(-1)
			// Calling unlock twice must be a safe no-op.
			unlock()
		}()
	}
	wg.Wait()
	if got := maxSeen.Load(); got != 1 {
		t.Fatalf("max concurrent holders = %d, want 1", got)
	}
	km.mu.Lock()
	remaining := len(km.entries)
	km.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected all entries evicted when idle, got %d", remaining)
	}
}

func TestKeyedMutexAcquireCancelEvictsCleanly(t *testing.T) {
	var km KeyedMutex
	unlock := km.Lock("vm-b")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := km.Acquire(ctx, "vm-b"); err == nil {
		t.Fatal("expected Acquire to fail on timeout")
	}

	// Entry must stay alive while holder still holds the lock.
	km.mu.Lock()
	entry := km.entries["vm-b"]
	users := 0
	if entry != nil {
		users = entry.users
	}
	km.mu.Unlock()
	if entry == nil || users != 1 {
		t.Fatalf("while held, entry=%v users=%d, want non-nil users=1", entry, users)
	}

	unlock()
	km.mu.Lock()
	remaining := len(km.entries)
	km.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected entry evicted after holder releases, got %d", remaining)
	}
}
