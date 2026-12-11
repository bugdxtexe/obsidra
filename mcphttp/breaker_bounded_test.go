package mcphttp

import "testing"

// IN-28: the process-wide breaker registry is bounded. With a shrunken cap,
// inserting beyond it evicts the oldest entry (LRU-ish), while the surviving
// entries keep their identity.
func TestBreakerRegistryIsBoundedAndEvictsOldest(t *testing.T) {
	oldCap := breakerMaxEntries
	breakerMaxEntries = 4
	t.Cleanup(func() {
		breakerMaxEntries = oldCap
		resetBreakersForTest()
	})
	resetBreakersForTest()

	first := breakerFor("in28-a", "http://a.invalid", nil)
	_ = first
	breakerFor("in28-b", "http://b.invalid", nil)
	breakerFor("in28-c", "http://c.invalid", nil)
	breakerFor("in28-d", "http://d.invalid", nil)
	if n := breakerCountForTest(); n > 4 {
		t.Fatalf("registry holds %d entries, want <= 4", n)
	}
	// Touching a makes it most-recent; inserting e must evict b (now oldest),
	// not a.
	if again := breakerFor("in28-a", "http://a.invalid", nil); again != first {
		t.Fatal("touching in28-a must return the same breaker")
	}
	breakerFor("in28-e", "http://e.invalid", nil)
	if n := breakerCountForTest(); n > 4 {
		t.Fatalf("registry holds %d entries after eviction, want <= 4", n)
	}
	if again := breakerFor("in28-a", "http://a.invalid", nil); again != first {
		t.Fatal("recently-used in28-a was evicted; LRU order not maintained")
	}
}
