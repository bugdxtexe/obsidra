package agent

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// accountDenialStore opportunistically purges expired entries once the
// process-global cache exceeds 1024 entries. Probe + pin the semantics:
// expired entries are swept, fresh entries are retained, and the sweep
// keeps the map from accumulating stale denials indefinitely. (With only
// fresh distinct keys the map grows by distinct key count — the bound that
// matters operationally is that stale entries cannot accumulate past the
// threshold sweep.)
func TestAccountDenialStorePurgeBounded(t *testing.T) {
	ctx := context.Background()
	accountDenialCache.Lock()
	accountDenialCache.denied = map[string]accountDenial{}
	accountDenialCache.Unlock()
	t.Cleanup(func() {
		accountDenialCache.Lock()
		accountDenialCache.denied = map[string]accountDenial{}
		accountDenialCache.Unlock()
	})

	fresh := 1030
	for i := 0; i < fresh; i++ {
		in := accountToolInput{Action: "get", ID: fmt.Sprintf("purge-fresh-%d", i), Reveal: true}
		accountDenialStore(ctx, in, "fresh denial")
	}
	// Seed expired entries directly (store would stamp them fresh).
	accountDenialCache.Lock()
	expired := 40
	for i := 0; i < expired; i++ {
		in := accountToolInput{Action: "get", ID: fmt.Sprintf("purge-stale-%d", i), Reveal: true}
		accountDenialCache.denied[accountDenialKey(ctx, in)] = accountDenial{
			at:     time.Now().Add(-accountDenialTTL - time.Minute),
			reason: "stale denial",
		}
	}
	before := len(accountDenialCache.denied)
	accountDenialCache.Unlock()
	t.Logf("before trigger store: %d entries (fresh=%d expired=%d)", before, fresh, expired)

	// One more store crosses/passes the 1024 threshold and runs the sweep.
	trigger := accountToolInput{Action: "get", ID: "purge-trigger", Reveal: true}
	accountDenialStore(ctx, trigger, "trigger denial")

	accountDenialCache.Lock()
	defer accountDenialCache.Unlock()
	remainingStale := 0
	for k, d := range accountDenialCache.denied {
		if time.Since(d.at) > accountDenialTTL {
			remainingStale++
			t.Logf("stale entry survived sweep: %q", k)
		}
	}
	t.Logf("after sweep: %d entries, %d stale remaining", len(accountDenialCache.denied), remainingStale)
	if remainingStale != 0 {
		t.Fatalf("purge left %d expired entries in cache", remainingStale)
	}
	// All fresh entries (plus the trigger) must survive: the sweep only
	// removes expired ones.
	if got := len(accountDenialCache.denied); got != fresh+1 {
		t.Fatalf("cache size after sweep = %d, want %d fresh entries retained", got, fresh+1)
	}
	if _, ok := accountDenialCache.denied[accountDenialKey(ctx, trigger)]; !ok {
		t.Fatal("trigger entry missing after sweep")
	}
}
