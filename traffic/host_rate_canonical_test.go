package traffic

import (
	"net/http"
	"testing"
	"time"
)

// TR-14: the per-host rate bucket was keyed by the raw hostname while
// policies canonicalized (lowercase, trailing dot), so EXAMPLE.com. and
// example.com each got a full bucket — the cap multiplied per variant.
func TestHostRateBucketSharesCanonicalVariants(t *testing.T) {
	tr := &Traffic{hostRate: map[string]*hostRateState{}, hostRPS: 50, hostBurst: 1}
	tr.waitHost("EXAMPLE.com.")
	start := time.Now()
	tr.waitHost("example.com")
	if elapsed := time.Since(start); elapsed < 10*time.Millisecond {
		t.Fatalf("case/dot variant escaped the shared bucket (%s)", elapsed)
	}
}

// TR-14: penalizeHost early-returned when hostRPS<=0 (the default), so
// the 403/429 cooldown never applied unless an operator had enabled
// static pacing — and waitHost returned before ever checking it.
func TestPenalizeHostCooldownAppliesAtDefaultRPS(t *testing.T) {
	tr := &Traffic{hostRate: map[string]*hostRateState{}} // hostRPS 0 = default
	tr.penalizeHost("EXAMPLE.com.")
	done := make(chan struct{})
	go func() {
		defer close(done)
		tr.waitHost("example.com")
	}()
	select {
	case <-done:
		t.Fatal("waitHost returned during penalize cooldown at default RPS=0")
	case <-time.After(600 * time.Millisecond):
		// Still cooling down, as required. The goroutine exits on its own
		// when the 5s cooldown expires.
	}
}

// The WAF breaker keyed by raw host too (lowercase only, trailing dot
// kept), so a breaker cooldown tripped under one spelling did not hold
// under another.
func TestWAFBreakerSharesCanonicalVariants(t *testing.T) {
	b := newWAFBreaker()
	if delay := b.ObserveResponse("EXAMPLE.com.", http.StatusTooManyRequests, nil); delay <= 0 {
		t.Fatalf("429 did not trip the breaker")
	}
	if rem := b.CooldownRemaining("example.com"); rem <= 0 {
		t.Fatalf("breaker cooldown not shared across case/dot variants")
	}
}
