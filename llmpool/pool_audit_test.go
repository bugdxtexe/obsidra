package llmpool

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra-sdk/llm"
)

// IN-13: failover keyed off free-form "status NNN" anywhere in the error prose
// matched status-looking numbers in provider bodies. The anchored pattern
// requires the SDK's own "<prefix>: status <code>: <body>" shape.
func TestStatusOfRequiresColonShape(t *testing.T) {
	if got := statusOf(fmt.Errorf("anthropic: status 402: nope")); got != 402 {
		t.Errorf("sdk-shaped error: statusOf=%d, want 402", got)
	}
	if got := statusOf(errors.New("gateway replied status 400 Bad Request")); got != 0 {
		t.Errorf("colon-less status mention: statusOf=%d, want 0", got)
	}
	if got := statusOf(errors.New("quota status 429 exceeded, retry later")); got != 0 {
		t.Errorf("prose status mention: statusOf=%d, want 0", got)
	}
}

// IN-13 (conservative unknown): an error whose status cannot be parsed must
// not burn backup keys on what is probably a client error in drifted wording.
// Only pure transport failures (no status text at all) fail over.
func TestShouldFailoverUnknownFormatIsConservative(t *testing.T) {
	noFailover := []string{
		"gateway replied status 400 Bad Request",
		"provider_error: status 402 Payment Required",
		"invalid request: tool_use ids must be unique",
		"bad request: messages.0.content is required",
	}
	for _, s := range noFailover {
		if shouldFailover(context.Background(), errors.New(s)) {
			t.Errorf("unknown-format/client-looking error %q must not fail over", s)
		}
	}
	failover := []string{
		"dial tcp 1.2.3.4:443: connection reset by peer",
		"dial tcp: lookup api.example.test: no such host",
		"connection refused",
		"unexpected EOF",
		"anthropic: status 500: boom",
	}
	for _, s := range failover {
		if !shouldFailover(context.Background(), errors.New(s)) {
			t.Errorf("transport/server error %q must fail over", s)
		}
	}
}

// IN-14: when every member is cooling off (or too small for the request), the
// pool used to probe the known-dead head anyway — re-tripping it for another
// full ladder rung. It must return ErrExhausted without any provider call,
// naming the earliest cooling expiry when one is computable.
func TestAllCoolingReturnsExhaustedWithoutProbing(t *testing.T) {
	a, b := okProv("a", "a"), okProv("b", "b")
	reg := NewRegistry(nil, nil)
	now := time.Now().Truncate(time.Second)
	earliest := now.Add(3 * time.Minute)
	reg.Restore(1, State{Trips: 1, OpenUntil: now.Add(10 * time.Minute)})
	reg.Restore(2, State{Trips: 1, OpenUntil: earliest})
	p := New([]*Member{member(1, "a", 10, a), member(2, "b", 5, b)}, reg)

	_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("err = %v, want ErrExhausted", err)
	}
	if a.calls != 0 || b.calls != 0 {
		t.Fatalf("probed known-dead members: a=%d b=%d, want 0/0", a.calls, b.calls)
	}
	if !strings.Contains(err.Error(), earliest.Format(time.RFC3339)) {
		t.Fatalf("exhausted error %q must name earliest expiry %s", err, earliest.Format(time.RFC3339))
	}

	_, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{})
	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("Complete err = %v, want ErrExhausted", err)
	}
	if a.calls != 0 || b.calls != 0 {
		t.Fatalf("Complete probed known-dead members: a=%d b=%d, want 0/0", a.calls, b.calls)
	}
}

func TestAllTooSmallReturnsExhaustedWithoutProbing(t *testing.T) {
	a, b := okProv("a", "a"), okProv("b", "b")
	ma, mb := member(1, "a", 10, a), member(2, "b", 5, b)
	ma.WindowTokens, mb.WindowTokens = 1000, 2000
	p := New([]*Member{ma, mb}, NewRegistry(nil, nil))

	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText(strings.Repeat("x", 100_000))}}
	_, err := drain(p.Stream(context.Background(), req))
	if !errors.Is(err, ErrExhausted) {
		t.Fatalf("err = %v, want ErrExhausted", err)
	}
	if a.calls != 0 || b.calls != 0 {
		t.Fatalf("probed too-small members: a=%d b=%d, want 0/0", a.calls, b.calls)
	}
}

// IN-15: Pass used to delete all breaker state, wiping the backoff ladder — a
// flapping profile restarted at the 1-minute rung forever. Pass now decays
// Trips by half (keeping ladder memory) while clearing consecutive fails.
func TestPassHalvesTripsInsteadOfWiping(t *testing.T) {
	reg := NewRegistry(nil, nil)
	for i := 0; i < 3; i++ {
		reg.Trip(1, "402", true)
	}
	if got := reg.Get(1).Trips; got != 3 {
		t.Fatalf("setup Trips=%d, want 3", got)
	}
	reg.Pass(1)
	st := reg.Get(1)
	if st.Trips != 1 {
		t.Fatalf("Trips after Pass = %d, want 1 (halved, ladder memory kept)", st.Trips)
	}
	if st.Fails != 0 {
		t.Fatalf("Fails after Pass = %d, want 0", st.Fails)
	}
	if st.Open() {
		t.Fatal("a passing profile must not stay cooling")
	}
	// Ladder memory: the next hard trip climbs from the decayed rung (2nd =
	// 5min), not back to the 1-minute first rung.
	reg.Trip(1, "402", true)
	if d := time.Until(reg.Get(1).OpenUntil); d < 4*time.Minute || d > 5*time.Minute {
		t.Fatalf("cooldown after decayed trip = %v, want ~5min ladder rung 2", d)
	}
	// Decaying to zero forgets the profile entirely again.
	reg.Pass(1) // Trips 2 -> 1
	reg.Pass(1) // Trips 1 -> 0
	if _, held := reg.Snapshot()[1]; held {
		t.Fatalf("fully decayed state must be forgotten, snapshot=%v", reg.Snapshot())
	}
}
