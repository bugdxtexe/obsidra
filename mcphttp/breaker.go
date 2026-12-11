package mcphttp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// ErrCircuitOpen is returned instead of sending an RPC to a server whose breaker
// is open, so a caller can switch method or server immediately instead of waiting
// out a timeout. Test for it with errors.Is.
var ErrCircuitOpen = errors.New("mcp circuit open: this MCP server is failing, switch method or retry later")

// Default breaker policy: a handful of consecutive transport failures open the
// circuit, it cools for tens of seconds, and only a few calls per server are in
// flight. Vars rather than consts so tests can shrink them instead of sleeping.
var (
	breakerFailureThreshold = 5
	breakerCooldown         = 30 * time.Second
	breakerMaxConcurrency   = 4
)

// breakerMaxEntries bounds the process-wide registry (IN-28): a long-lived
// process polling many distinct server configurations (rotating endpoints or
// header sets) must not accumulate a breaker per identity forever. At the
// cap, inserting a new entry evicts the least-recently-used one. A var so
// tests can shrink it.
var breakerMaxEntries = 256

// breakers is process-wide on purpose: server/ builds a fresh Client every
// discovery and poll round, so a per-Client breaker would forget each failure and
// a worker fleet would keep hammering the same dead server. Keying by identity
// also makes the in-flight cap cover the whole process. The map is guarded by
// breakersMu and breakerOrder tracks recency (front = least recently used).
var (
	breakersMu   sync.Mutex
	breakers     = map[string]*breaker{}
	breakerOrder []string
)

// breakerFor returns the shared breaker for one server configuration, creating it
// on first use. Every client that keeps the same name, endpoint and headers for a
// server therefore shares its health state and in-flight cap.
func breakerFor(server, endpoint string, headers map[string]string) *breaker {
	key := breakerKey(server, endpoint, headers)
	breakersMu.Lock()
	defer breakersMu.Unlock()
	if existing, ok := breakers[key]; ok {
		breakerTouchLocked(key)
		return existing
	}
	created := newBreaker(breakerFailureThreshold, breakerCooldown, breakerMaxConcurrency)
	breakers[key] = created
	breakerOrder = append(breakerOrder, key)
	for breakerMaxEntries > 0 && len(breakers) > breakerMaxEntries {
		oldest := breakerOrder[0]
		breakerOrder = breakerOrder[1:]
		delete(breakers, oldest)
	}
	return created
}

// breakerTouchLocked marks key most-recently-used. Callers hold breakersMu.
func breakerTouchLocked(key string) {
	for i, k := range breakerOrder {
		if k == key {
			breakerOrder = append(breakerOrder[:i:i], breakerOrder[i+1:]...)
			break
		}
	}
	breakerOrder = append(breakerOrder, key)
}

// resetBreakersForTest clears the registry. Test-only seam.
func resetBreakersForTest() {
	breakersMu.Lock()
	defer breakersMu.Unlock()
	breakers = map[string]*breaker{}
	breakerOrder = nil
}

func breakerCountForTest() int {
	breakersMu.Lock()
	defer breakersMu.Unlock()
	return len(breakers)
}

// breakerKey identifies one server configuration. Credentials decide
// reachability, so the header set is part of the identity: a working token and a
// revoked one must not share state. Headers are hashed so the registry never
// stores a bearer token as a key that a later debug dump could print.
func breakerKey(server, endpoint string, headers map[string]string) string {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var canonical strings.Builder
	for _, name := range names {
		canonical.WriteString(name)
		canonical.WriteByte('=')
		canonical.WriteString(headers[name])
		canonical.WriteByte(0)
	}
	sum := sha256.Sum256([]byte(canonical.String()))
	return server + "\x00" + endpoint + "\x00" + hex.EncodeToString(sum[:])
}

// breaker is a per-server circuit breaker plus an in-flight cap. A nil breaker, or
// the zero value (no token channel), is disabled: clients built directly by tests
// and callers that opt out keep the pre-breaker behaviour, so wiring a breaker in
// cannot change how an existing transport behaves when it is absent.
type breaker struct {
	// sem caps concurrent calls; the slot is held for the whole RPC so a server
	// sees at most this many simultaneous requests from the process.
	sem chan struct{}

	// now is time.Now in production. Tests replace it to cross a cooldown
	// without a real sleep.
	now func() time.Time

	mu         sync.Mutex
	failures   int           // consecutive transport failures since the last success
	threshold  int           // failures that open the circuit
	cooldown   time.Duration // how long the circuit stays open before one probe
	openUntil  time.Time     // zero = closed
	probing    bool          // a single half-open probe is in flight
	generation uint64        // invalidates outcomes admitted before a trip
}

// newBreaker builds one circuit with explicit knobs. A threshold or cap below 1
// is clamped because a zero-size token channel would deadlock every call.
func newBreaker(failureThreshold int, cooldown time.Duration, maxConcurrent int) *breaker {
	if failureThreshold < 1 {
		failureThreshold = 1
	}
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	return &breaker{
		sem:       make(chan struct{}, maxConcurrent),
		now:       time.Now,
		threshold: failureThreshold,
		cooldown:  cooldown,
	}
}

func (b *breaker) disabled() bool { return b == nil || b.sem == nil }

// enter reserves one call slot and returns the release function to call with the
// outcome. While the circuit cools down every call is refused immediately; after
// the cooldown exactly one caller becomes the half-open probe, because the probe
// flag is set under the same lock that decides admission.
func (b *breaker) enter(ctx context.Context) (func(error), error) {
	if b.disabled() {
		return func(error) {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.coolingDown() {
		return nil, ErrCircuitOpen
	}

	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	b.mu.Lock()
	// Re-check under the lock: several callers can pass the fast check together
	// when the cooldown expires, but only one may become the probe.
	if b.coolingDownLocked() {
		b.mu.Unlock()
		<-b.sem
		return nil, ErrCircuitOpen
	}
	probe := !b.openUntil.IsZero()
	if probe {
		b.probing = true
	}
	generation := b.generation
	b.mu.Unlock()

	return func(err error) {
		defer func() { <-b.sem }()
		b.finish(ctx, generation, probe, err)
	}, nil
}

// coolingDown reports whether the circuit must refuse calls right now.
func (b *breaker) coolingDown() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.coolingDownLocked()
}

// coolingDownLocked reports whether an open (or half-open) circuit refuses a
// caller. A zero openUntil means the circuit has never tripped, which is how the
// closed state is represented. Callers hold b.mu.
func (b *breaker) coolingDownLocked() bool {
	return !b.openUntil.IsZero() && (b.now().Before(b.openUntil) || b.probing)
}

// finish records one call outcome. A result admitted before a later trip is
// dropped: a late success does not prove recovery and must not close a circuit
// that should stay open.
func (b *breaker) finish(ctx context.Context, generation uint64, probe bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if generation != b.generation {
		return
	}
	if probe {
		b.probing = false
	}
	if err == nil {
		b.failures = 0
		b.openUntil = time.Time{}
		return
	}
	if benignFailure(ctx, err) {
		return
	}
	b.failures++
	if probe || b.failures >= b.threshold {
		b.openUntil = b.now().Add(b.cooldown)
		b.generation++
		b.failures = 0
	}
}

// benignFailure reports errors that say nothing about the server's health. A
// cancelled caller means our own worker gave up; a JSON-RPC error means the server
// answered. A client-side timeout still counts, since a hung server is what this
// breaker exists for.
func benignFailure(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return true
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	var rpc *rpcError
	return errors.As(err, &rpc)
}
