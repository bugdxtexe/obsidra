package traffic

import (
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// wafBreakerState tracks consecutive throttle/challenge responses for one host
// and computes bounded exponential backoff with jitter so workers slow down
// automatically instead of drilling payloads through a WAF.
type wafBreakerState struct {
	consecutive int
	cooldownEnd time.Time
	lastSignal  time.Time
}

const (
	wafBreakerBaseDelay   = 2 * time.Second
	wafBreakerMaxBackoff  = 12 * time.Second
	wafBreakerMaxDelay    = 30 * time.Second
	wafBreakerResetWindow = 90 * time.Second
)

// WAFBreaker is a per-host adaptive circuit breaker for 429 / 503 / WAF-challenge 403
// responses. Plain deterministic code — no LLM judgment needed.
type WAFBreaker struct {
	mu     sync.Mutex
	hosts  map[string]*wafBreakerState
	nowFn  func() time.Time
	randFn func() float64
}

func newWAFBreaker() *WAFBreaker {
	return &WAFBreaker{
		hosts:  map[string]*wafBreakerState{},
		nowFn:  time.Now,
		randFn: rand.Float64,
	}
}

func (b *WAFBreaker) now() time.Time {
	if b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

// ObserveResponse inspects an HTTP response status & headers for a host.
//   - 2xx/3xx/400/401/404 resets the consecutive throttle streak.
//   - 429, 503, or WAF-fingerprinted 403 trips exponential backoff with jitter
//     (honoring Retry-After when present).
//
// Returns the applied cooldown duration (0 if not tripped).
func (b *WAFBreaker) ObserveResponse(host string, statusCode int, hdr http.Header) time.Duration {
	host = canonicalRateHost(host)
	if b == nil || host == "" {
		return 0
	}
	isThrottle := statusCode == http.StatusTooManyRequests ||
		statusCode == http.StatusServiceUnavailable ||
		(statusCode == http.StatusForbidden && looksLikeWAFBlock(hdr))

	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hosts == nil {
		b.hosts = map[string]*wafBreakerState{}
	}
	st := b.hosts[host]
	if !isThrottle {
		if st != nil && statusCode > 0 && statusCode < 500 && statusCode != http.StatusForbidden {
			st.consecutive = 0
		}
		return 0
	}
	if st == nil {
		st = &wafBreakerState{}
		b.hosts[host] = st
	}
	if !st.lastSignal.IsZero() && now.Sub(st.lastSignal) > wafBreakerResetWindow {
		st.consecutive = 0
	}
	st.consecutive++
	st.lastSignal = now

	// Exponential backoff: 2s, 4s, 8s, capped at wafBreakerMaxBackoff (12s) so
	// short scout intents are never frozen for 60s/request.
	shift := st.consecutive - 1
	if shift > 3 {
		shift = 3
	}
	delay := wafBreakerBaseDelay << shift
	if delay > wafBreakerMaxBackoff {
		delay = wafBreakerMaxBackoff
	}
	// Honor explicit Retry-After (seconds) when larger, capped at wafBreakerMaxDelay (30s).
	if ra := parseRetryAfterSeconds(hdr); ra > delay {
		if ra > wafBreakerMaxDelay {
			ra = wafBreakerMaxDelay
		}
		delay = ra
	}
	// Add +0..25% jitter to prevent thundering herd across concurrent workers.
	jf := 0.0
	if b.randFn != nil {
		jf = b.randFn()
	}
	delay += time.Duration(float64(delay) * 0.25 * jf)
	if delay > wafBreakerMaxDelay {
		delay = wafBreakerMaxDelay
	}
	until := now.Add(delay)
	if until.After(st.cooldownEnd) {
		st.cooldownEnd = until
	}
	return delay
}

// CooldownRemaining reports how long requests to host should pause right now.
func (b *WAFBreaker) CooldownRemaining(host string) time.Duration {
	host = canonicalRateHost(host)
	if b == nil || host == "" {
		return 0
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.hosts[host]
	if st == nil || !now.Before(st.cooldownEnd) {
		return 0
	}
	return st.cooldownEnd.Sub(now)
}

func looksLikeWAFBlock(hdr http.Header) bool {
	if hdr == nil {
		return false
	}
	// Plain app-level 403 (authz denial) — even behind Cloudflare where every
	// response carries Server: cloudflare + Cf-Ray — must NOT trip the WAF breaker.
	// Only explicit challenge / mitigation / rate-limit headers count.
	if hdr.Get("Retry-After") != "" || hdr.Get("Cf-Mitigated") != "" ||
		hdr.Get("X-Iinfo") != "" || hdr.Get("X-CDN") != "" ||
		hdr.Get("X-Akamai-Transformed") != "" || hdr.Get("X-DD-Debug") != "" ||
		hdr.Get("X-PX-Blocked") != "" || hdr.Get("X-RateLimit-Remaining") == "0" {
		return true
	}
	server := strings.ToLower(hdr.Get("Server"))
	if strings.Contains(server, "imperva") || strings.Contains(server, "datadome") ||
		strings.Contains(server, "awselb") {
		return hdr.Get("X-Amzn-Errortype") != "" || hdr.Get("X-Iinfo") != ""
	}
	return false
}

func parseRetryAfterSeconds(hdr http.Header) time.Duration {
	if hdr == nil {
		return 0
	}
	raw := strings.TrimSpace(hdr.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if ts, err := http.ParseTime(raw); err == nil {
		if d := time.Until(ts); d > 0 {
			return d
		}
	}
	return 0
}
