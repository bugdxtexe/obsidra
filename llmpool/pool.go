package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"obsidra-sdk/llm"
)

// Member is one LLM profile in the chain, already built into a provider (wrapped
// with the recorder by the caller, so a failed attempt is still recorded under
// its own profile name).
type Member struct {
	ID       int64  // llm_profiles.id
	Name     string // profile name, for logs / UI
	Model    string
	Format   string // "anthropic" | "openai"
	Priority int    // the profile's configured priority (display only)
	Active   bool   // is_default (display only)
	// Rank is the ordering key the caller assigned: higher goes first, and members
	// sharing a Rank take turns leading (load-spreading across duplicate keys).
	// The caller encodes "active profile heads the chain" as a Rank above every
	// user-settable priority, so this type needs no policy of its own.
	Rank int
	// WindowTokens is the profile's context window in tokens. A member whose
	// window can't hold the request is skipped rather than made to fail on it.
	WindowTokens int
	Prov         llm.Provider
}

// RankActive is the Rank the caller gives the chain head (the active profile, or
// an explicitly bound one) so it always outranks any configured priority.
const RankActive = int(^uint(0)>>1) - 1

// ErrExhausted is returned when every member of the chain failed.
var ErrExhausted = errors.New("LLM rotation: all profiles unavailable")

// Pool is an llm.Provider that fails over across an ordered chain of members.
// It is safe for concurrent use: members are immutable after construction and
// all mutable state lives in the shared Registry.
type Pool struct {
	members []*Member // in chain order (active first, then priority DESC)
	health  *Registry
	rr      atomic.Uint64 // rotates the starting point within an equal-priority group
}

// New builds a Pool over members (already in chain order). Returns nil when the
// chain is empty. A single-member chain is still a valid Pool — it just behaves
// exactly like the bare provider.
func New(members []*Member, health *Registry) *Pool {
	if len(members) == 0 {
		return nil
	}
	if health == nil {
		health = NewRegistry(nil, nil)
	}
	return &Pool{members: members, health: health}
}

// Members returns the chain in order (read-only).
func (p *Pool) Members() []*Member { return p.members }

// Head returns the first member of the chain.
func (p *Pool) Head() *Member { return p.members[0] }

// Preference lets a caller steer failover ordering via context without changing
// the llm.Provider interface: fast/cheap scouts can prefer flash/mini/haiku
// models, and doubtful-negative re-checks can prefer an alternate vendor family.
type Preference string

const (
	PreferenceDefault   Preference = ""
	PreferenceFast      Preference = "fast"
	PreferenceAltVendor Preference = "alt_vendor"
)

type prefCtxKey struct{}

// WithPreference returns a derived context carrying the pool selection preference.
func WithPreference(ctx context.Context, pref Preference) context.Context {
	if pref == PreferenceDefault {
		return ctx
	}
	return context.WithValue(ctx, prefCtxKey{}, pref)
}

// PreferenceFrom reads the pool selection preference from ctx (default when unset).
func PreferenceFrom(ctx context.Context) Preference {
	if ctx == nil {
		return PreferenceDefault
	}
	if p, ok := ctx.Value(prefCtxKey{}).(Preference); ok {
		return p
	}
	return PreferenceDefault
}

// ModelFamily returns a coarse vendor/family identifier so alt_vendor routing
// picks a genuinely different model lineage rather than another key on the same family.
func ModelFamily(model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(m, "claude") || strings.Contains(m, "anthropic"):
		return "claude"
	case strings.Contains(m, "gpt") || strings.Contains(m, "o1") || strings.Contains(m, "o3") || strings.Contains(m, "o4") || strings.Contains(m, "codex"):
		return "openai"
	case strings.Contains(m, "gemini"):
		return "gemini"
	case strings.Contains(m, "deepseek"):
		return "deepseek"
	case strings.Contains(m, "glm") || strings.Contains(m, "chatglm") || strings.Contains(m, "bigmodel"):
		return "glm"
	case strings.Contains(m, "kimi") || strings.Contains(m, "moonshot"):
		return "kimi"
	case strings.Contains(m, "qwen"):
		return "qwen"
	case strings.Contains(m, "llama"):
		return "llama"
	default:
		if i := strings.IndexAny(m, "-/: "); i > 0 {
			return m[:i]
		}
		return m
	}
}

// IsFastModel reports whether a model identifier corresponds to a fast/light tier
// suitable for bounded scouts and sub-probes.
func IsFastModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	for _, kw := range []string{"flash", "mini", "haiku", "lite", "nano", "fast", "small"} {
		if strings.Contains(m, kw) {
			return true
		}
	}
	return false
}

// Stream implements llm.Provider with failover.
//
// The one hard rule: a member may only be abandoned BEFORE it has yielded any
// event. Once text or a tool_use has reached the caller, re-sending the same
// request to another model would duplicate output and corrupt the conversation
// history — so a mid-stream failure is surfaced as-is and left to the agent
// harness's resume logic. Fortunately the failures this exists for (402 no
// credit, 401 bad key, 429, 5xx) all surface during request establishment,
// before the body is read, so they always land in the safe window.
func (p *Pool) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	order := p.orderForContext(ctx, req)
	return func(yield func(llm.StreamEvent, error) bool) {
		if len(order) == 0 {
			err := p.exhaustedNoEligibleError()
			log.Printf("[llmpool] rotation chain exhausted (%d profiles, none eligible): %s", len(p.members), trimErr(err))
			yield(llm.StreamEvent{}, err)
			return
		}
		var lastErr error
		for i, m := range order {
			emitted := false
			var failed error
			for ev, err := range m.Prov.Stream(ctx, req) {
				if err != nil && !emitted && shouldFailover(ctx, err) {
					failed = err
					break // safe window: nothing reached the caller yet
				}
				emitted = true
				if !yield(ev, err) {
					return // caller stopped consuming (cancel / early exit)
				}
				if err != nil {
					return // terminal error already handed to the caller
				}
			}
			if failed == nil {
				p.health.Pass(m.ID) // completed (or failed in a non-failover way)
				return
			}
			lastErr = failed
			hard := isHardFailure(failed)
			if p.health.Trip(m.ID, trimErr(failed), hard) {
				log.Printf("[llmpool] profile %q(%s) tripped: %s", m.Name, m.Model, trimErr(failed))
			}
			if i+1 < len(order) {
				n := order[i+1]
				log.Printf("[llmpool] LLM failover: %q(%s) -> %q(%s), reason: %s",
					m.Name, m.Model, n.Name, n.Model, trimErr(failed))
			}
		}
		if lastErr == nil {
			lastErr = ErrExhausted
		}
		log.Printf("[llmpool] rotation chain exhausted (%d profiles all failed), last error: %s", len(order), trimErr(lastErr))
		yield(llm.StreamEvent{}, fmt.Errorf("%w: %v", ErrExhausted, lastErr))
	}
}

// Complete implements llm.Provider with failover for non-streaming calls. A
// non-streaming request is atomic — it never delivers partial output — so every
// failover-eligible failure lands in the safe window and the next member can be
// tried without risk of duplicated output. Mirrors Stream's health-tripping and
// chain-exhaustion behavior.
func (p *Pool) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	order := p.orderForContext(ctx, req)
	if len(order) == 0 {
		err := p.exhaustedNoEligibleError()
		log.Printf("[llmpool] rotation chain exhausted (%d profiles, none eligible): %s", len(p.members), trimErr(err))
		return llm.Message{}, "", llm.Usage{}, err
	}
	var lastErr error
	for i, m := range order {
		msg, sr, usage, err := m.Prov.Complete(ctx, req)
		if err == nil {
			p.health.Pass(m.ID)
			return msg, sr, usage, nil
		}
		if !shouldFailover(ctx, err) {
			// Non-failover error (e.g. ctx cancel, deterministic 4xx): surface as-is
			// without tripping or resetting health, matching Stream's non-failover path.
			return llm.Message{}, "", llm.Usage{}, err
		}
		lastErr = err
		hard := isHardFailure(err)
		if p.health.Trip(m.ID, trimErr(err), hard) {
			log.Printf("[llmpool] profile %q(%s) tripped: %s", m.Name, m.Model, trimErr(err))
		}
		if i+1 < len(order) {
			n := order[i+1]
			log.Printf("[llmpool] LLM failover: %q(%s) -> %q(%s), reason: %s",
				m.Name, m.Model, n.Name, n.Model, trimErr(err))
		}
	}
	if lastErr == nil {
		lastErr = ErrExhausted
	}
	log.Printf("[llmpool] rotation chain exhausted (%d profiles all failed), last error: %s", len(order), trimErr(lastErr))
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("%w: %v", ErrExhausted, lastErr)
}

// order picks the members to try, in order: skip those in a cooling-off window
// and those whose context window can't hold this request, then rotate within each
// equal-priority group so same-priority profiles share the load.
//
// IN-14: when everything is filtered out this returns empty and the caller
// surfaces ErrExhausted WITHOUT probing the head. The old fallback probed a
// known-dead (cooling) or known-too-small head anyway: a cooling profile's
// probe re-trips it onto the next ladder rung (self-perpetuating outage), and
// a too-small member is a guaranteed wasted round-trip. Failing fast with the
// earliest cooling expiry is strictly more honest than either.
func (p *Pool) order(req llm.CompletionRequest) []*Member {
	est := estimateTokens(req)
	var open []*Member
	for _, m := range p.members {
		if p.health.IsOpen(m.ID) {
			continue
		}
		if m.WindowTokens > 0 && est > m.WindowTokens {
			continue // would 400 on length — not a useful failover target
		}
		open = append(open, m)
	}
	if len(open) == 0 {
		return nil
	}
	return rotateGroups(open, p.rr.Add(1)-1)
}

// earliestCoolingExpiry returns the soonest OpenUntil among cooling members.
func (p *Pool) earliestCoolingExpiry() (time.Time, bool) {
	var earliest time.Time
	found := false
	for _, m := range p.members {
		if st := p.health.Get(m.ID); st.Open() && (!found || st.OpenUntil.Before(earliest)) {
			earliest, found = st.OpenUntil, true
		}
	}
	return earliest, found
}

// exhaustedNoEligibleError builds the typed error for the nothing-eligible
// case, naming the earliest cooling expiry when one is computable (IN-14).
func (p *Pool) exhaustedNoEligibleError() error {
	if t, ok := p.earliestCoolingExpiry(); ok {
		return fmt.Errorf("%w: no eligible profile (all cooling or too small for request); earliest cooling expiry %s", ErrExhausted, t.Format(time.RFC3339))
	}
	return fmt.Errorf("%w: no eligible profile (all cooling or too small for request)", ErrExhausted)
}

func (p *Pool) orderForContext(ctx context.Context, req llm.CompletionRequest) []*Member {
	ordered := p.order(req)
	if len(ordered) <= 1 {
		return ordered
	}
	pref := PreferenceFrom(ctx)
	switch pref {
	case PreferenceFast, PreferenceAltVendor:
		return reorderWithinRankGroups(ordered, p.trueHeadFamily(ordered), pref)
	}
	return ordered
}

// trueHeadFamily is the model family of the chain's true head: the first
// eligible member in original chain order (p.members), BEFORE equal-rank
// rotation. Anchoring alt-vendor to ordered[0] instead would anchor to
// whichever peer rotation happened to put first (IN-16).
func (p *Pool) trueHeadFamily(ordered []*Member) string {
	eligible := make(map[*Member]bool, len(ordered))
	for _, m := range ordered {
		eligible[m] = true
	}
	for _, m := range p.members {
		if eligible[m] {
			return ModelFamily(m.Model)
		}
	}
	return ModelFamily(ordered[0].Model)
}

// reorderWithinRankGroups applies a preference inside each contiguous
// equal-rank group only (IN-16). A preference may promote a fast or
// alternate-vendor member within its own rank group, but it never moves a
// member across a rank boundary — so a RankActive head is never demoted
// below a lower-ranked profile, and rank remains the primary ordering.
func reorderWithinRankGroups(ordered []*Member, headFam string, pref Preference) []*Member {
	var preferred func(*Member) bool
	switch pref {
	case PreferenceFast:
		preferred = func(m *Member) bool { return IsFastModel(m.Model) }
	case PreferenceAltVendor:
		preferred = func(m *Member) bool { return ModelFamily(m.Model) != headFam }
	default:
		return ordered
	}
	out := make([]*Member, 0, len(ordered))
	for i := 0; i < len(ordered); {
		j := i + 1
		for j < len(ordered) && ordered[j].Rank == ordered[i].Rank {
			j++
		}
		group := ordered[i:j]
		if len(group) > 1 {
			var first, rest []*Member
			for _, m := range group {
				if preferred(m) {
					first = append(first, m)
				} else {
					rest = append(rest, m)
				}
			}
			out = append(out, first...)
			out = append(out, rest...)
		} else {
			out = append(out, group...)
		}
		i = j
	}
	return out
}

// rotateGroups rotates each run of equal-ranked members by n, so profiles sharing
// a priority take turns going first (free load-spreading across duplicate keys).
// The chain head has its own Rank and always stays at the front.
func rotateGroups(in []*Member, n uint64) []*Member {
	out := make([]*Member, 0, len(in))
	for i := 0; i < len(in); {
		j := i + 1
		for j < len(in) && in[j].Rank == in[i].Rank {
			j++
		}
		g := in[i:j]
		if len(g) > 1 {
			off := int(n % uint64(len(g)))
			for k := range g {
				out = append(out, g[(k+off)%len(g)])
			}
		} else {
			out = append(out, g...)
		}
		i = j
	}
	return out
}

// statusRe pulls the HTTP status out of the SDK's error text, which is formatted
// as "<prefix>: status <code>: <body>" (obsidra-sdk/llm/retry.go). The SDK exposes no
// typed error, so the string is what we have. The trailing colon anchors the
// match to that shape (IN-13): a bare "status 429" mentioned inside a provider
// body or prose must not be read as the HTTP status of this call.
var statusRe = regexp.MustCompile(`status (\d{3}):`)

// statusOf returns the HTTP status carried by err, or 0 if it isn't one.
func statusOf(err error) int {
	m := statusRe.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	code, _ := strconv.Atoi(m[1])
	return code
}

// shouldFailover reports whether err justifies trying the next profile.
//
// Never fails over on context cancellation — that's the user stopping a task or a
// task-level timeout, and burning a backup key on it would both waste credit and
// pollute the run's termination diagnosis. Never on 400 either: a malformed or
// over-long request fails identically everywhere.
func shouldFailover(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	switch code := statusOf(err); {
	case code == 0:
		// IN-13 conservative unknown: statusOf==0 covers BOTH pure transport
		// failures (dial/reset/EOF — no status text at all) and errors whose
		// status wording drifted from the SDK shape (likely a 4xx in new
		// clothes). Fail over only for the former; burning a backup key on a
		// probable client error is the worse failure. Tradeoff documented:
		// a drifted 402 wording loses failover until the regex is updated,
		// which is preferable to failing over on every drifted 400.
		return isPureTransportError(err)
	case code == 400:
		return false // bad or over-long request: identical everywhere
	case code == 401, code == 402, code == 403, code == 404, code == 408, code == 429:
		return true
	case code == 409:
		// Gateway seat locks (60db machine_locked: seat held by another
		// machine) are profile-scoped, not request-shaped: fail over to the
		// next seat/profile. Generic 409s stay non-failover.
		m := strings.ToLower(err.Error())
		return strings.Contains(m, "machine_locked") || strings.Contains(m, "seat is in use")
	case code >= 500:
		return true
	}
	return false
}

// clientErrorMarkers are request-shaped substrings that mark an unparsed
// error as probably a client fault even when it carries no status text.
var clientErrorMarkers = []string{
	"invalid_request", "invalid request", "bad request", "unprocessable", "malformed",
}

// isPureTransportError reports whether err looks like a transport failure with
// no status text at all (IN-13): no "status" mention in any wording and no
// client-error marker. Dial/reset/DNS/EOF/timeout errors qualify; drifted
// status wording and request-validation prose do not.
func isPureTransportError(err error) bool {
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "status") {
		return false
	}
	for _, m := range clientErrorMarkers {
		if strings.Contains(text, m) {
			return false
		}
	}
	return true
}

// isHardFailure reports whether the failure is deterministic (the profile will
// keep failing until a human fixes it) rather than transient. Hard failures open
// the breaker on the first occurrence.
func isHardFailure(err error) bool {
	switch statusOf(err) {
	case 401, 402, 403, 404:
		return true
	}
	return false
}

// trimErr shortens an error for logs/UI — provider bodies can be long.
func trimErr(err error) string {
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// estimateTokens roughly sizes a request so members whose context window clearly
// can't hold it are skipped. Deliberately crude (~3.5 chars/token) and biased to
// over-estimate slightly; it only needs to tell "fits" from "nowhere near".
func estimateTokens(req llm.CompletionRequest) int {
	n := 0
	for _, s := range req.System {
		n += len(s)
	}
	for _, m := range req.Messages {
		n += blocksLen(m.Content)
	}
	for _, t := range req.Tools {
		// InputSchema is a decoded map, so its serialized size isn't available
		// cheaply — charge a flat ~120 chars per top-level property instead.
		n += len(t.Name) + len(t.Description) + len(t.InputSchema)*120
	}
	return n * 2 / 7 // ≈ len/3.5
}

func blocksLen(bs []llm.ContentBlock) int {
	n := 0
	for _, b := range bs {
		n += len(b.Text) + len(b.Thinking) + len(b.Input) + len(b.Name)
		if len(b.Content) > 0 {
			n += blocksLen(b.Content)
		}
	}
	return n
}
