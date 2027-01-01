// Package agent wires real LLM-driven planner and work agents (on top of the
// agent-core SDK) to the dual SQLite graph. See docs/Obsidra-architecture-design.md
// §4.3 (planner) and §4.4 (work agent).
//
// Provider configuration is read from the environment so the system runs with
// any Anthropic- or OpenAI-format endpoint. If no key is configured, FromEnv
// returns ok=false and the exploration engine stays idle (an LLM is required).
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/agentcore"
	"obsidra-sdk/compaction"
	"obsidra-sdk/llm"
	acperm "obsidra-sdk/permission"
	"obsidra-sdk/transcript"
	"obsidra/llmpolicy"
	"obsidra/llmrec"
)

// Config describes the LLM backend resolved from the environment.
type Config struct {
	// Session-affinity intent (ARTEX llmpolicy port). Zero value preserves the
	// legacy behavior (a non-empty SessionHeaderKey is sent as a custom header,
	// nothing else); DB profiles always carry explicit modes (see db.SaveProfile).
	llmpolicy.Options
	Format  llm.Format
	BaseURL string
	APIKey  string
	Model   string
	// Proxy routes all LLM requests through the given proxy URL (http/https/socks5,
	// optionally with user:pass@ credentials). Empty means direct — it does NOT
	// fall back to the standard *_PROXY environment variables.
	Proxy string
	// RatePerSecond / RatePerMinute cap the shared request rate across ALL agents
	// using the provider (0 = that window unlimited).
	RatePerSecond float64
	RatePerMinute float64
	// ContextWindowK is the model's context window in K tokens (user-configured),
	// used to size compaction thresholds. 0 = default; see CompactionWindow.
	ContextWindowK int
	// ThinkingType independently controls the thinking on/off field (thinking.type):
	//   "" = do not send (default, compatible with models that don't support the field); "disabled" = explicitly off;
	//   "enabled" = on. Fully decoupled from ReasoningEffort - some APIs have no thinking field and
	//   activate thinking through the effort parameter alone, so the two can be set separately.
	ThinkingType string
	// ReasoningEffort independently controls the thinking intensity field:
	//   "" = do not send (default); "low"/"medium"/"high"/"xhigh"/"max" = the matching level.
	//   Mapped to the top-level reasoning_effort for OpenAI; to output_config.effort for Anthropic.
	ReasoningEffort string
	// Stream controls whether this profile uses the streaming (SSE) API. true (default) = streaming; false = true
	// non-streaming (sends stream:false, gets the complete JSON in one shot, goes through Provider.Complete). Non-streaming dodges
	// some gateways' poor SSE implementations (empty frames, dropped thinking fields) at the cost of losing live progress/live
	// token counts during a run. Mapped to agentcore.Options.NonStreaming = !Stream.
	Stream bool
	// MaxTokens is the output cap per reply (tokens). 0 = do not send the field, letting the server default
	// decide (legacy behavior). Different from ContextWindowK: that is the model's total capacity, used locally to compute the compaction threshold
	// and never sent in a request; this value goes out with every request. Mapped to agentcore.Options.MaxTokens.
	MaxTokens int
	// MaxTokensField picks which request field name MaxTokens uses, only effective for format=openai:
	//   "" = max_tokens (default); "max_completion_tokens" = the new field.
	// OpenAI reasoning models (o series/GPT-5) only accept the latter and report
	// unsupported_parameter when they get max_tokens, while most compatible gateways only accept the former, so it is not inferred automatically - the user picks per endpoint.
	MaxTokensField string
	// CompactionThresholdTokens, when > 0, pins the token count at which the
	// agent compacts context instead of deriving the threshold from the model
	// window alone. 0 = automatic (historical behavior). Clamped to the
	// effective window by the compactor so a bad value can never disable
	// compaction.
	CompactionThresholdTokens int
	// SessionHeaderKey names the custom session header. With Options (llmpolicy)
	// it resolves per endpoint: Custom sends this name on every request, Auto
	// uses the endpoint table by host+format (this name is then ignored), Off
	// sends nothing. The value is the current session id from
	// transcript.WithSessionID, so one shared provider sends a different value
	// per session. Zero Options + non-empty key = legacy custom behavior.
	SessionHeaderKey string
	// Retry holds this configuration's resolved retry parameters (profile override → global policy → built-in default, resolved
	// server-side). See RetryConfig for what the three layers mean; a zero value = keep the built-in defaults entirely.
	Retry RetryConfig
}

// RetryConfig holds the retry parameters that travel with one LLM configuration. The "attempts" of each layer share one meaning:
// 0 = use the built-in default attempts; negative = disable that layer's retries; >0 = use that value. Each layer's "interval":
// 0 = keep that layer's original exponential backoff; >0 = switch to this fixed interval.
type RetryConfig struct {
	// ConnectAttempts/ConnectInterval: SDK connect retries (connection reset/timeout/429/5xx, before the stream starts),
	// mapped straight to llm.Config.MaxRetries / RetryInterval. Default 3 attempts, exponential from 0.5s (capped at 8s).
	ConnectAttempts int
	ConnectInterval time.Duration
	// EmptyAttempts/EmptyInterval: SDK empty-response retries (completed but no content block, openai
	// format only), mapped to llm.Config.EmptyResponseRetries / EmptyResponseInterval.
	// Default 2 attempts on the same exponential ladder.
	EmptyAttempts int
	EmptyInterval time.Duration
	// StreamAttempts/StreamInterval: same-provider safe-window retries - a layer this project adds on top of the
	// SDK, replaying a broken stream/overload/in-stream 429 only when "no output has reached the caller yet". The SDK does not see it;
	// it is consumed by server/task_llm.go. Default 2 attempts, exponential from 0.5s (capped at 4s).
	StreamAttempts int
	StreamInterval time.Duration
}

// compaction window resolution bounds (in K tokens). Below the floor the
// threshold math (window − summary reserve − buffer) would go non-positive and
// compaction would fire every turn; above the cap it would never fire.
const (
	defaultWindowK = 200  // unset → assume a 200K window (Claude default)
	minWindowK     = 32   // floor so effectiveWindow stays comfortably positive
	maxWindowK     = 1000 // cap at 1M tokens (user request)
)

// inferModelWindowK returns 1000 (1M tokens) for model families whose native
// context window is 1M tokens when the profile left ContextWindowK at 0, and
// defaultWindowK (200K) otherwise. Without this, a 1M-context DeepSeek V4.1
// Flash or Claude Opus 5 profile with context_window_k=0 silently clamps to
// 200K and triggers MicroCompact at 108K tokens.
func inferModelWindowK(model string) int {
	m := strings.ToLower(strings.TrimSpace(model))
	for _, marker := range []string{
		"deepseek-flash",
		"deepseek-v4",
		"claude-opus-4-8",
		"claude-opus-5",
		"claude-sonnet-5",
		"claude-mythos-5",
		"gemini-2.5",
		"gemini-3",
		"gemini-4",
	} {
		if strings.Contains(m, marker) {
			return maxWindowK
		}
	}
	return defaultWindowK
}

// CompactionWindow returns the model context window in TOKENS for compaction
// thresholds, resolved from the user-configured size (ContextWindowK). 0/unset →
// inferred from the model family (1M for 1M-context models, 200K default);
// otherwise clamped to [32K, 1M] so compaction stays effective.
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = inferModelWindowK(c.Model)
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// CompactionLimits is the per-profile long-run context policy: an optional
// explicit compaction trigger (tokens) and the reply output cap used to size
// the summarizer reservation. Zero values preserve the historical defaults.
type CompactionLimits struct {
	ThresholdTokens int
	MaxOutputTokens int
}

// CompactionLimits returns the long-run context policy derived from this config.
func (c Config) CompactionLimits() CompactionLimits {
	return CompactionLimits{
		ThresholdTokens: c.CompactionThresholdTokens,
		MaxOutputTokens: c.MaxTokens,
	}
}

// compactionConfig builds the agent-core compaction config for a context window
// in tokens. agentcore.NewSession wires the summarizer (same provider) when this
// is set on Options.Compaction.
//
// Aligns with high-cache long-horizon regimes:
//   - MicroThresholdPct: 85 (do not mutate historical tool outputs or break the
//     prompt cache prefix until 85% of the effective context window is reached)
//   - MicroKeepRecent: 32 (keep the last 32 tool outputs verbatim so Rung 1..3
//     tokens, IDs, headers and response bodies remain directly readable)
//   - KeepRecent: 24 (keep the last 24 messages un-summarized on AutoCompact)
func compactionConfig(windowTokens int) *compaction.Config {
	return compactionConfigWithLimits(windowTokens, CompactionLimits{})
}

// compactionConfigWithLimits is compactionConfig plus per-profile long-run
// controls. ThresholdTokens=0 and MaxOutputTokens=0 keep the exact historical
// defaults; a positive threshold is clamped to the effective window so a stale
// or oversized value can never turn compaction off.
func compactionConfigWithLimits(windowTokens int, limits CompactionLimits) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	cfg := &compaction.Config{
		ContextWindow:     windowTokens,
		KeepRecent:        24,
		MicroKeepRecent:   32,
		MicroThresholdPct: 85,
	}
	if limits.MaxOutputTokens > 0 {
		// Never reserve less than the historical 8000-token default: a small
		// per-reply cap must not move the compaction threshold later.
		mo := limits.MaxOutputTokens
		if mo < 8000 {
			mo = 8000
		}
		// Never let a large per-reply cap eat a small (scout/tier) window:
		// the summarizer reservation must leave the effective window and
		// automatic threshold positive.
		maxReserve := windowTokens / 4
		if windowTokens <= 40000 && maxReserve > windowTokens-14000 {
			maxReserve = windowTokens - 14000
		}
		if maxReserve < 1000 {
			maxReserve = 1000
		}
		if mo > maxReserve {
			mo = maxReserve
		}
		cfg.MaxOutputTokens = mo
	}
	if limits.ThresholdTokens > 0 {
		// Clamp against the context window; the compactor additionally caps an
		// explicit threshold at the automatic threshold so it can only trigger
		// earlier, never delay compaction.
		t := limits.ThresholdTokens
		if t > windowTokens {
			t = windowTokens
		}
		cfg.CompactionThresholdTokens = t
	}
	return cfg
}

// FromEnv resolves the LLM provider config:
//
//	OBSIDRA_LLM_PROVIDER = anthropic|openai (default: inferred from keys)
//	OBSIDRA_LLM_MODEL    = model id        (default: per provider)
//	OBSIDRA_LLM_BASE_URL = endpoint        (optional)
//	OBSIDRA_LLM_PROXY    = proxy URL        (optional; http/https/socks5)
//	ANTHROPIC_API_KEY / OPENAI_API_KEY         = credentials
func FromEnv() (Config, bool) {
	prov := os.Getenv("OBSIDRA_LLM_PROVIDER")
	anthKey := os.Getenv("ANTHROPIC_API_KEY")
	oaiKey := os.Getenv("OPENAI_API_KEY")

	if prov == "" {
		switch {
		case anthKey != "":
			prov = "anthropic"
		case oaiKey != "":
			prov = "openai"
		default:
			return Config{}, false
		}
	}

	c := Config{
		BaseURL: os.Getenv("OBSIDRA_LLM_BASE_URL"),
		Model:   os.Getenv("OBSIDRA_LLM_MODEL"),
		Proxy:   strings.TrimSpace(os.Getenv("OBSIDRA_LLM_PROXY")),
		// Streaming by default; OBSIDRA_LLM_STREAM=false/0/off explicitly turns it off and goes non-streaming.
		Stream: !isFalsy(os.Getenv("OBSIDRA_LLM_STREAM")),
	}
	switch prov {
	case "openai":
		c.Format = llm.FormatOpenAI
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	default:
		c.Format = llm.FormatAnthropic
		c.APIKey = anthKey
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	if c.APIKey == "" {
		return Config{}, false
	}
	return c, true
}

// ConfigFrom builds a Config from UI-provided strings (provider defaults to
// anthropic; model defaults per provider). Inputs are trimmed and the base URL
// is normalized to the API base the provider expects (the provider appends the
// endpoint path itself), so a full endpoint URL is tolerated.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	c := Config{
		Model:   strings.TrimSpace(model),
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true, // streaming by default; the caller overrides it per profile
	}
	switch strings.TrimSpace(provider) {
	case "openai":
		c.Format = llm.FormatOpenAI
		// provider appends "/chat/completions"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/chat/completions"), "/")
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		// provider appends "/responses"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/responses"), "/")
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	default:
		c.Format = llm.FormatAnthropic
		// provider appends "/v1/messages".
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/v1/messages"), "/")
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	return c
}

// isFalsy reports whether an env-var string explicitly requests "off". Empty or
// unrecognized → false (so an unset var keeps the streaming default).
func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// Provider returns the short provider name ("anthropic"/"openai").
func (c Config) Provider() string {
	switch c.Format {
	case llm.FormatOpenAI:
		return "openai"
	case llm.FormatOpenAIResponses:
		return "openai-responses"
	}
	return "anthropic"
}

// NewProvider builds an llm.Provider from the config. When a rate is set, the
// limiter lives on the single provider instance — so planner + all workers +
// main agent (which share this provider) are bounded by one shared rate limit.
func (c Config) NewProvider() (llm.Provider, error) {
	client, err := quotaAwareHTTPClient(c.Proxy, c.SessionHeaderKey, string(c.Format), c.Options)
	if err != nil {
		return nil, err
	}
	// Only OpenRouter documents per-call usage accounting; sending the request field to a
	// strict OpenAI-compatible server would be an unknown field, so it is opt-in by host.
	usageAccounting := strings.Contains(strings.ToLower(c.BaseURL), "openrouter.ai")
	lc := llm.Config{
		UsageAccounting: usageAccounting,
		Format:          c.Format,
		BaseURL:         c.BaseURL,
		APIKey:          c.APIKey,
		Model:           c.Model,
		HTTPClient:      client,
	}
	// The thinking switch and the intensity field are each passed through as-is (empty = that field is not sent). They are decoupled:
	// you may send only thinking.type, only effort, both, or neither.
	lc.ThinkingType = c.ThinkingType
	lc.ReasoningEffort = c.ReasoningEffort
	// Field-name choice for the output cap (empty = use max_tokens). The cap's value is not here: it comes with
	// agentcore.Options.MaxTokens each turn, and the provider only decides which key to put it in.
	lc.MaxTokensField = c.MaxTokensField
	// Retry parameters share the SDK's semantics (attempts 0=default/negative=off, interval 0=exponential backoff/>0=fixed), passed through as-is.
	lc.MaxRetries = c.Retry.ConnectAttempts
	lc.RetryInterval = c.Retry.ConnectInterval
	lc.EmptyResponseRetries = c.Retry.EmptyAttempts
	lc.EmptyResponseInterval = c.Retry.EmptyInterval
	if c.RatePerSecond > 0 || c.RatePerMinute > 0 {
		lc.RateLimit = &llm.RateLimit{PerSecond: c.RatePerSecond, PerMinute: c.RatePerMinute}
	}
	return llm.NewProvider(lc)
}

// IsQuotaExhaustedMessage deliberately recognizes only explicit balance,
// billing, credit, or quota-exhaustion signals. Generic 429/rate-limit text,
// authentication failures, network errors, and server failures are excluded.
var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	// Authentication/authorization and provider-side 5xx failures never rotate,
	// even when a gateway happens to echo a quota-looking phrase in the body.
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	// Provider APIs frequently describe an ordinary rate limit as "quota
	// exceeded", especially Google-style responses containing a quota metric.
	// These limits recover with time and must stay on the current provider.
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		"insufficient balance", "not enough credit", "quota used up", "payment overdue",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// gRPC RESOURCE_EXHAUSTED is overloaded for both account quota and ordinary
	// request-rate limiting. Preserve it as an explicit exhaustion signal only
	// when the same error does not identify a transient rate limit.
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// quotaAwareTransport preserves the SDK's normal retry behavior except for a 429
// whose body explicitly says the account quota/balance is exhausted. the SDK's
// retry loop treats every 429 as transient; normalizing only that response to
// 402 lets a task router fail over immediately while retaining the original
// response body for provider-specific classification and audit logs.
//
// It is also the single session-affinity application point (ARTEX llmpolicy
// port): per request it resolves llmpolicy for the actual URL+format and
// applies the resolved session header, the prompt_cache_key body field, and
// TokenHub 410 session recovery. An explicit custom SessionHeaderKey wins;
// otherwise the endpoint table applies by host+format.
type quotaAwareTransport struct {
	base http.RoundTripper
	// sessionHeaderKey, when non-empty, is the HTTP header name each request
	// carries; its value is the session id read from the request context. Empty
	// disables it. See Config.SessionHeaderKey.
	sessionHeaderKey string
	format           string
	options          llmpolicy.Options
	mu               sync.Mutex
	routes           map[string]routeBinding
}

type routeBinding struct {
	id      string
	expires time.Time
}

const maxAffinityBindings = 4096
const affinityIdleTTL = 24 * time.Hour

func (t *quotaAwareTransport) routeKey(req *http.Request, sid string) string {
	return strings.ToLower(req.URL.Scheme+"://"+req.URL.Host) + "\x00" + sid
}

// Only rotated IDs occupy the bounded map. A cold/new session uses the existing
// logical ID, preserving the bindings established before this feature.
func (t *quotaAwareTransport) routeFor(req *http.Request, sid string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := t.routeKey(req, sid)
	if b, ok := t.routes[key]; ok {
		if time.Now().Before(b.expires) {
			b.expires = time.Now().Add(affinityIdleTTL)
			t.routes[key] = b
			return b.id
		}
		delete(t.routes, key)
	}
	return sid
}

func (t *quotaAwareTransport) rotateFor(req *http.Request, sid, previous string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	key := t.routeKey(req, sid)
	if b, ok := t.routes[key]; ok && b.id != previous && time.Now().Before(b.expires) {
		return b.id
	}
	if t.routes == nil {
		t.routes = make(map[string]routeBinding)
	}
	if len(t.routes) >= maxAffinityBindings {
		var oldest string
		var expiry time.Time
		for k, b := range t.routes {
			if oldest == "" || b.expires.Before(expiry) {
				oldest, expiry = k, b.expires
			}
		}
		delete(t.routes, oldest)
	}
	id := "obsidra-" + transcript.NewSessionID()
	t.routes[key] = routeBinding{id, time.Now().Add(affinityIdleTTL)}
	return id
}

func (t *quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	sid := transcript.SessionIDFrom(req.Context())
	policy, perr := llmpolicy.Resolve(req.URL.String(), t.format, t.sessionHeaderKey, t.options)
	outgoing := req
	if perr == nil {
		if sid != "" && policy.PromptCacheKey && generationRequest(req, t.format) {
			rewritten, err := withPromptCacheKey(req, sid)
			if err != nil {
				if req.Body != nil {
					_ = req.Body.Close()
				}
				return nil, err
			}
			outgoing = rewritten
		}
		if sid != "" && policy.SessionHeader != "" {
			route := sid
			if policy.RecoverSession {
				route = t.routeFor(outgoing, sid)
			}
			outgoing.Header.Set(policy.SessionHeader, route)
		}
	} else if sid != "" && t.sessionHeaderKey != "" {
		// Invalid stored affinity settings fail open to the legacy custom
		// header rather than failing every request. SaveProfile validates new
		// writes, so this only covers pre-existing rows.
		outgoing.Header.Set(t.sessionHeaderKey, sid)
	}
	// When LLM recording is on, the Recorder puts a Capture on the context so the
	// raw wire bodies can be persisted. This is the only layer that still sees
	// them: the SDK builds the request body internally and decodes the SSE response
	// before either reaches the recorder.
	capt := llmrec.CaptureFrom(req.Context())
	capt.SetRequest(requestBodySnapshot(outgoing))

	resp, err := t.base.RoundTrip(outgoing)
	if err != nil || resp == nil {
		return resp, err
	}
	// Tee rather than read: a 200 is an SSE stream that must keep streaming. The
	// 429 branch below reads through this wrapper, so its body lands in the
	// capture before being replaced.
	resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)

	// TokenHub session recovery (ARTEX llmpolicy port): a 410 whose body code
	// is 410001 means the gateway expired the session binding. Rotate to a
	// fresh binding id and retry this request exactly once; later attempts
	// reuse the binding via routeFor. The 410 body (already captured by the
	// tee) is preserved verbatim unless it matches the expiry code.
	if perr == nil && policy.RecoverSession && resp.StatusCode == http.StatusGone {
		const maxErrorBody = 64 << 10
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody+1))
		if readErr != nil || len(body) > maxErrorBody {
			resp.Body = &prefixBody{Reader: io.MultiReader(bytes.NewReader(body), resp.Body), Closer: resp.Body}
		} else {
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(body))
			if tokenHubSessionExpired(body) && outgoing.GetBody != nil {
				retryBody, gerr := outgoing.GetBody()
				if gerr == nil {
					next := t.rotateFor(outgoing, sid, outgoing.Header.Get(policy.SessionHeader))
					retry := outgoing.Clone(req.Context())
					retry.Body = retryBody
					retry.Header.Set(policy.SessionHeader, next)
					_ = resp.Body.Close()
					log.Printf("[llm-affinity] platform=tokenhub status=410 code=410001 recovery_attempt=1")
					recovered, rerr := t.base.RoundTrip(retry)
					status := 0
					if recovered != nil {
						status = recovered.StatusCode
						recovered.Body = capt.TeeResponse(recovered.StatusCode, recovered.Body)
					}
					log.Printf("[llm-affinity] platform=tokenhub recovery_status=%d transport_error=%t", status, rerr != nil)
					if recovered == nil || rerr != nil {
						return recovered, rerr
					}
					// Fall through with the recovered response so the 429
					// quota normalization below still applies to it.
					resp = recovered
				}
			}
		}
	}

	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr != nil {
		return resp, nil
	}
	if IsQuotaExhaustedMessage(string(body)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
	}
	return resp, nil
}

// withPromptCacheKey adds prompt_cache_key (ARTEX llmpolicy port): the SDK
// serializes requests into replayable JSON bodies, so keep the fields as raw
// JSON and only add the request-scoped cache key. Never mutate caller headers
// or reuse a body reader across retries.
func withPromptCacheKey(req *http.Request, sid string) (*http.Request, error) {
	if req.GetBody == nil {
		return nil, fmt.Errorf("cache affinity requires a replayable JSON request")
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return nil, fmt.Errorf("cache affinity requires a JSON object")
	}
	sum := sha256.Sum256([]byte(sid))
	fields["prompt_cache_key"], _ = json.Marshal(hex.EncodeToString(sum[:]))
	data, err = json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	outgoing := req.Clone(req.Context())
	outgoing.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	outgoing.Body, _ = outgoing.GetBody()
	outgoing.ContentLength = int64(len(data))
	outgoing.Header.Del("Content-Length")
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return outgoing, nil
}

type prefixBody struct {
	io.Reader
	io.Closer
}

func tokenHubSessionExpired(body []byte) bool {
	// ARTEX decoded into a typed struct, which rejects the whole body when
	// "error" is a plain string (a shape TokenHub also returns). Decode the
	// top level loosely instead so the code check survives either shape.
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return false
	}
	code := bytes.TrimSpace(fields["code"])
	if len(code) == 0 {
		var errObj map[string]json.RawMessage
		if json.Unmarshal(fields["error"], &errObj) == nil {
			code = bytes.TrimSpace(errObj["code"])
		}
	}
	return bytes.Equal(code, []byte("410001")) || bytes.Equal(code, []byte(`"410001"`))
}

func generationRequest(req *http.Request, format string) bool {
	if req.Method != http.MethodPost {
		return false
	}
	suffix := map[string]string{"openai": "/chat/completions", "openai-responses": "/responses", "anthropic": "/messages"}[format]
	return suffix != "" && strings.HasSuffix(strings.TrimRight(req.URL.Path, "/"), suffix)
}

// requestBodySnapshot copies an outgoing request body without consuming it.
// the SDK builds every model request from a *bytes.Reader, so net/http populates
// GetBody and the copy has no effect on what gets sent.
func requestBodySnapshot(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	return string(b)
}

func quotaAwareHTTPClient(proxy, sessionHeaderKey, format string, options llmpolicy.Options) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Bound upstream hangs: OpenRouter/proxy stalls previously hung open for up to 3.2 hours
	// when ResponseHeaderTimeout was 0 (infinite). 180s allows slow reasoning prefill while
	// ensuring wedged TCP/TLS connections fail fast and trigger retry/failover.
	transport.TLSHandshakeTimeout = 20 * time.Second
	transport.ResponseHeaderTimeout = 180 * time.Second
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		transport.Proxy = nil // empty = direct connection, without falling back to the HTTP_PROXY/HTTPS_PROXY environment variables
	} else {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("llm: invalid proxy %q: %w", proxy, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
		case "":
			return nil, fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", proxy)
		default:
			return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{Transport: &quotaAwareTransport{base: transport, sessionHeaderKey: strings.TrimSpace(sessionHeaderKey), format: format, options: options}}, nil
}

// logTestConnection prints the raw HTTP status code(s) and response body of a
// connection test to the server log, so "test connection" leaves a diagnosable trail of
// exactly what the gateway returned — 401 bodies, quota text, empty frames — not
// just the collapsed ok/err the UI shows. Bodies are clipped to keep a chatty
// SSE stream from flooding the log.
func logTestConnection(c Config, capt *llmrec.Capture) {
	attempts := capt.Attempts()
	if len(attempts) == 0 {
		log.Printf("[llm-test] %s / %s @ %s — no HTTP request was sent (config parsing or connecting failed outright)",
			c.Provider(), c.Model, c.BaseURL)
		return
	}
	for i, a := range attempts {
		log.Printf("[llm-test] %s / %s @ %s — attempt %d/%d HTTP %d\nresponse body: %s",
			c.Provider(), c.Model, c.BaseURL, i+1, len(attempts), a.Status, clipBody(a.Body))
	}
}

// clipBody trims a wire body for logging. 4K is plenty to show an error JSON or
// the head of an SSE stream while bounding a runaway response.
func clipBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(empty)"
	}
	const max = 4096
	if len(s) > max {
		return runeBoundaryHead(s, max) + fmt.Sprintf("... (truncated, %d bytes total)", len(s))
	}
	return s
}

// TestConnection makes a minimal real completion to verify the provider/model/
// endpoint/key actually work. Returns the round-trip latency and the model's
// reply text.
func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	prov, err := c.NewProvider()
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Capture the raw wire traffic: what a connection test most needs to see is exactly what the gateway returned (status code + response body),
	// and once the SDK decodes the response into StreamEvents that is gone. quotaAwareTransport finds this
	// Capture in the context and fills in the status code and body of each HTTP attempt.
	ctx, capt := llmrec.NewCapture(ctx)
	defer logTestConnection(c, capt)
	// A connection test is a single-shot path that never goes through agentcore's session loop, so nothing attaches a
	// session id to the context. For endpoints configured with SessionHeaderKey (e.g. opencode zen requires
	// the x-opencode-session header and returns 400 MissingSessionID without it), that produces the gap where "the conversation works
	// but test connection returns 400". Attach a one-off random session id here so the test and a real conversation go through the
	// same header-sending logic; endpoints without SessionHeaderKey never read it, so there is no side effect.
	ctx = transcript.WithSessionID(ctx, "conntest-"+transcript.NewSessionID())
	start := time.Now()
	// MaxTokens must be generous: reasoning models (e.g. deepseek-v4-pro) emit a long stretch of
	// thinking before answering (measured: a single "ping" still burns ~2900 tokens). Give it only 32 and the model stays stuck in the "thinking stage"
	// and hits the output cap (finish=length), getting truncated - the connection test still counts as passing (err=nil) but shows
	// "interrupted/length/resume" clutter. Give it enough budget to emit OK cleanly (finish=stop).
	// EscalateMaxTokens stays false: no bumped retry on truncation, avoiding a replay loop that burns tokens for nothing.
	reply, err := agentcore.Run(ctx, agentcore.Options{
		Provider:       prov,
		SystemPrompt:   []string{"You are a connection test. Just output the two characters OK; do not think, do not explain, nothing else."},
		PermissionMode: acperm.ModeBypass,
		MaxTurns:       1,
		MaxTokens:      8192,
		NonStreaming:   !c.Stream, // run the connection test in this profile's real request/response mode
	}, "ping")
	lat := time.Since(start)
	if err != nil {
		return lat, "", err
	}
	// err==nil is not enough: a request can go through while the model emits not a single character (thinking burned the whole
	// budget, the body was swallowed by a safety policy, a compatibility layer dropped content). Such a configuration simply "says nothing" in a
	// conversation while the test reports success - exactly the gap this check removes. No visible body is always a failure.
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return lat, "", fmt.Errorf("model returned no content (the request succeeded but no text came back)")
	}
	return lat, reply, nil
}
