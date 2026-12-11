package programs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"obsidra/requestpolicy"
	"strings"
	"sync"
	"time"
)

// HackerOne endpoints and limits.
const (
	defaultHackerOneAPIBase    = "https://api.hackerone.com/v1"
	defaultHackerOneGraphQLURL = "https://hackerone.com/graphql"
	hackerOneUserAgent         = requestpolicy.DefaultAssessmentUserAgent
	hackerOnePageSize          = 100
	hackerOneMaxAttempts       = 3
	hackerOneMaxRetryAfter     = 60 * time.Second
	// hackerOneSnippetBytes caps how much of an error body reaches an error
	// string, so a misbehaving proxy cannot flood the logs.
	hackerOneSnippetBytes = 200
	hackerOneMaxBodyBytes = 8 << 20
)

// hackerOneMaxPages is a defensive stop: a broken links.next chain must not
// spin forever and hammer the platform. It is a variable so tests can shrink
// it; hitting it is reported as ErrScopeListingTruncated (IN-20), never as a
// complete listing.
var hackerOneMaxPages = 200

// hackerOneRetryBase is the backoff when the platform sends no Retry-After
// header: 2s for the first retry, then 4s. It is a variable so tests can shrink
// it instead of sleeping for seconds.
var hackerOneRetryBase = 2 * time.Second

// HackerOneClient reads programs from the HackerOne hacker API (REST) and the
// public HackerOne GraphQL endpoint.
//
// Fields follow the platform: REST needs Basic auth with Username and Token,
// while the GraphQL profile is public and must not receive either. The client
// performs no caching, so one poll produces one full read of the platform.
type HackerOneClient struct {
	Username string
	Token    string
	// APIBase is the REST root; empty means "https://api.hackerone.com/v1".
	APIBase string
	// GraphQLURL is the public GraphQL endpoint; empty means
	// "https://hackerone.com/graphql".
	GraphQLURL string
	// HTTP is the transport; nil means a shared client with a 60s timeout.
	HTTP *http.Client
	// MinInterval throttles consecutive requests. NewHackerOneClient sets 250ms;
	// 0 disables the throttle, which is what tests do.
	MinInterval time.Duration
	// Proxy routes requests through an HTTP/SOCKS proxy when the platform blocks this
	// egress. nil means direct.
	Proxy *url.URL

	mu       sync.Mutex
	lastCall time.Time
}

// NewHackerOneClient returns a client for the given API username and token. It
// performs no network call; use Verify to check the credentials.
func NewHackerOneClient(username, token string) *HackerOneClient {
	return &HackerOneClient{
		Username:   username,
		Token:      token,
		APIBase:    defaultHackerOneAPIBase,
		GraphQLURL: defaultHackerOneGraphQLURL,
		// HTTP is built lazily by httpClient so the proxy and redirect policy set after
		// construction (Proxy field) are honoured.
		MinInterval: 250 * time.Millisecond,
	}
}

func (c *HackerOneClient) apiBase() string {
	if base := strings.TrimRight(strings.TrimSpace(c.APIBase), "/"); base != "" {
		return base
	}
	return defaultHackerOneAPIBase
}

func (c *HackerOneClient) graphqlURL() string {
	if raw := strings.TrimSpace(c.GraphQLURL); raw != "" {
		return raw
	}
	return defaultHackerOneGraphQLURL
}

// httpClient returns the caller's client when one was injected (tests do this),
// otherwise a default client with the IPv4-preferencing transport.
func (c *HackerOneClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{
		Timeout:       60 * time.Second,
		Transport:     PreferIPv4TransportVia(c.Proxy),
		CheckRedirect: platformRedirectPolicy("hackerone.com"),
	}
}

// PreferIPv4Transport dials IPv4 before IPv6 when a host has both. Container NAT
// setups commonly accept the IPv6 TCP SYN and then blackhole the stream, so the
// handshake hangs until timeout while the IPv4 route works; preferring IPv4
// sidesteps that without breaking IPv6-only networks (the fallback still dials
// IPv6 when no A record exists).
//
// TLS is the stock stack, negotiating HTTP/2. It used to force a browser ClientHello
// with ALPN pinned to http/1.1 (browsertls.go), which worked until the CDN started
// dropping that combination from a throttled egress: measured live, the forced-http/1.1
// handshake failed with EOF while a stock Go client with a browser User-Agent reached
// the same hosts (HackenProof 200, HackerOne 401). The browser fingerprint is kept as a
// per-request fallback (BrowserFallbackTransport) for a host that rejects the stock one.
func PreferIPv4Transport() *http.Transport {
	return PreferIPv4TransportVia(nil)
}

// PreferIPv4TransportVia is PreferIPv4Transport through an optional proxy. A platform
// that blocks this egress can only be reached through one.
func PreferIPv4TransportVia(proxy *url.URL) *http.Transport {
	return &http.Transport{
		// A CDN answer can include an address that accepts TCP and then drops the TLS
		// handshake, so the handshake is attempted against every IPv4 in turn.
		DialTLSContext:        dialAndHandshakeIPv4,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
		Proxy:                 proxyFunc(proxy),
	}
}

// proxyFunc adapts an optional proxy URL for http.Transport.
func proxyFunc(proxy *url.URL) func(*http.Request) (*url.URL, error) {
	if proxy == nil {
		return nil
	}
	return http.ProxyURL(proxy)
}

// BrowserFallbackTransport is the escape hatch for a platform whose CDN rejects the stock
// TLS stack: it performs the browser ClientHello and speaks HTTP/1.1 only.
func BrowserFallbackTransport() *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialPreferringIPv4(ctx, network, addr)
		},
		DialTLSContext:        dialPlatformTLS,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
	}
}

// httpError is a non-2xx platform response. It carries no request headers, so
// the credential cannot appear in its message.
type httpError struct {
	Status  int
	Snippet string
	// Detail is the platform's own explanation from the errors array, when the
	// body carried one.
	Detail string
}

func (e *httpError) Error() string {
	if e.Snippet == "" {
		return fmt.Sprintf("hackerone: HTTP %d", e.Status)
	}
	return fmt.Sprintf("hackerone: HTTP %d: %s", e.Status, e.Snippet)
}

// throttle enforces MinInterval between requests, aborting if ctx is cancelled
// while waiting. The lock is held across the wait on purpose: two callers must
// be spaced apart, not both released on the same deadline.
func (c *HackerOneClient) throttle(ctx context.Context) error {
	interval := c.MinInterval
	c.mu.Lock()
	defer c.mu.Unlock()
	if interval > 0 && !c.lastCall.IsZero() {
		if wait := interval - time.Since(c.lastCall); wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	c.lastCall = time.Now()
	return nil
}

// do performs one request with throttling, retries on 429 and 5xx, and a
// token-free error. A fresh request is built per attempt so the body can be
// replayed, and the Authorization header is added only when withAuth is set.
func (c *HackerOneClient) do(ctx context.Context, method, rawURL string, payload []byte, withAuth bool) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < hackerOneMaxAttempts; attempt++ {
		if err := c.throttle(ctx); err != nil {
			return nil, err
		}
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
		if err != nil {
			return nil, fmt.Errorf("hackerone: build request: %w", err)
		}
		req.Header.Set("User-Agent", hackerOneUserAgent)
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if withAuth {
			req.SetBasicAuth(c.Username, c.Token)
		}

		resp, err := c.httpClient().Do(req)
		if err != nil {
			// Transport failures (connection reset, EOF, timeout) are retried like a
			// 5xx: this network path drops the larger GraphQL POSTs intermittently,
			// and one dropped connection must not lose the bounty table for a poll.
			// The context error is already descriptive, so keep the wrap thin and
			// let callers test for cancellation with errors.Is.
			wrapped := fmt.Errorf("hackerone: %s %s: %w", method, rawURL, err)
			if ctx.Err() != nil || attempt == hackerOneMaxAttempts-1 {
				return nil, wrapped
			}
			lastErr = wrapped
			timer := time.NewTimer(retryDelay(attempt, ""))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, hackerOneMaxBodyBytes))
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("hackerone: read response: %w", readErr)
		}

		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			return data, nil
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			lastErr = newHTTPError(resp.StatusCode, data)
			if attempt == hackerOneMaxAttempts-1 {
				break
			}
			delay := retryDelay(attempt, resp.Header.Get("Retry-After"))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		default:
			return nil, newHTTPError(resp.StatusCode, data)
		}
	}
	return nil, lastErr
}

// newHTTPError builds an error from a non-2xx body, keeping only a short
// snippet. The body is the platform's own text; the credential never travels in
// it.
func newHTTPError(status int, body []byte) *httpError {
	e := &httpError{Status: status, Snippet: collapseWhitespace(truncateBytes(body, hackerOneSnippetBytes))}
	var parsed struct {
		Errors []struct {
			Detail string `json:"detail"`
			Title  string `json:"title"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &parsed) == nil && len(parsed.Errors) > 0 {
		e.Detail = collapseWhitespace(parsed.Errors[0].Detail)
		if e.Detail == "" {
			e.Detail = collapseWhitespace(parsed.Errors[0].Title)
		}
		e.Detail = truncateBytesString(e.Detail, hackerOneSnippetBytes)
	}
	return e
}

// retryDelay returns how long to wait before retrying: a numeric Retry-After
// wins, otherwise the exponential base (2s, then 4s).
func retryDelay(attempt int, retryAfter string) time.Duration {
	if raw := strings.TrimSpace(retryAfter); raw != "" {
		if seconds, err := time.ParseDuration(raw + "s"); err == nil && seconds >= 0 {
			if seconds > hackerOneMaxRetryAfter {
				return hackerOneMaxRetryAfter
			}
			return seconds
		}
	}
	delay := hackerOneRetryBase << attempt
	if delay > hackerOneMaxRetryAfter {
		return hackerOneMaxRetryAfter
	}
	return delay
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// truncateBytes cuts a byte slice to at most n bytes without splitting a rune.
func truncateBytes(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return strings.ToValidUTF8(string(b[:n]), "")
}

func truncateBytesString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// sameAPIHost reports whether a link points at the configured API host. A next
// link to any other host is dropped rather than followed, so the Basic auth
// credential only ever reaches the host it was configured for.
func sameAPIHost(apiBase *url.URL, raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if !strings.EqualFold(parsed.Scheme, apiBase.Scheme) {
		return false
	}
	return strings.EqualFold(parsed.Hostname(), apiBase.Hostname())
}

// restPage is the shared envelope of every REST list endpoint.
type restPage[T any] struct {
	Data  []T `json:"data"`
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

// fetchPages walks a REST list endpoint through links.next and returns every
// item. Pagination stops when the next link is missing, points off the API host,
// or after hackerOneMaxPages pages.
func fetchPages[T any](ctx context.Context, c *HackerOneClient, firstURL string) ([]T, error) {
	apiBase, err := url.Parse(c.apiBase())
	if err != nil {
		return nil, fmt.Errorf("hackerone: bad API base: %w", err)
	}
	var items []T
	next := firstURL
	for page := 0; next != ""; page++ {
		if page >= hackerOneMaxPages {
			// IN-20: stopping at the defensive page cap with a next link
			// still pending is a TRUNCATED listing. Returning nil here used
			// to let the poller treat a partial scope as complete and delete
			// every asset past the cap after two misses.
			return items, fmt.Errorf("%w: pagination stopped after %d pages with more pending", ErrScopeListingTruncated, hackerOneMaxPages)
		}
		body, err := c.do(ctx, http.MethodGet, next, nil, true)
		if err != nil {
			// Preserve the pages already read so a platform record cap can be
			// reported as a truncated listing instead of losing all scope.
			return items, err
		}
		var envelope restPage[T]
		if err := json.Unmarshal(body, &envelope); err != nil {
			return nil, fmt.Errorf("hackerone: decode page %d: %w", page+1, err)
		}
		items = append(items, envelope.Data...)
		next = ""
		if link := envelope.Links.Next; link != "" && sameAPIHost(apiBase, link) {
			next = link
		}
	}
	return items, nil
}

// restProgram is one entry of GET /hackers/programs.
//
// The payload carries more attributes (currency, triage flags, per-researcher
// counters); only the ones Snapshot stores are decoded and encoding/json drops
// the rest.
type restProgram struct {
	ID         string                `json:"id"`
	Attributes restProgramAttributes `json:"attributes"`
}

type restProgramAttributes struct {
	Handle             string  `json:"handle"`
	Name               string  `json:"name"`
	Policy             string  `json:"policy"`
	State              string  `json:"state"`
	SubmissionState    string  `json:"submission_state"`
	StartedAcceptingAt *string `json:"started_accepting_at"`
	OffersBounties     bool    `json:"offers_bounties"`
	OpenScope          bool    `json:"open_scope"`
}

func (p restProgram) snapshot() Snapshot {
	attrs := p.Attributes
	return Snapshot{
		Platform:        PlatformHackerOne,
		ExternalID:      p.ID,
		Handle:          attrs.Handle,
		Name:            attrs.Name,
		State:           attrs.State,
		SubmissionState: attrs.SubmissionState,
		OffersBounties:  attrs.OffersBounties,
		OpenScope:       attrs.OpenScope,
		// The hacker API does not mark invited-only programs in this payload, so
		// Private stays false until a source actually says otherwise.
		Private:            false,
		StartedAcceptingAt: parseTimePtr(attrs.StartedAcceptingAt),
		Policy:             html.UnescapeString(attrs.Policy),
	}
}

// restScope is one entry of GET /hackers/programs/{handle}/structured_scopes.
// The CIA requirement fields are ignored: nothing in the package scores them.
type restScope struct {
	ID         string              `json:"id"`
	Attributes restScopeAttributes `json:"attributes"`
}

type restScopeAttributes struct {
	AssetType             string  `json:"asset_type"`
	AssetIdentifier       string  `json:"asset_identifier"`
	EligibleForBounty     bool    `json:"eligible_for_bounty"`
	EligibleForSubmission bool    `json:"eligible_for_submission"`
	Instruction           string  `json:"instruction"`
	MaxSeverity           *string `json:"max_severity"`
	CreatedAt             *string `json:"created_at"`
	UpdatedAt             *string `json:"updated_at"`
}

func (s restScope) scopeItem() ScopeItem {
	return ScopeItem{
		ExternalID:            s.ID,
		AssetType:             s.Attributes.AssetType,
		Identifier:            s.Attributes.AssetIdentifier,
		EligibleForBounty:     s.Attributes.EligibleForBounty,
		EligibleForSubmission: s.Attributes.EligibleForSubmission,
		MaxSeverity:           derefString(s.Attributes.MaxSeverity),
		Instruction:           html.UnescapeString(s.Attributes.Instruction),
		CreatedAt:             parseTime(s.Attributes.CreatedAt),
		UpdatedAt:             parseTime(s.Attributes.UpdatedAt),
	}
}

func derefString(raw *string) string {
	if raw == nil {
		return ""
	}
	return strings.TrimSpace(*raw)
}

// parseTimePtr parses an optional RFC3339 timestamp. A missing or unparsable
// value is reported as absent: one odd timestamp must not fail a whole poll.
func parseTimePtr(raw *string) *time.Time {
	if derefString(raw) == "" {
		return nil
	}
	ts, err := time.Parse(time.RFC3339, strings.TrimSpace(*raw))
	if err != nil {
		return nil
	}
	return &ts
}

func parseTime(raw *string) time.Time {
	if ts := parseTimePtr(raw); ts != nil {
		return *ts
	}
	return time.Time{}
}

// ListPrograms pages through the hacker API program list and returns one
// Snapshot per program. Scopes and Stats stay nil: they are separate calls,
// because the list endpoint does not carry them.
func (c *HackerOneClient) ListPrograms(ctx context.Context) ([]Snapshot, error) {
	first := fmt.Sprintf("%s/hackers/programs?page%%5Bsize%%5D=%d", c.apiBase(), hackerOnePageSize)
	programs, err := fetchPages[restProgram](ctx, c, first)
	if err != nil {
		return nil, err
	}
	snapshots := make([]Snapshot, 0, len(programs))
	for _, program := range programs {
		snapshots = append(snapshots, program.snapshot())
	}
	return snapshots, nil
}

// FetchScopes pages through the structured scope list of one program.
func (c *HackerOneClient) FetchScopes(ctx context.Context, handle string) ([]ScopeItem, error) {
	if strings.TrimSpace(handle) == "" {
		return nil, fmt.Errorf("hackerone: empty program handle")
	}
	first := fmt.Sprintf("%s/hackers/programs/%s/structured_scopes?page%%5Bsize%%5D=%d",
		c.apiBase(), url.PathEscape(strings.TrimSpace(handle)), hackerOnePageSize)
	scopes, err := fetchPages[restScope](ctx, c, first)
	items := make([]ScopeItem, 0, len(scopes))
	for _, scope := range scopes {
		items = append(items, scope.scopeItem())
	}
	if err != nil {
		var httpErr *httpError
		if errors.As(err, &httpErr) && strings.Contains(httpErr.Detail, "maximum of 9999 records") {
			return items, fmt.Errorf("%w: %v", ErrScopeListingTruncated, err)
		}
		if errors.Is(err, ErrScopeListingTruncated) {
			// Defensive page cap (IN-20): keep the pages read, but the
			// listing is partial and must never be treated as complete.
			return items, err
		}
		return nil, err
	}
	return items, nil
}

// Verify performs one cheap authenticated call and reports whether the platform
// accepts the credentials, plus a short human message that never contains the
// token.
//
// A rejected credential returns ok=false with err=nil: the answer is known, so
// err is reserved for calls that could not be completed at all.
func (c *HackerOneClient) Verify(ctx context.Context) (bool, string, error) {
	probe := fmt.Sprintf("%s/hackers/programs?page%%5Bsize%%5D=1", c.apiBase())
	if _, err := c.do(ctx, http.MethodGet, probe, nil, true); err != nil {
		var httpErr *httpError
		if errors.As(err, &httpErr) && (httpErr.Status == http.StatusUnauthorized || httpErr.Status == http.StatusForbidden) {
			message := httpErr.Detail
			if message == "" {
				message = fmt.Sprintf("HackerOne rejected the credential with HTTP %d", httpErr.Status)
			}
			return false, message, nil
		}
		return false, "", err
	}
	if name := strings.TrimSpace(c.Username); name != "" {
		return true, fmt.Sprintf("Credentials accepted for %s", name), nil
	}
	return true, "Credentials accepted", nil
}

// GraphQL selections. The live schema differs from the obvious guess in two
// places, both verified by introspection:
//   - BountyTableRow has no severity/amount_lower_range/amount_upper_range; each
//     row carries per-severity Int amounts (critical, high, medium, low) plus a
//     matching *_minimum floor.
//   - bounty_competitiveness_percentile is an object that requires a non-null
//     bounty input and refuses anonymous access, so it cannot be selected here.
//     ProgramStats.Competitiveness therefore stays empty for now.
const hackerOneGraphQLTeamFields = `reports_received_last_90_days resolved_report_count ` +
	`average_bounty_lower_amount average_bounty_upper_amount first_response_time bounty_time ` +
	`response_efficiency_percentage last_report_resolved_at currency ` +
	`profile_metrics_snapshot { ` +
	`report_count_per_severity_critical report_count_per_severity_high ` +
	`report_count_per_severity_medium report_count_per_severity_low ` +
	`average_bounty_per_severity_critical average_bounty_per_severity_high ` +
	`average_bounty_per_severity_medium average_bounty_per_severity_low }`

const hackerOneGraphQLBountyTableFields = `bounty_table { use_range critical_label high_label ` +
	`medium_label low_label bounty_table_rows(first: 100) { edges { node { ` +
	`critical critical_minimum high high_minimum medium medium_minimum low low_minimum } } } }`

// graphqlQuery builds one team query. The handle is JSON-escaped, which is also
// valid GraphQL string syntax, so a hostile handle cannot break out of the
// literal.
func graphqlQuery(handle string, withBountyTable bool) string {
	quoted, err := json.Marshal(handle)
	if err != nil {
		quoted = []byte(`""`)
	}
	var sb strings.Builder
	sb.WriteString("query { team(handle: ")
	sb.Write(quoted)
	sb.WriteString(") { ")
	sb.WriteString(hackerOneGraphQLTeamFields)
	if withBountyTable {
		sb.WriteString(" ")
		sb.WriteString(hackerOneGraphQLBountyTableFields)
	}
	sb.WriteString(" } }")
	return sb.String()
}

type graphqlResponse struct {
	Data   *graphqlData `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

type graphqlData struct {
	Team *graphqlTeam `json:"team"`
}

type graphqlTeam struct {
	ReportsReceivedLast90Days int     `json:"reports_received_last_90_days"`
	ResolvedReportCount       int     `json:"resolved_report_count"`
	AverageBountyLower        float64 `json:"average_bounty_lower_amount"`
	AverageBountyUpper        float64 `json:"average_bounty_upper_amount"`
	// first_response_time and bounty_time are floats in days; a null leaves zero.
	FirstResponseTime     float64                `json:"first_response_time"`
	BountyTime            float64                `json:"bounty_time"`
	ResponseEfficiencyPct int                    `json:"response_efficiency_percentage"`
	LastReportResolvedAt  *string                `json:"last_report_resolved_at"`
	Currency              string                 `json:"currency"`
	ProfileMetrics        *graphqlProfileMetrics `json:"profile_metrics_snapshot"`
	BountyTable           *graphqlBountyTable    `json:"bounty_table"`
}

type graphqlProfileMetrics struct {
	ReportCountCritical int `json:"report_count_per_severity_critical"`
	ReportCountHigh     int `json:"report_count_per_severity_high"`
	ReportCountMedium   int `json:"report_count_per_severity_medium"`
	ReportCountLow      int `json:"report_count_per_severity_low"`
	// The averages are nullable on the public profile, so null reads as zero.
	AverageBountyCritical float64 `json:"average_bounty_per_severity_critical"`
	AverageBountyHigh     float64 `json:"average_bounty_per_severity_high"`
	AverageBountyMedium   float64 `json:"average_bounty_per_severity_medium"`
	AverageBountyLow      float64 `json:"average_bounty_per_severity_low"`
}

type graphqlBountyTable struct {
	UseRange      bool   `json:"use_range"`
	CriticalLabel string `json:"critical_label"`
	HighLabel     string `json:"high_label"`
	MediumLabel   string `json:"medium_label"`
	LowLabel      string `json:"low_label"`
	Rows          struct {
		Edges []struct {
			Node graphqlBountyRow `json:"node"`
		} `json:"edges"`
	} `json:"bounty_table_rows"`
}

// graphqlBountyRow is one reward category: the amounts it pays for every
// severity. A severity the category does not pay for is null.
type graphqlBountyRow struct {
	Critical    *float64 `json:"critical"`
	CriticalMin *float64 `json:"critical_minimum"`
	High        *float64 `json:"high"`
	HighMin     *float64 `json:"high_minimum"`
	Medium      *float64 `json:"medium"`
	MediumMin   *float64 `json:"medium_minimum"`
	Low         *float64 `json:"low"`
	LowMin      *float64 `json:"low_minimum"`
}

// graphqlQueryError marks a response the GraphQL layer rejected (unknown field,
// forbidden selection). It is not a transport failure, so the caller treats it as
// permanent for the query shape and falls back to a narrower query.
type graphqlQueryError struct{ message string }

func (e *graphqlQueryError) Error() string { return "hackerone: graphql: " + e.message }

// graphqlTeam posts one public GraphQL query. A response carrying errors is
// reported as a failure so the caller can retry with the narrower query; the
// endpoint is public, so no Authorization header is attached.
func (c *HackerOneClient) graphqlTeam(ctx context.Context, handle string, withBountyTable bool) (*graphqlTeam, error) {
	payload, err := json.Marshal(map[string]string{"query": graphqlQuery(handle, withBountyTable)})
	if err != nil {
		return nil, fmt.Errorf("hackerone: encode graphql query: %w", err)
	}
	body, err := c.do(ctx, http.MethodPost, c.graphqlURL(), payload, false)
	if err != nil {
		return nil, err
	}
	var resp graphqlResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("hackerone: decode graphql response: %w", err)
	}
	if len(resp.Errors) > 0 {
		return nil, &graphqlQueryError{message: collapseWhitespace(resp.Errors[0].Message)}
	}
	if resp.Data == nil || resp.Data.Team == nil {
		return nil, fmt.Errorf("hackerone: graphql returned no team for %q", handle)
	}
	return resp.Data.Team, nil
}

// FetchProgramStats reads the public GraphQL profile and returns the program's
// public stats and bounty table.
//
// The bounty table selection is retried without itself when the platform rejects
// it, and an unavailable public profile (unknown handle, schema drift, outage)
// is reported as zero values with a nil error: public stats are optional, so
// they must never fail a poll.
func (c *HackerOneClient) FetchProgramStats(ctx context.Context, handle string) (*ProgramStats, BountyTable, error) {
	// Transport flakiness must not cost the table: the full query is tried twice
	// before the narrower form is used. A GraphQL error, by contrast, means the
	// bounty_table selection itself is rejected (schema drift, permissions), and
	// then the stats-only query is the right fallback.
	team, err := c.graphqlTeam(ctx, handle, true)
	if isTransportError(err) {
		team, err = c.graphqlTeam(ctx, handle, true)
	}
	if err != nil || team == nil {
		team, err = c.graphqlTeam(ctx, handle, false)
		if err != nil || team == nil {
			return &ProgramStats{CapturedAt: time.Now().UTC()}, BountyTable{}, nil
		}
	}
	return team.stats(), team.bountyTable(), nil
}

// isTransportError reports whether an error came from the network layer rather
// than the GraphQL schema. GraphQL errors (rejected selections, unknown fields)
// are permanent for this query shape, so only transport failures are retried.
func isTransportError(err error) bool {
	if err == nil {
		return false
	}
	var httpErr *httpError
	if errors.As(err, &httpErr) {
		return false
	}
	var gqlErr *graphqlQueryError
	if errors.As(err, &gqlErr) {
		return false
	}
	return true
}

func (t *graphqlTeam) stats() *ProgramStats {
	stats := &ProgramStats{
		CapturedAt:            time.Now().UTC(),
		ReportsReceived90d:    t.ReportsReceivedLast90Days,
		ResolvedReportCount:   t.ResolvedReportCount,
		AverageBountyLower:    t.AverageBountyLower,
		AverageBountyUpper:    t.AverageBountyUpper,
		FirstResponseDays:     t.FirstResponseTime,
		BountyTimeDays:        t.BountyTime,
		ResponseEfficiencyPct: t.ResponseEfficiencyPct,
		LastReportResolvedAt:  parseTimePtr(t.LastReportResolvedAt),
	}
	if metrics := t.ProfileMetrics; metrics != nil {
		stats.SeverityMix = []SeverityStat{
			{Severity: "critical", Reports: metrics.ReportCountCritical, AverageBounty: metrics.AverageBountyCritical},
			{Severity: "high", Reports: metrics.ReportCountHigh, AverageBounty: metrics.AverageBountyHigh},
			{Severity: "medium", Reports: metrics.ReportCountMedium, AverageBounty: metrics.AverageBountyMedium},
			{Severity: "low", Reports: metrics.ReportCountLow, AverageBounty: metrics.AverageBountyLow},
		}
	}
	return stats
}

// bountyCandidate is one severity amount read from one bounty table row.
type bountyCandidate struct {
	amount  float64
	minimum float64
	hasMin  bool
}

// betterThan prefers the higher amount, and on a tie a row that also lists a
// minimum, because that is the one the range rendering can use.
func (c bountyCandidate) betterThan(other bountyCandidate) bool {
	if c.amount != other.amount {
		return c.amount > other.amount
	}
	return c.hasMin && !other.hasMin
}

// bountyTable collapses the GraphQL rows into one BountyRow per severity.
//
// A row is a reward category, and a program with per-asset rewards returns one
// row per category. Snapshot wants a single table, so each severity keeps the
// highest amount offered and the table keeps the platform's labels and range
// mode.
func (t *graphqlTeam) bountyTable() BountyTable {
	table := BountyTable{Currency: t.Currency}
	raw := t.BountyTable
	if raw == nil {
		return table
	}
	table.UseRange = raw.UseRange

	best := make(map[string]bountyCandidate, 4)
	for _, edge := range raw.Rows.Edges {
		node := edge.Node
		sources := []struct {
			severity string
			upper    *float64
			minimum  *float64
		}{
			{"critical", node.Critical, node.CriticalMin},
			{"high", node.High, node.HighMin},
			{"medium", node.Medium, node.MediumMin},
			{"low", node.Low, node.LowMin},
		}
		for _, source := range sources {
			var candidate bountyCandidate
			switch {
			case source.upper != nil:
				candidate.amount = *source.upper
				if source.minimum != nil {
					candidate.minimum, candidate.hasMin = *source.minimum, true
				}
			case source.minimum != nil:
				// Only a floor is listed, so it is the amount the category pays.
				candidate.amount = *source.minimum
			default:
				continue
			}
			if current, seen := best[source.severity]; !seen || candidate.betterThan(current) {
				best[source.severity] = candidate
			}
		}
	}

	for _, severity := range []struct {
		name  string
		label string
	}{
		{"critical", raw.CriticalLabel},
		{"high", raw.HighLabel},
		{"medium", raw.MediumLabel},
		{"low", raw.LowLabel},
	} {
		candidate, ok := best[severity.name]
		if !ok {
			continue
		}
		row := BountyRow{Severity: severity.name, Label: strings.TrimSpace(severity.label)}
		// A range needs both ends and a real spread; a lone floor is one amount.
		if table.UseRange && candidate.hasMin && candidate.minimum > 0 && candidate.minimum < candidate.amount {
			row.Range = true
			row.Min = candidate.minimum
			row.Max = candidate.amount
		} else {
			row.Amount = candidate.amount
		}
		table.Rows = append(table.Rows, row)
	}
	return table
}
