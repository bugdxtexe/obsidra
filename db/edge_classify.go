package db

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Deterministic edge classification (US6). Composes with the pre-existing
// ClassifySurfaceAccess access-state classifier: access states/values are
// unchanged; edge columns add category/cause/next_action/rule_id. Existing
// ClassifySurfaceAccess results are preserved (tests assert both).

const (
	EdgeCategoryRateLimit    = "rate_limit"
	EdgeCategoryChallenge    = "challenge"
	EdgeCategorySoft404      = "soft_404"
	EdgeCategoryWAFBlock     = "waf_block"
	EdgeCategoryGatewayError = "gateway_error"
	EdgeCategoryTimeout      = "timeout"
	EdgeCategoryGenuine      = "genuine"
	EdgeCategoryAuth         = "auth"
	EdgeCategoryAmbiguous    = "ambiguous"
)

const (
	EdgeActionBackoffRetry   = "backoff_retry"
	EdgeActionHumanHandoff   = "human_handoff"
	EdgeActionStopRecon      = "stop_or_recon"
	EdgeActionCompareControl = "compare_control"
	EdgeActionRetryGateway   = "retry_with_backoff"
	EdgeActionManualReview   = "manual_review"
	EdgeActionContinue       = "continue"
	EdgeActionReauthenticate = "reauthenticate"
)

// EdgeInput is one observed response/error for classification.
type EdgeInput struct {
	StatusCode int
	Headers    map[string][]string
	Body       string
	Err        string
	RetryAfter string
}

// EdgeResult is the deterministic edge verdict.
type EdgeResult struct {
	Category      string `json:"category"`
	Cause         string `json:"cause"`
	TerminalCause string `json:"terminal_cause"`
	NextAction    string `json:"next_action"`
	RuleID        string `json:"rule_id"`
	Ambiguous     bool   `json:"ambiguous"`
}

// EdgeTerminalCauses is the documented extension of hypotheses.terminal_cause.
var EdgeTerminalCauses = []string{
	"edge_rate_limited", "edge_challenge", "edge_soft_404", "edge_waf_block",
	"edge_gateway_error", "edge_timeout", "edge_ambiguous", "genuine",
}

func headerContains(headers map[string][]string, name string) bool {
	for k := range headers {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

func headerValue(headers map[string][]string, name string) string {
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

// ClassifyEdge classifies an edge response/error into a category, cause,
// terminal cause, next action and stable rule id. Ambiguity is explicit
// (Ambiguous=true + ambiguous category) rather than guessed into a decisive
// bucket.
func ClassifyEdge(in EdgeInput) EdgeResult {
	lowerBody := strings.ToLower(in.Body)
	lowerErr := strings.ToLower(in.Err)
	hasChallenge := containsAny(lowerBody,
		"just a moment", "attention required", "cf-chl", "challenge-platform", "captcha",
		"interstitial", "verify you are human", "checking your browser", "ddos-guard", "px-captcha")
	hasWAF := containsAny(lowerBody,
		"request blocked", "access denied", "web application firewall", "cloudflare", "incapsula",
		"akamai", "imperva", "sucuri", "blocked by waf", "the requested url was rejected")
	hasSoft404 := containsAny(lowerBody,
		"page not found", "404 not found", "does not exist", "cannot be found", "no longer available",
		"the page you requested could not be found", "resource not found", "404 error")
	wafHeader := headerContains(in.Headers, "cf-ray") || headerContains(in.Headers, "cf-mitigated") ||
		strings.EqualFold(headerValue(in.Headers, "server"), "cloudflare") || headerContains(in.Headers, "x-sucuri-id")
	challengeHeader := strings.Contains(strings.ToLower(headerValue(in.Headers, "cf-mitigated")), "challenge") ||
		headerContains(in.Headers, "x-amzn-waf-action")
	status := in.StatusCode
	retryAfter := strings.TrimSpace(in.RetryAfter)
	if retryAfter == "" {
		retryAfter = strings.TrimSpace(headerValue(in.Headers, "retry-after"))
	}

	switch {
	case status == 429 || retryAfter != "":
		rule := "edge.rate_limit.http_429"
		if status != 429 && retryAfter != "" {
			rule = "edge.rate_limit.retry_after_header"
		}
		return EdgeResult{Category: EdgeCategoryRateLimit, Cause: "rate_limited", TerminalCause: "edge_rate_limited", NextAction: EdgeActionBackoffRetry, RuleID: rule}
	case containsAny(lowerErr, "context deadline exceeded", "i/o timeout", "timeout", "deadline exceeded", "connection timed out") || status == 408:
		return EdgeResult{Category: EdgeCategoryTimeout, Cause: "timeout", TerminalCause: "edge_timeout", NextAction: EdgeActionBackoffRetry, RuleID: "edge.timeout.client_timeout"}
	case (status == 403 || status == 503 || status == 200) && hasChallenge && (hasChallenge || challengeHeader):
		return EdgeResult{Category: EdgeCategoryChallenge, Cause: "challenge_interstitial", TerminalCause: "edge_challenge", NextAction: EdgeActionHumanHandoff, RuleID: "edge.challenge.interstitial_marker"}
	case status == 403 && (hasWAF || wafHeader):
		return EdgeResult{Category: EdgeCategoryWAFBlock, Cause: "waf_403_block", TerminalCause: "edge_waf_block", NextAction: EdgeActionStopRecon, RuleID: "edge.waf.block_403"}
	case status == 403:
		return EdgeResult{Category: EdgeCategoryAmbiguous, Cause: "unclassified_403", TerminalCause: "edge_ambiguous", NextAction: EdgeActionManualReview, RuleID: "edge.ambiguous.403", Ambiguous: true}
	case status == 401:
		return EdgeResult{Category: EdgeCategoryAuth, Cause: "auth_expired", TerminalCause: "auth_expired", NextAction: EdgeActionReauthenticate, RuleID: "edge.auth.401"}
	case status == 502 || status == 503 || status == 504:
		return EdgeResult{Category: EdgeCategoryGatewayError, Cause: "gateway_5xx", TerminalCause: "edge_gateway_error", NextAction: EdgeActionRetryGateway, RuleID: "edge.gateway.5xx"}
	case status == 200 && hasSoft404:
		return EdgeResult{Category: EdgeCategorySoft404, Cause: "decoy_soft_404", TerminalCause: "edge_soft_404", NextAction: EdgeActionCompareControl, RuleID: "edge.soft404.marker_200"}
	case status >= 200 && status < 300:
		return EdgeResult{Category: EdgeCategoryGenuine, Cause: "genuine_response", TerminalCause: "genuine", NextAction: EdgeActionContinue, RuleID: "edge.genuine.2xx"}
	case status >= 400 && status < 500:
		return EdgeResult{Category: EdgeCategoryAmbiguous, Cause: "unclassified_4xx", TerminalCause: "edge_ambiguous", NextAction: EdgeActionManualReview, RuleID: "edge.ambiguous.4xx", Ambiguous: true}
	case status >= 500 || (!hasWAF && !hasChallenge && wafHeader):
		return EdgeResult{Category: EdgeCategoryAmbiguous, Cause: "unclassified_5xx", TerminalCause: "edge_ambiguous", NextAction: EdgeActionManualReview, RuleID: "edge.ambiguous.5xx", Ambiguous: true}
	default:
		return EdgeResult{Category: EdgeCategoryAmbiguous, Cause: "unclassified", TerminalCause: "edge_ambiguous", NextAction: EdgeActionManualReview, RuleID: "edge.ambiguous.default", Ambiguous: true}
	}
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// RecordSurfaceAccessEdge persists the existing access state plus edge
// classification columns in one upsert. Existing ClassifySurfaceAccess state
// computation and return semantics are preserved.
func (s *AssetStore) RecordSurfaceAccessEdge(ctx context.Context, taskID int64, host, path string, in EdgeInput, errMsg string) (EdgeResult, string, bool, string, error) {
	if in.Err == "" {
		in.Err = errMsg
	}
	edge := ClassifyEdge(in)
	state, challenge := ClassifySurfaceAccess(in.StatusCode, in.Headers, []byte(in.Body))
	host = DomainKey(host)
	if host == "" {
		host = "unknown"
	}
	if path == "" {
		path = "/"
	}
	evidence := strings.TrimSpace(in.Body)
	if len(evidence) > 4000 {
		evidence = evidence[:4000]
	}
	var prev string
	_ = s.db.QueryRowContext(ctx, `SELECT state FROM surface_access_state WHERE task_id=$1 AND host=$2 AND path=$3`, taskID, host, path).Scan(&prev)
	changed := prev != state
	if _, err := s.db.ExecContext(ctx, `INSERT INTO surface_access_state
(task_id, host, path, state, http_status, challenge, evidence, edge_category, edge_cause, terminal_cause, next_action, rule_id, classified_at, checked_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now(),now())
ON CONFLICT (task_id, host, path) DO UPDATE SET
  state=$4, http_status=$5, challenge=$6, evidence=$7,
  edge_category=$8, edge_cause=$9, terminal_cause=$10, next_action=$11, rule_id=$12, classified_at=now(), checked_at=now()`,
		taskID, host, path, state, in.StatusCode, challenge, evidence,
		edge.Category, edge.Cause, edge.TerminalCause, edge.NextAction, edge.RuleID); err != nil {
		return edge, state, false, prev, err
	}
	return edge, state, changed, prev, nil
}

// EdgeCategoryStat is the operator edge-stats aggregate bucket.
type EdgeCategoryStat struct {
	Category    string         `json:"category"`
	Count       int            `json:"count"`
	Causes      map[string]int `json:"causes"`
	NextActions map[string]int `json:"next_actions"`
	RuleIDs     map[string]int `json:"rule_ids,omitempty"`
}

// EdgeStats aggregates edge classifications for a task (or all tasks when 0).
func (d *DB) EdgeStats(ctx context.Context, taskID int64, since time.Time, limit int) ([]EdgeCategoryStat, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := []string{"edge_category <> ''"}
	args := []any{}
	if taskID > 0 {
		args = append(args, taskID)
		where = append(where, fmt.Sprintf("task_id=$%d", len(args)))
	}
	if !since.IsZero() {
		args = append(args, since)
		where = append(where, fmt.Sprintf("classified_at >= $%d", len(args)))
	}
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT edge_category, edge_cause, next_action, rule_id, COUNT(*)
FROM surface_access_state WHERE %s GROUP BY edge_category, edge_cause, next_action, rule_id ORDER BY edge_category, COUNT(*) DESC`, strings.Join(where, " AND ")), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byCat := map[string]*EdgeCategoryStat{}
	for rows.Next() {
		var cat, cause, action, rule string
		var n int
		if err := rows.Scan(&cat, &cause, &action, &rule, &n); err != nil {
			return nil, err
		}
		stat := byCat[cat]
		if stat == nil {
			stat = &EdgeCategoryStat{Category: cat, Causes: map[string]int{}, NextActions: map[string]int{}, RuleIDs: map[string]int{}}
			byCat[cat] = stat
		}
		stat.Count += n
		stat.Causes[cause] += n
		stat.NextActions[action] += n
		stat.RuleIDs[rule] += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]EdgeCategoryStat, 0, len(byCat))
	for _, s := range byCat {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Category < out[j].Category
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ValidEdgeTerminalCause reports whether a terminal cause is allowed by the
// widened hypotheses CHECK.
func ValidEdgeTerminalCause(cause string) bool {
	switch cause {
	case "", "clean_negative", "waf_filtered", "auth_expired", "rate_limited", "tool_error", "budget_exhausted", "finding_filed":
		return true
	}
	for _, c := range EdgeTerminalCauses {
		if cause == c {
			return true
		}
	}
	return false
}

var _ = json.Valid
