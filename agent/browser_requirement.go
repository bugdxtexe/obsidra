package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"obsidra/db"
)

// ErrBrowserRequirementNotMet is returned when an intent explicitly requires
// browser_session but the worker completed without a successful browser use.
var ErrBrowserRequirementNotMet = errors.New("browser requirement not met")

const browserRequirementGuidance = `

### Mandatory browser requirement (this intent explicitly requires browser_session)
Curl/HTTP probing alone does NOT satisfy this intent. Before completing it you MUST:
1. call browser_session with action="open" (use profile_slot="unauth" unless the intent says otherwise);
2. call action="navigate" to the in-scope target URL; and
3. call action="walk" (max_pages up to 10) or action="snapshot"/"evaluate" to inspect the real rendered UI and its forms/routes.

A server-rendered page with no <script> tags is still a UI surface: do not decide the browser is "moot" or skip it from curl-only HTML. Use the browser to verify rendered forms, redirects, cookies and click/fill flows. If browser_session cannot start or is blocked, record the exact browser tool error and report that blocker honestly; do not silently mark the intent complete.
`

const browserRequirementReminder = `[Mandatory browser requirement not met]
This intent explicitly requires browser_session, but the run completed without a successful browser_session open followed by navigate or walk. Do not finish yet. Call browser_session(action="open", profile_slot="unauth") -> browser_session(action="navigate", lease_id=..., url=<in-scope target>) -> browser_session(action="walk", lease_id=..., max_pages=10) or snapshot/evaluate, then record the resulting routes/endpoints as facts/assets. Do not treat curl-only HTML as a substitute. If the browser cannot launch, record the exact tool error and explain the blocker.`

// intentRequiresBrowser reports whether the planner made the browser lane
// explicit on this intent: kind=browser, require_browser=true, or a
// browser_session instruction in the summary/detail.
func intentRequiresBrowser(intent *db.Node) bool {
	if intent == nil || len(intent.Payload) == 0 {
		return false
	}
	var p map[string]any
	if json.Unmarshal(intent.Payload, &p) != nil {
		return false
	}
	if required, _ := p["require_browser"].(bool); required {
		return true
	}
	if kind, _ := p["kind"].(string); strings.EqualFold(strings.TrimSpace(kind), "browser") {
		return true
	}
	for _, key := range []string{"detail", "summary"} {
		if text, _ := p[key].(string); strings.Contains(strings.ToLower(text), "browser_session") {
			return true
		}
	}
	return false
}

func browserRequirementContract(intent *db.Node) string {
	if !intentRequiresBrowser(intent) {
		return ""
	}
	return browserRequirementGuidance
}

type browserRequirementTracker struct {
	opened    bool
	navigated bool
	walked    bool
	lastError string
}

func (t *browserRequirementTracker) observe(r db.Activity) {
	if t == nil || r.Kind != "tool_result" || r.Tool != "browser_session" {
		return
	}
	if r.IsError {
		t.lastError = firstNonEmptyLine(240, r.Summary, r.Detail)
		return
	}
	action, ok := browserSessionResultAction(r)
	if !ok {
		return
	}
	switch action {
	case "open":
		t.opened = true
	case "navigate":
		t.navigated = true
	case "walk", "walk_compare":
		t.walked = true
	}
}

func (t *browserRequirementTracker) satisfied() bool {
	return t != nil && t.opened && (t.navigated || t.walked)
}

func firstNonEmptyLine(max int, values ...string) string {
	for _, value := range values {
		s := strings.TrimSpace(strings.SplitN(value, "\n", 2)[0])
		if s != "" {
			if len(s) > max {
				return s[:max]
			}
			return s
		}
	}
	return ""
}

func browserSessionResultAction(r db.Activity) (string, bool) {
	// Detail carries the complete tool output, wrapped in the untrusted-data
	// envelope. Summary is unwrapped by toolResultSummary but truncated to 200
	// chars, so long browser_session results are not valid JSON there. Prefer
	// Detail and fall back to Summary for older rows/tests.
	for _, raw := range []string{r.Detail, r.Summary} {
		text := browserSessionJSONBody(raw)
		if text == "" || text[0] != '{' {
			continue
		}
		var payload map[string]any
		if json.Unmarshal([]byte(text), &payload) == nil {
			if errText, _ := payload["error"].(string); strings.TrimSpace(errText) != "" {
				return "", false
			}
			action, _ := payload["action"].(string)
			action = strings.ToLower(strings.TrimSpace(action))
			if action == "" {
				continue
			}
			if !browserSessionActionSucceeded(action, payload) {
				return "", false
			}
			return action, true
		}
		// Truncated summaries can still carry the top-level action prefix.
		if action, ok := browserSessionActionPrefix(text); ok {
			if browserSessionPrefixPendingOrFailed(text) {
				return "", false
			}
			return action, true
		}
	}
	return "", false
}

func browserSessionActionSucceeded(action string, payload map[string]any) bool {
	if payload["expires_in"] != nil || payload["operation_id"] != nil {
		return false
	}
	status, _ := payload["status"].(string)
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "approved" || strings.Contains(status, "pending") || strings.Contains(status, "approval") {
		return false
	}
	switch action {
	case "open":
		return status == "active" || status == "ok" || status == "resumed"
	case "navigate":
		return status == "performed" || status == "ok" || status == "navigated"
	case "walk", "walk_compare":
		return status == "performed" || status == "ok" || status == "completed"
	default:
		return false
	}
}

func browserSessionPrefixPendingOrFailed(text string) bool {
	lower := strings.ToLower(text)
	compact := strings.ReplaceAll(lower, " ", "")
	head := lower
	if len(head) > 200 {
		head = head[:200]
	}
	if strings.Contains(strings.ReplaceAll(head, " ", ""), `"error":`) {
		return true
	}
	for _, marker := range []string{
		`"expires_in"`, `"operation_id"`,
		`"status":"approved"`, `"status":"pending"`,
		`"status":"requires_approval"`, `"status":"approval_required"`,
	} {
		if strings.Contains(compact, marker) {
			return true
		}
	}
	return false
}

func browserSessionJSONBody(raw string) string {
	body := strings.TrimSpace(raw)
	if i := strings.Index(body, untrustedOpenPrefix); i >= 0 {
		if gt := strings.Index(body[i:], ">"); gt >= 0 {
			body = strings.TrimSpace(body[i+gt+1:])
		}
	}
	if i := strings.Index(body, untrustedCloseTag); i >= 0 {
		body = strings.TrimSpace(body[:i])
	}
	return body
}

func browserSessionActionPrefix(body string) (string, bool) {
	const actionKey = `"action"`
	i := strings.Index(body, actionKey)
	if i < 0 || i > 64 {
		return "", false
	}
	rest := strings.TrimSpace(body[i+len(actionKey):])
	if !strings.HasPrefix(rest, ":") {
		return "", false
	}
	rest = strings.TrimSpace(rest[1:])
	if len(rest) < 2 || rest[0] != '"' {
		return "", false
	}
	end := strings.IndexByte(rest[1:], '"')
	if end < 0 {
		return "", false
	}
	action := strings.ToLower(strings.TrimSpace(rest[1 : 1+end]))
	return action, action != ""
}

// hydrateBrowserRequirementTracker seeds the tracker from durable activity so
// resuming an intent after pause does not require repeating browser work that
// already happened in a prior run.
func hydrateBrowserRequirementTracker(ts *db.ExplorationStore, intentID int64, t *browserRequirementTracker) {
	if ts == nil || ts.DB() == nil || intentID <= 0 || t == nil {
		return
	}
	rows, err := ts.DB().Query(`SELECT tool, kind, is_error, COALESCE(summary,''), COALESCE(detail,'')
FROM activity
WHERE node_id=$1 AND tool='browser_session' AND kind='tool_result'
ORDER BY id`, intentID)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var tool, kind, summary, detail string
		var isError bool
		if rows.Scan(&tool, &kind, &isError, &summary, &detail) != nil {
			continue
		}
		t.observe(db.Activity{Kind: kind, Tool: tool, IsError: isError, Summary: summary, Detail: detail})
	}
}

func browserRequirementFailure(intentID int64, t *browserRequirementTracker) error {
	detail := "no successful browser_session open followed by navigate or walk was recorded"
	if t != nil && strings.TrimSpace(t.lastError) != "" {
		detail += "; last browser error: " + t.lastError
	}
	return fmt.Errorf("%w: intent %d explicitly requires browser_session; %s", ErrBrowserRequirementNotMet, intentID, detail)
}
