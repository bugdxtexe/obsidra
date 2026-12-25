package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

// CapabilityGate is an authorization boundary the target itself named in a 401/403
// error body: a domain error code that tells us which capability, role, plan,
// membership, or entitlement a route demands (e.g. admin_only,
// org_admin_required, plan_required, feature_not_entitled). This is the generic
// bug-bounty form of "403 Forbidden": on real SaaS targets these codes name the
// privileged principal and the producer the hunter must pivot to.
type CapabilityGate struct {
	Host        string    `json:"host"`
	Method      string    `json:"method"`
	URLTemplate string    `json:"url_template"`
	GateCode    string    `json:"gate_code"`
	Principal   string    `json:"principal,omitempty"` // role/plan/org/person the gate names, when extractable
	LastSeen    time.Time `json:"last_seen"`
}

// capabilityCodeVocabulary matches domain gate codes: snake/kebab codes that name a
// missing capability rather than a validation problem. Validation/auth-generic codes
// are excluded — they carry no capability semantics.
var capabilityCodePattern = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)+$`)

var capabilityCodeKeywords = []string{
	"only", "required", "forbidden", "denied", "access", "license", "permit", "authorized",
	"role", "plan", "entitle", "membership", "subscription", "tier", "scope",
	"capab", "permission", "privilege", "clearance", "tenant", "organization",
	"insufficient", "inactive", "disabled", "suspended", "verified", "approval",
}

var capabilityCodeDenylist = map[string]bool{
	"invalid_credentials": true, "invalid_token": true, "token_expired": true,
	"session_expired": true, "invalid_json": true, "not_found": true,
	"method_not_allowed": true, "validation_failed": true, "field_required": true,
	"missing_field": true, "bad_request": true, "invalid_param": true,
	"invalid_parameter": true, "invalid_choice": true, "invalid_input": true,
	"unauthorized": true, "authentication_required": true, "login_required": true,
	"rate_limited": true, "too_many_requests": true, "invalid_request": true,
	"email_taken": true, "already_registered": true, "user_exists": true,
	"signature_invalid": true, "document_invalid": true,
}

// principalPatterns pull the named principal out of a gate body when the target
// supplies one: {"required":"org_admin"}, {"required_plan":"enterprise"},
// {"role":"admin"}, {"approver":"<name>"}.
var principalPatterns = []*regexp.Regexp{
	regexp.MustCompile(`"(?:required|required_plan|required_role|plan|role|tier|membership|capability|scope)"\s*:\s*"([^"{}]{2,60})"`),
	regexp.MustCompile(`"(?:admin|owner|approver|reviewer|holder)"\s*:\s*"([^"{}]{2,60})"`),
}

// CapturedCapabilityGates extracts domain authorization gates from captured 401/403
// JSON error bodies, deduplicated per (host, method, route template, gate code).
func (t *Traffic) CapturedCapabilityGates(ctx context.Context, since time.Time, limit int) ([]CapabilityGate, error) {
	if t == nil || t.db == nil {
		return nil, errors.New("traffic store is not open")
	}
	if limit <= 0 || limit > 50000 {
		limit = 5000
	}
	rows, err := t.db.QueryContext(ctx, `
SELECT e.host, e.method, COALESCE(e.url_template, e.url), e.ts,
       COALESCE(b.resp_head, ''), b.resp_body, COALESCE(b.resp_blob, '')
FROM exchanges e JOIN exchange_bodies b ON b.id = e.id
WHERE e.ts >= ? AND e.status IN (401, 403)
  AND (LOWER(COALESCE(e.content_type, '')) LIKE '%json%'
       OR LOWER(COALESCE(e.content_type, '')) LIKE 'text/plain%'
       OR COALESCE(e.content_type, '') = '')
ORDER BY e.ts DESC LIMIT ?`, since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type key struct{ host, method, tpl, code string }
	seen := map[key]*CapabilityGate{}
	for rows.Next() {
		var host, method, tpl, respHead, respBlob string
		var respBody []byte
		var ts int64
		if err := rows.Scan(&host, &method, &tpl, &ts, &respHead, &respBody, &respBlob); err != nil {
			return nil, err
		}
		if host == "" || tpl == "" {
			continue
		}
		body := t.decodeStoredBody(respHead, respBody, respBlob, (1<<16)+1)
		if len(body) == 0 || len(body) > 1<<16 {
			continue
		}
		code, principal := parseCapabilityGateBody(body)
		if code == "" {
			continue
		}
		k := key{strings.ToLower(host), strings.ToUpper(method), tpl, code}
		if existing, ok := seen[k]; ok {
			if ts > existing.LastSeen.Unix() {
				existing.LastSeen = time.Unix(ts, 0).UTC()
			}
			if existing.Principal == "" && principal != "" {
				existing.Principal = principal
			}
			continue
		}
		seen[k] = &CapabilityGate{
			Host: strings.ToLower(host), Method: strings.ToUpper(method), URLTemplate: tpl,
			GateCode: code, Principal: principal, LastSeen: time.Unix(ts, 0).UTC(),
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]CapabilityGate, 0, len(seen))
	for _, g := range seen {
		out = append(out, *g)
	}
	return out, nil
}

// parseCapabilityGateBody extracts (gate_code, principal) from a JSON error body, or
// ("","") when the body is a generic auth/validation error rather than a capability
// gate. Pure for testing.
func parseCapabilityGateBody(body []byte) (string, string) {
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return "", ""
	}
	code, _ := obj["error"].(string)
	if code == "" {
		code, _ = obj["code"].(string)
	}
	code = strings.ToLower(strings.TrimSpace(code))
	if !capabilityCodePattern.MatchString(code) || capabilityCodeDenylist[code] {
		return "", ""
	}
	ok := false
	for _, kw := range capabilityCodeKeywords {
		if strings.Contains(code, kw) {
			ok = true
			break
		}
	}
	if !ok {
		return "", ""
	}
	var principal string
	for _, re := range principalPatterns {
		if m := re.FindSubmatch(body); m != nil {
			principal = strings.TrimSpace(string(m[1]))
			break
		}
	}
	return code, principal
}
