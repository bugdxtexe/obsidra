package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

// SchemaOracle is a server-side schema signal harvested from an error response:
// 4xx bodies such as {"error":"field_required","field":"object_id"} or
// {"error":"validation_failed","field":"digest_value"} tell every sibling worker
// exactly which input a route demands — knowledge that otherwise dies inside one
// worker's transcript.
type SchemaOracle struct {
	Host        string    `json:"host"`
	Method      string    `json:"method"`
	URLTemplate string    `json:"url_template"`
	Field       string    `json:"field"`
	OracleKind  string    `json:"oracle_kind"` // field_required | validation_failed | invalid_choice
	LastSeen    time.Time `json:"last_seen"`
}

var oracleFieldPattern = regexp.MustCompile(`"field"\s*:\s*"([a-zA-Z][a-zA-Z0-9_.\[\]-]{0,63})"`)

// CapturedSchemaOracles reads 4xx JSON error bodies captured since `since` and
// extracts the field names servers complain about, deduplicated per
// (host, method, route template, field, kind).
func (t *Traffic) CapturedSchemaOracles(ctx context.Context, since time.Time, limit int) ([]SchemaOracle, error) {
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
WHERE e.ts >= ? AND e.status IN (400, 409, 422)
  AND (LOWER(COALESCE(e.content_type, '')) LIKE '%json%'
       OR LOWER(COALESCE(e.content_type, '')) LIKE 'text/plain%'
       OR COALESCE(e.content_type, '') = '')
ORDER BY e.ts DESC LIMIT ?`, since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type key struct{ host, method, tpl, field, kind string }
	seen := map[key]*SchemaOracle{}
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
		rawBody := t.decodeStoredBody(respHead, respBody, respBlob, 1<<16)
		body := strings.TrimSpace(string(rawBody))
		if !strings.HasPrefix(body, "{") {
			continue
		}
		// The body must be a JSON error object that names a field; plain pages that
		// happen to contain the word "field" are not oracles.
		var parsed map[string]any
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			continue
		}
		errCode, _ := parsed["error"].(string)
		kind := ""
		switch errCode {
		case "field_required", "missing_field", "required_field", "field_missing":
			kind = "field_required"
		case "validation_failed", "invalid_field", "invalid_param", "invalid_parameter":
			kind = "validation_failed"
		case "invalid_choice":
			kind = "invalid_choice"
		default:
			continue
		}
		m := oracleFieldPattern.FindStringSubmatch(body)
		if m == nil {
			continue
		}
		field := strings.ToLower(strings.TrimSpace(m[1]))
		if field == "" || strings.Contains(field, "..") {
			continue
		}
		k := key{strings.ToLower(host), strings.ToUpper(method), tpl, field, kind}
		if existing, ok := seen[k]; ok {
			if ts > existing.LastSeen.Unix() {
				existing.LastSeen = time.Unix(ts, 0).UTC()
			}
			continue
		}
		seen[k] = &SchemaOracle{
			Host: strings.ToLower(host), Method: strings.ToUpper(method), URLTemplate: tpl,
			Field: field, OracleKind: kind, LastSeen: time.Unix(ts, 0).UTC(),
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]SchemaOracle, 0, len(seen))
	for _, o := range seen {
		out = append(out, *o)
	}
	return out, nil
}
