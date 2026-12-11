package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

// SeededPrincipal is a PRE-EXISTING account on the target, proven by an existence
// oracle (signup returns 409 email_taken / "already registered") for an identifier
// that the current run did NOT itself register. This is the generic version of the
// Tarnblisset finding-1860 lesson: an oracle hit on an address the engine minted is
// its own registration and proves nothing; an oracle hit on an address NOT in the
// identity ledger is a real pre-existing principal — a first-class credential-testing
// candidate (default credentials, recovery flows, password spraying within RoE).
type SeededPrincipal struct {
	Host       string    `json:"host"`
	Identifier string    `json:"identifier"`
	OracleCode string    `json:"oracle_code"` // email_taken | already_registered | user_exists | username_taken
	LastSeen   time.Time `json:"last_seen"`
}

var oracleTakenCodes = map[string]bool{
	"email_taken": true, "already_registered": true, "user_exists": true,
	"username_taken": true, "email_exists": true, "account_exists": true,
	"already_exists": true, "duplicate_email": true, "email_in_use": true,
}

var oracleBodyPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)"(?:error|code|reason|message)"\s*:\s*"([a-z][a-z0-9_]*(?:taken|exists|in_use|registered)[a-z0-9_]*)"`),
	regexp.MustCompile(`(?i)(email|username|account|user)[ _]?(?:is )?already (?:taken|registered|in use|exists)`),
}

var identifierFromRequest = regexp.MustCompile(`"(?:email|username|user_email|login|address)"\s*:\s*"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"`)

// CapturedSeededPrincipals extracts pre-existing account candidates from captured
// existence-oracle responses: a 4xx signup/register answer whose error says the
// identifier is already taken, paired with the identifier from the request body.
func (t *Traffic) CapturedSeededPrincipals(ctx context.Context, since time.Time, limit int) ([]SeededPrincipal, error) {
	if t == nil || t.db == nil {
		return nil, errors.New("traffic store is not open")
	}
	if limit <= 0 || limit > 50000 {
		limit = 5000
	}
	rows, err := t.db.QueryContext(ctx, `
SELECT e.host, e.ts,
       COALESCE(b.req_head, ''), b.req_body, COALESCE(b.req_blob, ''),
       COALESCE(b.resp_head, ''), b.resp_body, COALESCE(b.resp_blob, '')
FROM exchanges e JOIN exchange_bodies b ON b.id = e.id
WHERE e.ts >= ? AND e.method = 'POST' AND e.status IN (400, 401, 403, 404, 409, 422)
  AND (LOWER(COALESCE(e.content_type, '')) LIKE '%json%'
       OR LOWER(COALESCE(e.content_type, '')) LIKE 'text/%'
       OR COALESCE(e.content_type, '') = '')
ORDER BY e.ts DESC LIMIT ?`, since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type key struct{ host, ident string }
	seen := map[key]*SeededPrincipal{}
	for rows.Next() {
		var host, reqHead, reqBlob, respHead, respBlob string
		var reqBody, respBody []byte
		var ts int64
		if err := rows.Scan(&host, &ts, &reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob); err != nil {
			return nil, err
		}
		if host == "" {
			continue
		}
		decReq := t.decodeStoredBody(reqHead, reqBody, reqBlob, 1<<16)
		decResp := t.decodeStoredBody(respHead, respBody, respBlob, 1<<16)
		ident, code := parseSeededPrincipalBodies(decReq, decResp)
		if ident == "" {
			continue
		}
		k := key{strings.ToLower(host), strings.ToLower(ident)}
		if existing, ok := seen[k]; ok {
			if ts > existing.LastSeen.Unix() {
				existing.LastSeen = time.Unix(ts, 0).UTC()
			}
			continue
		}
		seen[k] = &SeededPrincipal{
			Host: strings.ToLower(host), Identifier: strings.ToLower(ident),
			OracleCode: code, LastSeen: time.Unix(ts, 0).UTC(),
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]SeededPrincipal, 0, len(seen))
	for _, p := range seen {
		out = append(out, *p)
	}
	return out, nil
}

// parseSeededPrincipalBodies extracts (identifier, oracle_code) from a request/response
// pair, or ("","") when the response is not an existence oracle. Pure for testing.
func parseSeededPrincipalBodies(reqBody, respBody []byte) (string, string) {
	var obj map[string]any
	code := ""
	if json.Unmarshal(respBody, &obj) == nil {
		for _, k := range []string{"error", "code", "reason"} {
			if v, ok := obj[k].(string); ok && oracleTakenCodes[strings.ToLower(v)] {
				code = strings.ToLower(v)
				break
			}
		}
	}
	if code == "" {
		for i, re := range oracleBodyPatterns {
			m := re.FindSubmatch(respBody)
			if m == nil {
				continue
			}
			if i == 0 {
				// Pattern 1 group 1 IS the oracle code (email_taken, ...).
				code = strings.ToLower(strings.TrimSpace(string(m[1])))
			} else {
				// TR-17: pattern 2 group 1 is the NOUN ("email", "username"),
				// not a code — the old code stored e.g. OracleCode="email".
				// The prose oracle means already_registered.
				code = "already_registered"
			}
			if code == "" {
				code = "already_registered"
			}
			break
		}
	}
	if code == "" {
		return "", ""
	}
	m := identifierFromRequest.FindSubmatch(reqBody)
	if m == nil {
		return "", ""
	}
	return strings.TrimSpace(string(m[1])), code
}
