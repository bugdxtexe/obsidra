package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// ObservedIDRef is one domain object identifier observed in a 200/201 JSON response
// (e.g. account_id, order_id, agreement_id, reference).
type ObservedIDRef struct {
	ObjectType string `json:"object_type"`
	Identifier string `json:"identifier"`
}

// CapturedAuthArtifact summarizes a principal fingerprint and any object identifiers
// observed on one captured 200/201 exchange. Raw credentials are hashed to a short
// fingerprint and never returned verbatim.
type CapturedAuthArtifact struct {
	Host            string          `json:"host"`
	ExchangeID      string          `json:"exchange_id"`
	Method          string          `json:"method"`
	URLTemplate     string          `json:"url_template"`
	Status          int             `json:"status"`
	AuthFingerprint string          `json:"auth_fingerprint"` // sha256[:12] of credential
	AuthScheme      string          `json:"auth_scheme"`      // bearer|cookie|api_key
	PrincipalLabel  string          `json:"principal_label"`
	RoleLabel       string          `json:"role_label"`
	ObservedIDs     []ObservedIDRef `json:"observed_ids,omitempty"`
}

// AccessAuthFingerprint derives the same short credential fingerprint used by
// traffic principal discovery from replay credential headers. It is the bridge
// between AuthMatrix identities and test_principals.vault_account_id; raw
// credential values are hashed and never returned.
func AccessAuthFingerprint(headers []AccessHeader) (fingerprint, scheme string) {
	var b strings.Builder
	b.WriteString("GET / HTTP/1.1\r\nHost: fingerprint.invalid\r\n")
	for _, h := range headers {
		name := strings.TrimSpace(h.Name)
		if name == "" || strings.ContainsAny(h.Value, "\r\n\x00") {
			continue
		}
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	art := ExtractAuthArtifactFromExchange("fingerprint.invalid", "", "GET", "/", http.StatusOK, b.String(), nil)
	if art == nil {
		return "", ""
	}
	return art.AuthFingerprint, art.AuthScheme
}

var (
	authHeaderLineRe   = regexp.MustCompile(`(?im)^Authorization\s*:\s*(.+)$`)
	cookieHeaderLineRe = regexp.MustCompile(`(?im)^Cookie\s*:\s*(.+)$`)
	apiKeyHeaderLineRe = regexp.MustCompile(`(?im)^X-(?:API-Key|Auth-Token|Session-Token)\s*:\s*(.+)$`)
)

// observedIDKeys are JSON key names that carry reusable domain object identifiers.
var observedIDKeys = map[string]string{
	"id":              "object",
	"uid":             "object",
	"uuid":            "object",
	"user_id":         "user",
	"account_id":      "account",
	"org_id":          "org",
	"organization_id": "org",
	"tenant_id":       "tenant",
	"team_id":         "team",
	"project_id":      "project",
	"order_id":        "order",
	"invoice_id":      "invoice",
	"case_id":         "case",
	"document_id":     "document",
	"file_id":         "file",
	"agreement":       "agreement",
	"reference":       "reference",
}

// observedIDType resolves a JSON key to an object type without hardcoding
// target-specific vocabulary. Known generic keys win; otherwise common
// identifier suffixes (_id, _ref/_reference, _agreement, _number, _key) classify
// the value generically.
func observedIDType(lowK string) (string, bool) {
	if objType, ok := observedIDKeys[lowK]; ok {
		return objType, true
	}
	for _, suffix := range []string{"_agreement", "_reference", "_ref", "_number", "_key", "_id"} {
		if strings.HasSuffix(lowK, suffix) && len(lowK) > len(suffix) {
			base := strings.TrimSuffix(lowK, suffix)
			if base == "" {
				return "object", true
			}
			if suffix == "_agreement" {
				return "agreement", true
			}
			if suffix == "_reference" || suffix == "_ref" {
				return "reference", true
			}
			return base, true
		}
	}
	return "", false
}

func shortHash(v string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(v)))
	return hex.EncodeToString(sum[:6]) // 12 hex chars
}

// decodeJWTClaims best-effort decodes the payload of a 3-segment JWT without verifying
// signature (read-only metadata extraction for principal/role labeling).
func decodeJWTClaims(token string) map[string]any {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil
	}
	return claims
}

// ExtractAuthArtifactFromExchange parses a captured exchange's request headers and
// JSON response body into a principal fingerprint and observed object IDs.
func ExtractAuthArtifactFromExchange(host, exID, method, urlTpl string, status int, reqHead string, respBody []byte) *CapturedAuthArtifact {
	scheme := ""
	credRaw := ""
	var jwtClaims map[string]any

	if m := authHeaderLineRe.FindStringSubmatch(reqHead); len(m) > 1 {
		val := strings.TrimSpace(m[1])
		if val != "" {
			low := strings.ToLower(val)
			if strings.HasPrefix(low, "bearer ") {
				scheme = "bearer"
				tok := strings.TrimSpace(val[7:])
				credRaw = "bearer:" + tok
				jwtClaims = decodeJWTClaims(tok)
			} else {
				scheme = "auth_header"
				credRaw = "auth:" + val
			}
		}
	}
	if credRaw == "" {
		if m := apiKeyHeaderLineRe.FindStringSubmatch(reqHead); len(m) > 1 {
			val := strings.TrimSpace(m[1])
			if val != "" {
				scheme = "api_key"
				credRaw = "apikey:" + val
			}
		}
	}
	if credRaw == "" {
		if m := cookieHeaderLineRe.FindStringSubmatch(reqHead); len(m) > 1 {
			val := strings.TrimSpace(m[1])
			if val != "" && (strings.Contains(strings.ToLower(val), "sess") ||
				strings.Contains(strings.ToLower(val), "token") ||
				strings.Contains(strings.ToLower(val), "auth") ||
				strings.Contains(strings.ToLower(val), "sid")) {
				scheme = "cookie"
				credRaw = "cookie:" + val
			}
		}
	}

	var ids []ObservedIDRef
	seenID := map[string]bool{}
	role := ""
	principalLabel := ""

	if jwtClaims != nil {
		for _, k := range []string{"email", "preferred_username", "sub"} {
			if s, ok := jwtClaims[k].(string); ok && strings.TrimSpace(s) != "" {
				principalLabel = strings.TrimSpace(s)
				break
			}
		}
		for _, k := range []string{"role", "scope", "tier"} {
			if s, ok := jwtClaims[k].(string); ok && strings.TrimSpace(s) != "" {
				role = strings.TrimSpace(s)
				break
			}
		}
	}

	trimmedBody := strings.TrimSpace(string(respBody))
	if strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
		var parsed any
		if json.Unmarshal([]byte(trimmedBody), &parsed) == nil {
			walkObservedJSON(parsed, "", 0, &ids, seenID, &principalLabel, &role)
		}
	}

	if credRaw == "" && len(ids) == 0 {
		return nil
	}

	fp := ""
	if credRaw != "" {
		fp = shortHash(credRaw)
	}
	if principalLabel == "" && fp != "" {
		principalLabel = "principal_" + fp[:8]
	}
	if role == "" {
		role = inferRoleFromURLOrCred(urlTpl, scheme)
	}

	return &CapturedAuthArtifact{
		Host:            strings.ToLower(strings.TrimSpace(host)),
		ExchangeID:      exID,
		Method:          strings.ToUpper(strings.TrimSpace(method)),
		URLTemplate:     urlTpl,
		Status:          status,
		AuthFingerprint: fp,
		AuthScheme:      scheme,
		PrincipalLabel:  principalLabel,
		RoleLabel:       role,
		ObservedIDs:     ids,
	}
}

func inferRoleFromURLOrCred(urlTpl, scheme string) string {
	low := strings.ToLower(urlTpl)
	switch {
	case strings.Contains(low, "admin"):
		return "admin"
	case strings.Contains(low, "device"):
		return "device"
	case scheme != "":
		return "member"
	default:
		return "anonymous"
	}
}

func walkObservedJSON(v any, parentKey string, depth int, out *[]ObservedIDRef, seen map[string]bool, principalLabel, role *string) {
	if depth > 4 || len(*out) >= 16 {
		return
	}
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			lowK := strings.ToLower(k)
			if s, ok := val.(string); ok {
				s = strings.TrimSpace(s)
				if s == "" || len(s) > 120 {
					continue
				}
				if *principalLabel == "" && (lowK == "email" || lowK == "username") && len(s) <= 80 {
					*principalLabel = s
				}
				if *role == "" && (lowK == "role" || lowK == "credential_type" || lowK == "account_type") && len(s) <= 40 {
					*role = strings.ToLower(s)
				}
				if objType, ok := observedIDType(lowK); ok {
					// Avoid noisy generic boolean/short values or URLs.
					if len(s) < 3 || strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.ContainsAny(s, " \t\n") {
						continue
					}
					if objType == "object" && parentKey != "" {
						objType = strings.ToLower(parentKey)
					}
					dedup := objType + "|" + s
					if !seen[dedup] {
						seen[dedup] = true
						*out = append(*out, ObservedIDRef{ObjectType: objType, Identifier: s})
					}
				}
			} else if f, ok := val.(float64); ok && f >= 1 && f == float64(int64(f)) {
				if objType, ok := observedIDType(lowK); ok && (objType != "object" || parentKey != "") {
					if objType == "object" && parentKey != "" {
						objType = strings.ToLower(parentKey)
					}
					s := strings.TrimSpace(jsonNumberStr(int64(f)))
					dedup := objType + "|" + s
					if !seen[dedup] {
						seen[dedup] = true
						*out = append(*out, ObservedIDRef{ObjectType: objType, Identifier: s})
					}
				}
			} else {
				walkObservedJSON(val, k, depth+1, out, seen, principalLabel, role)
			}
		}
	case []any:
		limit := len(node)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			walkObservedJSON(node[i], parentKey, depth+1, out, seen, principalLabel, role)
		}
	}
}

func jsonNumberStr(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// CapturedAuthArtifacts scans recent 200/201 exchanges for authenticated principal
// fingerprints and structured domain object identifiers.
func (t *Traffic) CapturedAuthArtifacts(ctx context.Context, since time.Time, limit int) ([]CapturedAuthArtifact, error) {
	if t == nil || t.db == nil {
		return nil, errors.New("traffic store is not open")
	}
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	rows, err := t.db.QueryContext(ctx, `
SELECT e.id, e.host, e.method, COALESCE(e.url_template, e.url), e.status,
       b.req_head, COALESCE(b.resp_head, ''), b.resp_body, COALESCE(b.resp_blob, '')
FROM exchanges e JOIN exchange_bodies b ON b.id = e.id
WHERE e.ts >= ? AND e.status IN (200, 201)
  AND (b.req_head LIKE '%Authorization:%'
       OR b.req_head LIKE '%Cookie:%'
       OR b.req_head LIKE '%X-API-Key:%'
       OR b.req_head LIKE '%X-Auth-Token:%'
       OR b.req_head LIKE '%X-Session-Token:%'
       OR LOWER(COALESCE(e.content_type, '')) LIKE '%json%'
       OR b.resp_head LIKE '%json%')
ORDER BY e.ts DESC LIMIT ?`, since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CapturedAuthArtifact
	for rows.Next() {
		var exID, host, method, urlTpl, reqHead, respHead, respBlob string
		var status int
		var respBody []byte
		if err := rows.Scan(&exID, &host, &method, &urlTpl, &status, &reqHead, &respHead, &respBody, &respBlob); err != nil {
			return out, err
		}
		decodedResp := t.decodeStoredBody(respHead, respBody, respBlob, maxIndexBody)
		if art := ExtractAuthArtifactFromExchange(host, exID, method, urlTpl, status, reqHead, decodedResp); art != nil {
			out = append(out, *art)
		}
	}
	return out, rows.Err()
}
