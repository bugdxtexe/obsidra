package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/browser"
	"obsidra/runctx"
)

const identityFlowToolName = "identity_flow"

const identityFlowDescription = "Deterministic identity-flow probes. jwt_inspect decodes a JWT header/claims and reports alg:none, missing/expired exp, jku/x5u/kid and role/scope signals without network access. oauth_probe sends bounded, task-scope-gated authorization requests with explicit query mutations (e.g. redirect_uri/state/PKCE), does not follow redirects, and reports status/Location/off-host redirect/state/code observations plus http_request req_ids. It returns leads and evidence pointers only, never an automatic finding."

type identityFlowArgs struct {
	Action               string              `json:"action"`
	Token                string              `json:"token"`
	URL                  string              `json:"url"`
	Session              string              `json:"session"`
	Mutations            []map[string]string `json:"mutations"`
	AllowedRedirectHosts []string            `json:"allowed_redirect_hosts"`
	MaxRequests          int                 `json:"max_requests"`
}

func (s *Server) toolIdentityFlow() actool.CoreTool {
	return wrTool(identityFlowToolName, identityFlowDescription,
		objSchema(map[string]any{
			"action":                 map[string]any{"type": "string", "enum": []string{"jwt_inspect", "oauth_probe"}, "description": "identity flow operation"},
			"token":                  strParam("jwt_inspect: JWT compact serialization (header.payload.signature)"),
			"url":                    strParam("oauth_probe: authorization endpoint URL, including its existing query parameters"),
			"session":                strParam("oauth_probe: optional named http_session role jar"),
			"mutations":              map[string]any{"type": "array", "maxItems": 12, "items": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}}, "description": "oauth_probe: query-param overrides per probe; empty value deletes the param. Each probe is one GET without redirect-following"},
			"allowed_redirect_hosts": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "oauth_probe: hosts considered legitimate redirect destinations; any other Location host is reported as off_host_redirect"},
			"max_requests":           map[string]any{"type": "integer", "description": "oauth_probe: request cap (default 6, max 12)"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a identityFlowArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("identity_flow: invalid input"), nil
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			switch action {
			case "jwt_inspect":
				out, err := inspectJWT(a.Token)
				if err != nil {
					return actool.Errorf("identity_flow: " + err.Error()), nil
				}
				b, _ := json.Marshal(out)
				return actool.Text(string(b)), nil
			case "oauth_probe":
				taskID := runctx.From(ctx).TaskID
				if taskID <= 0 {
					return actool.Errorf("identity_flow: oauth_probe requires a task context"), nil
				}
				if s == nil || s.m == nil || s.m.pg == nil {
					return actool.Errorf("identity_flow: task storage is unavailable"), nil
				}
				out, err := s.runOAuthProbe(ctx, taskID, a)
				if err != nil {
					return actool.Errorf("identity_flow: " + err.Error()), nil
				}
				b, _ := json.Marshal(out)
				return actool.Text(string(b)), nil
			default:
				return actool.Errorf("identity_flow: action must be jwt_inspect or oauth_probe"), nil
			}
		})
}

func decodeJWTPart(part string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(part), "="))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// inspectJWT is a deterministic, non-network JWT inspection. It never verifies
// a signature and never treats unsigned claims as trusted.
func inspectJWT(token string) (map[string]any, error) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 16<<10 {
		return nil, fmt.Errorf("token must be a non-empty JWT under 16 KiB")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("token must have three compact JWT segments")
	}
	header, err := decodeJWTPart(parts[0])
	if err != nil {
		return nil, fmt.Errorf("JWT header is not base64url JSON")
	}
	claims, err := decodeJWTPart(parts[1])
	if err != nil {
		return nil, fmt.Errorf("JWT payload is not base64url JSON")
	}
	alg, _ := header["alg"].(string)
	algLower := strings.ToLower(strings.TrimSpace(alg))
	flags := make([]string, 0)
	if algLower == "" || algLower == "none" {
		flags = append(flags, "alg_none_or_missing")
	}
	if _, ok := header["jku"]; ok {
		flags = append(flags, "jku_header")
	}
	if _, ok := header["x5u"]; ok {
		flags = append(flags, "x5u_header")
	}
	if _, ok := header["kid"]; ok {
		flags = append(flags, "kid_header")
	}
	expVal, hasExp := claims["exp"]
	expired := false
	if !hasExp {
		flags = append(flags, "missing_exp")
	} else if expNum, ok := numericClaim(expVal); ok {
		if time.Now().Unix() >= int64(expNum) {
			expired = true
			flags = append(flags, "expired")
		}
	} else {
		flags = append(flags, "exp_not_numeric")
	}
	for _, k := range []string{"nbf", "iat"} {
		if v, ok := claims[k]; ok {
			if _, ok := numericClaim(v); !ok {
				flags = append(flags, k+"_not_numeric")
			}
		}
	}
	out := map[string]any{
		"header": header, "claims": claims, "flags": flags,
		"alg": alg, "signature_present": strings.TrimSpace(parts[2]) != "",
		"expired": expired, "has_exp": hasExp,
		"note": "claims are decoded, not verified; only a server-side authorization response can prove token acceptance",
	}
	for _, k := range []string{"sub", "iss", "aud", "scope", "role", "tier"} {
		if v, ok := claims[k]; ok {
			out[k] = v
		}
	}
	return out, nil
}

func numericClaim(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func normalizeRedirectHost(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			return strings.Trim(strings.ToLower(u.Hostname()), "[]")
		}
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(strings.ToLower(host), "[]")
	}
	return strings.Trim(raw, "[]")
}

func mutateOAuthURL(baseURL string, mutation map[string]string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("url must be a valid http(s) authorization URL")
	}
	q := u.Query()
	for key, value := range mutation {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if value == "" {
			q.Del(key)
		} else {
			q.Set(key, value)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (s *Server) runOAuthProbe(ctx context.Context, taskID int64, a identityFlowArgs) (map[string]any, error) {
	base := strings.TrimSpace(a.URL)
	if base == "" {
		return nil, fmt.Errorf("oauth_probe requires url")
	}
	parsedBase, err := url.Parse(base)
	if err != nil || (parsedBase.Scheme != "http" && parsedBase.Scheme != "https") || parsedBase.Host == "" {
		return nil, fmt.Errorf("oauth_probe url must be a valid http(s) URL")
	}
	if len(a.Mutations) == 0 {
		a.Mutations = []map[string]string{{}}
	}
	max := a.MaxRequests
	if max <= 0 {
		max = 6
	}
	if max > 12 {
		max = 12
	}
	if len(a.Mutations) > max {
		a.Mutations = a.Mutations[:max]
	}
	allowed := map[string]bool{}
	for _, h := range a.AllowedRedirectHosts {
		if h = normalizeRedirectHost(h); h != "" {
			allowed[h] = true
		}
	}
	gate := s.m.BrowserNavigationGate(taskID)
	results := make([]map[string]any, 0, len(a.Mutations))
	for i, mutation := range a.Mutations {
		if ctx.Err() != nil {
			break
		}
		targetRaw, err := mutateOAuthURL(base, mutation)
		if err != nil {
			return nil, err
		}
		target, _ := url.Parse(targetRaw)
		if target == nil {
			continue
		}
		decision, gerr := gate.Check(ctx, target, browser.KindNavigation)
		if gerr != nil || !decision.Allowed {
			results = append(results, map[string]any{
				"index": i, "mutation": mutation, "url": targetRaw,
				"status": "refused", "outcome": decision.Outcome, "host": decision.Host,
				"reason": "authorization endpoint is outside the task navigation scope or gate is unavailable",
			})
			continue
		}
		resp, herr := s.executeWorkbenchHTTP(ctx, taskID, struct {
			Method          string            `json:"method"`
			URL             string            `json:"url"`
			Headers         map[string]string `json:"headers"`
			Body            string            `json:"body"`
			JSONBody        json.RawMessage   `json:"json_body"`
			Session         string            `json:"session"`
			FollowRedirects bool              `json:"follow_redirects"`
			TimeoutSec      int               `json:"timeout_sec"`
			MaxBodyBytes    int               `json:"max_body_bytes"`
		}{Method: "GET", URL: targetRaw, Session: a.Session, FollowRedirects: false, TimeoutSec: 20, MaxBodyBytes: 4096})
		if herr != nil {
			results = append(results, map[string]any{
				"index": i, "mutation": mutation, "url": targetRaw,
				"status": "request_failed", "error": "the authorization request failed",
			})
			continue
		}
		location, _ := resp["redirect_location"].(string)
		locationHost := ""
		offHost := false
		locationHasState := false
		locationHasCode := false
		locationHasToken := false
		if strings.TrimSpace(location) != "" {
			loc, lerr := url.Parse(location)
			if lerr == nil {
				if !loc.IsAbs() {
					loc = parsedBase.ResolveReference(loc)
				}
				locationHost = strings.ToLower(loc.Hostname())
				if locationHost != "" && locationHost != strings.ToLower(parsedBase.Hostname()) && !allowed[locationHost] {
					offHost = true
				}
				q := loc.Query()
				locationHasState = q.Get("state") != ""
				locationHasCode = q.Get("code") != ""
				locationHasToken = q.Get("access_token") != "" || q.Get("id_token") != ""
			}
		}
		results = append(results, map[string]any{
			"index": i, "mutation": mutation, "url": targetRaw,
			"req_id": resp["req_id"], "status": resp["status"], "location": location,
			"location_host": locationHost, "off_host_redirect": offHost,
			"location_has_state": locationHasState, "location_has_code": locationHasCode,
			"location_has_token": locationHasToken,
		})
	}
	return map[string]any{
		"action": "oauth_probe", "authorization_url": base, "requests": len(results),
		"results": results,
		"note":    "Off-host redirect is an observation only; confirm the allowlist and authorization impact before reporting.",
	}, nil
}
