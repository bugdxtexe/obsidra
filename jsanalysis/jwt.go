package jsanalysis

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// jwtClaimMetadata safely classifies a JWT found in client JavaScript without
// exposing the token. Public Supabase anon keys and service_role/admin tokens
// look identical to a regex; decoding the payload is what turns a noisy "jwt"
// hit into a high-signal bug-bounty lead.
func jwtClaimMetadata(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[1]) == 0 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil || len(payload) == 0 || len(payload) > 8192 {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(payload, &claims) != nil {
		return nil
	}
	out := map[string]any{}
	role := strings.ToLower(strings.TrimSpace(stringClaim(claims["role"])))
	if role != "" {
		out["role"] = role
	}
	roles := claimStrings(claims["roles"])
	if len(roles) > 0 {
		out["roles"] = roles
	}
	scopes := claimStrings(claims["scope"])
	scopes = append(scopes, claimStrings(claims["scp"])...)
	scopes = append(scopes, claimStrings(claims["permissions"])...)
	if len(scopes) > 0 {
		if len(scopes) > 20 {
			scopes = scopes[:20]
		}
		out["scopes"] = scopes
	}
	if iss := strings.TrimSpace(stringClaim(claims["iss"])); iss != "" {
		if len(iss) > 120 {
			iss = iss[:120]
		}
		out["issuer"] = iss
	}
	if aud := claimStrings(claims["aud"]); len(aud) > 0 {
		out["audience"] = aud
	}
	if exp, ok := claims["exp"].(float64); ok && exp > 0 {
		t := time.Unix(int64(exp), 0).UTC()
		out["expires_at"] = t.Format(time.RFC3339)
		out["expired"] = time.Now().UTC().After(t)
	}

	issuerLower := strings.ToLower(stringClaim(claims["iss"]))
	provider := ""
	if role == "anon" || role == "service_role" || role == "authenticated" || strings.Contains(issuerLower, "supabase") {
		provider = "supabase"
		out["provider"] = provider
		if ref := strings.TrimSpace(stringClaim(claims["ref"])); ref != "" && len(ref) <= 64 {
			out["project_ref"] = ref
		}
	}
	privileged := false
	for _, r := range append([]string{role}, roles...) {
		switch strings.ToLower(strings.TrimSpace(r)) {
		case "service_role", "admin", "superadmin", "super_admin", "owner", "internal", "staff", "root", "system", "developer":
			privileged = true
		}
	}
	var elevatedScopes []string
	for _, sc := range scopes {
		s := strings.ToLower(strings.TrimSpace(sc))
		if s == "" {
			continue
		}
		switch {
		case s == "*" || s == "all" || s == "admin" || s == "manage" || s == "delete" || s == "impersonate",
			strings.Contains(s, "admin"), strings.Contains(s, "impersonat"),
			strings.HasSuffix(s, ":write"), strings.HasSuffix(s, ":admin"), strings.HasSuffix(s, ":manage"):
			privileged = true
			if len(elevatedScopes) < 10 {
				elevatedScopes = append(elevatedScopes, sc)
			}
		}
	}
	if len(elevatedScopes) > 0 {
		out["elevated_scopes"] = elevatedScopes
	}
	out["privileged"] = privileged
	switch {
	case privileged:
		out["risk"] = "high"
	case provider == "supabase" && (role == "anon" || role == "authenticated"):
		out["risk"] = "public"
	default:
		out["risk"] = "unknown"
	}
	return out
}

func stringClaim(v any) string {
	s, _ := v.(string)
	return s
}

func claimStrings(v any) []string {
	switch t := v.(type) {
	case string:
		fields := strings.FieldsFunc(t, func(r rune) bool {
			return r == ' ' || r == ',' || r == '\t' || r == '\n'
		})
		out := make([]string, 0, len(fields))
		for _, f := range fields {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, f)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}
