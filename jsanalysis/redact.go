package jsanalysis

import (
	"net/url"
	"regexp"
	"strings"
)

// Resolution 3 of the design draws a hard line for extracted data: public output
// carries KIND, SOURCE, LINE and a FINGERPRINT of a secret, never the value.
// The scanner honoured that for its own findings, but the candidate list did not:
// an endpoint like /v1/session?api_key=sk_live_... or a literal
// {data:{password:"..."}} was emitted verbatim, so the raw value reached the
// js_pipeline tool result, the persisted analysis record, the recon observations
// and any asset promoted from it.
//
// Candidates keep their shape (the endpoint is still useful evidence); only the
// secret-bearing VALUES are replaced, and the caller is told how many were.

// redactedPlaceholder marks a value that was removed from a public surface.
const redactedPlaceholder = "[redacted]"

// sensitiveParamName reports whether a query-parameter or object key names a
// credential. Matching is deliberately broad: a false positive costs one redacted
// value, a false negative leaks a credential.
func sensitiveParamName(name string) bool {
	if unescaped, err := url.PathUnescape(name); err == nil && unescaped != "" {
		name = unescaped
	}
	normalised := normaliseParamName(name)
	switch normalised {
	case "api_key", "apikey", "secret", "token", "password", "passwd", "pwd",
		"access_token", "refresh_token", "id_token", "auth", "authorization",
		"client_secret", "private_key", "session_key", "sessionid", "session_id",
		"x_api_key", "key", "sig", "signature", "auth_code", "oauth_code":
		return true
	}
	// Common non-secret *_key / *_auth names are configuration metadata, not
	// credentials. Values that actually look secret are still caught by
	// valueLooksSecret at every redaction call site.
	switch normalised {
	case "sort_key", "cache_key", "public_key", "foreign_key", "primary_key",
		"partition_key", "routing_key", "group_key", "order_key",
		"use_auth", "auth_type", "auth_mode", "auth_method", "auth_scheme",
		"auth_provider", "auth_enabled", "requires_auth":
		return false
	}
	// Substring rules catch compound names the exact list cannot enumerate
	// (authToken -> auth_token already normalises above, but e.g.
	// "tokenized" spellings and glued forms like "mytokenvalue" still
	// name a credential). Deliberately broad, same trade-off as the list.
	if strings.Contains(normalised, "token") ||
		strings.Contains(normalised, "secret") ||
		strings.Contains(normalised, "password") {
		return true
	}
	return strings.HasSuffix(normalised, "_key") ||
		strings.HasSuffix(normalised, "_secret") ||
		strings.HasSuffix(normalised, "_token") ||
		strings.HasSuffix(normalised, "_password") ||
		strings.HasSuffix(normalised, "_signature") ||
		strings.HasSuffix(normalised, "_credential") ||
		strings.HasSuffix(normalised, "_auth")
}

// normaliseParamName lowercases a parameter name and folds camelCase and
// separators to snake_case, so authToken/accessToken match the same rules
// as auth_token/access_token.
func normaliseParamName(name string) string {
	name = strings.TrimSpace(name)
	var b strings.Builder
	runes := []rune(name)
	for i, r := range runes {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				prev := runes[i-1]
				nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
				prevLower := prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9'
				prevUpper := prev >= 'A' && prev <= 'Z'
				if prevLower || prevUpper && nextLower {
					b.WriteByte('_')
				}
			}
			r += 'a' - 'A'
		}
		if r == '-' || r == '.' {
			r = '_'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// secretValuePatterns are the unambiguous token shapes: a value matching one of
// these is redacted even under an innocuous parameter name.
var secretValuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,255}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,255}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,250}\b`),
	regexp.MustCompile(`\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b`),
	regexp.MustCompile(`\b(?:[sr]k_live_|whsec_)[0-9a-zA-Z]{16,}\b`),
	regexp.MustCompile(`\bsk-(?:proj|svcacct|live|ant)-[0-9A-Za-z_-]{20,200}\b`),
	regexp.MustCompile(`\bsk-or-v1-[0-9A-Za-z_-]{20,200}\b`),
	regexp.MustCompile(`\bgsk_[A-Za-z0-9]{20,200}\b`),
	regexp.MustCompile(`\bxai-[A-Za-z0-9_-]{20,200}\b`),
	regexp.MustCompile(`\bpplx-[A-Za-z0-9_-]{20,200}\b`),
	regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,200}\b`),
	regexp.MustCompile(`\br8_[A-Za-z0-9]{20,200}\b`),
	regexp.MustCompile(`\bdop_v1_[a-f0-9]{64}\b`),
	regexp.MustCompile(`\b1//0[0-9A-Za-z_-]{20,200}\b`),
	regexp.MustCompile(`\bya29\.[0-9A-Za-z_-]{20,200}\b`),
	regexp.MustCompile(`\bsbp_[0-9a-fA-F]{32,64}\b`),
	regexp.MustCompile(`\bglpat-[0-9A-Za-z_-]{20,64}\b`),
	regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
	regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{32,200}\b`),
	regexp.MustCompile(`\beyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\b`),
	regexp.MustCompile(`-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----[\s\S]{0,900}?-----END [A-Z ]{0,32}PRIVATE KEY-----`),
	regexp.MustCompile(`-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)\bAccountKey=([A-Za-z0-9+/=]{40,100})`),
	regexp.MustCompile(`(?i)\baws[_-]?secret[_-]?access[_-]?key\b\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`),
}

var assignedSecretRedactPattern = regexp.MustCompile(`(?i)(\b(?:api[_-]?key|apikey|x[_-]?api[_-]?key|secret|client[_-]?secret|signing[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|secret[_-]?access[_-]?key|aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|bearer[_-]?token|session[_-]?token|oauth[_-]?token|csrf[_-]?token|xsrf[_-]?token|session[_-]?id|token|password|passwd|pwd)\b\s*[:=]\s*["'])([^"'\s]{12,256})(["'])`)

// queryParamRedactPattern matches any query/fragment key=value; the redaction
// pass then applies sensitiveParamName/valueLooksSecret so compound names
// (session_id, csrf_token, oauth_token, access_key, private_key, x-api-key,
// X-Amz-Signature, ...) are covered without enumerating every spelling here.
// Values may contain $, { and } because real tokens sometimes do; template
// placeholders are safer redacted than leaked.
var queryParamRedactPattern = regexp.MustCompile("([?&#;]([A-Za-z0-9_.%\\-\\[\\]]+)=)([^&;#\\s\"'<>`]+)")

var authorizationRedactPattern = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{12,})`)

var signingSecretRedactPattern = regexp.MustCompile(`(?i)(\b(?:jwt\.sign|jsonwebtoken\.sign|createHmac)\s*\([^)]{0,300}?,\s*["'])([^"'\s]{8,256})(["'])`)

// RedactText replaces unambiguous secret tokens and high-confidence credential
// assignments inside JavaScript code snippets before returning them through
// readback tools (`js_read`, `js_search`) or sending them to an LLM pass.
func RedactText(text string) (string, int) {
	if text == "" {
		return "", 0
	}
	redacted := 0
	out := text
	for _, pat := range secretValuePatterns {
		out = pat.ReplaceAllStringFunc(out, func(_ string) string {
			redacted++
			return redactedPlaceholder
		})
	}
	out = assignedSecretRedactPattern.ReplaceAllStringFunc(out, func(match string) string {
		sub := assignedSecretRedactPattern.FindStringSubmatch(match)
		if len(sub) != 4 || sub[2] == redactedPlaceholder {
			return match
		}
		redacted++
		return sub[1] + redactedPlaceholder + sub[3]
	})
	out = queryParamRedactPattern.ReplaceAllStringFunc(out, func(match string) string {
		sub := queryParamRedactPattern.FindStringSubmatch(match)
		if len(sub) != 4 || sub[3] == redactedPlaceholder {
			return match
		}
		if !sensitiveParamName(sub[2]) && !valueLooksSecret(sub[3]) {
			return match
		}
		redacted++
		return sub[1] + redactedPlaceholder
	})
	out = authorizationRedactPattern.ReplaceAllStringFunc(out, func(match string) string {
		sub := authorizationRedactPattern.FindStringSubmatch(match)
		if len(sub) != 3 || sub[2] == redactedPlaceholder {
			return match
		}
		redacted++
		return sub[1] + " " + redactedPlaceholder
	})
	out = signingSecretRedactPattern.ReplaceAllStringFunc(out, func(match string) string {
		sub := signingSecretRedactPattern.FindStringSubmatch(match)
		if len(sub) != 4 || sub[2] == redactedPlaceholder {
			return match
		}
		redacted++
		return sub[1] + redactedPlaceholder + sub[3]
	})
	return out, redacted
}

// valueLooksSecret reports whether a value matches an unambiguous token shape.
func valueLooksSecret(value string) bool {
	for _, pattern := range secretValuePatterns {
		if pattern.MatchString(value) {
			return true
		}
	}
	return false
}

var rawQueryPairPattern = regexp.MustCompile(`(^|[&;])([^=&;\s]+)=([^&;]*)`)

// redactRawQuery redacts credential-bearing pairs directly on the raw query
// string. url.Values.Encode/ParseQuery silently drops malformed percent
// escapes and treats ';' as an invalid separator, which used to leave the raw
// secret in the candidate URL even when the parsed view was redacted.
func redactRawQuery(raw string) (string, int) {
	if raw == "" {
		return raw, 0
	}
	count := 0
	out := rawQueryPairPattern.ReplaceAllStringFunc(raw, func(match string) string {
		sub := rawQueryPairPattern.FindStringSubmatch(match)
		if len(sub) != 4 {
			return match
		}
		name := sub[2]
		if un, err := url.PathUnescape(name); err == nil && un != "" {
			name = un
		}
		val := sub[3]
		if un, err := url.PathUnescape(val); err == nil {
			val = un
		}
		if !sensitiveParamName(name) && !valueLooksSecret(val) {
			return match
		}
		count++
		return sub[1] + sub[2] + "=" + redactedPlaceholder
	})
	return out, count
}

// redactCandidateURL replaces credential-bearing query values, userinfo and
// fragments in one candidate URL and reports how many were removed. Userinfo
// and fragments are handled even when the URL has no query string: a URL like
// https://user:pass@host/path or https://host/path#access_token=... carries a
// credential without a RawQuery, and the old RawQuery=="" early return let
// both through. The URL is returned unchanged when it carries nothing secret,
// so ordinary endpoints keep their exact shape.
func redactCandidateURL(raw string) (string, int) {
	parsed, err := url.Parse(raw)
	if err != nil {
		// Unparseable input is not emitted as-is: at least scrub token shapes.
		return RedactText(raw)
	}
	redacted := 0
	changed := false
	if parsed.User != nil {
		username := parsed.User.Username()
		_, hasPassword := parsed.User.Password()
		if username != "" || hasPassword {
			if hasPassword {
				parsed.User = url.UserPassword(redactedPlaceholder, redactedPlaceholder)
			} else {
				parsed.User = url.User(redactedPlaceholder)
			}
			redacted++
			changed = true
		}
	}
	// A fragment is never sent to the server and routinely carries OAuth
	// access/id tokens (or a bare token). Redact it whole rather than trying to
	// enumerate every fragment parameter spelling.
	if parsed.Fragment != "" {
		parsed.Fragment = redactedPlaceholder
		parsed.RawFragment = ""
		redacted++
		changed = true
	}
	if parsed.RawQuery != "" {
		if rq, n := redactRawQuery(parsed.RawQuery); n > 0 {
			parsed.RawQuery = rq
			redacted += n
			changed = true
		}
	}
	if !changed {
		return raw, 0
	}
	return parsed.String(), redacted
}

// redactCandidateParams replaces credential-bearing values in a candidate's
// recovered parameter list and reports how many were removed.
//
// A recovered parameter is a {"name": ..., "value": ...} entry, not a map keyed by
// the parameter name, so the sensitivity test is on the entry's NAME field - the
// first version of this looked at the map keys, matched "name"/"value" against
// nothing, and let a password literal through.
func redactCandidateParams(params []map[string]any) ([]map[string]any, int) {
	if len(params) == 0 {
		return params, 0
	}
	out := make([]map[string]any, len(params))
	redacted := 0
	for i, param := range params {
		clone := make(map[string]any, len(param))
		name, _ := param["name"].(string)
		for key, value := range param {
			text, isText := value.(string)
			// A {"name","value"} entry: judge the value by the parameter name.
			if key == "value" && isText && (sensitiveParamName(name) || valueLooksSecret(text)) {
				clone[key] = redactedPlaceholder
				redacted++
				continue
			}
			// Any other shape: judge by the map key.
			if isText && key != "name" && (sensitiveParamName(key) || valueLooksSecret(text)) {
				clone[key] = redactedPlaceholder
				redacted++
				continue
			}
			clone[key] = value
		}
		out[i] = clone
	}
	return out, redacted
}
