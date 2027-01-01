package jsanalysis

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
)

// Findings and sink citations are the only public evidence a scan emits.
// Secret values never appear in output: each finding carries the kind, the
// source, a file:line citation and a short fingerprint of the value so
// duplicates collapse without exposing what was seen.
const (
	maxSecretFindings = 500
	maxSinks          = 500
)

type secretPattern struct {
	kind string
	re   *regexp.Regexp
}

// Specific patterns run first; the generic assignment pattern runs last and
// is skipped wherever its value overlaps a value already attributed, so one
// token is never reported under two kinds.
var secretPatterns = []secretPattern{
	{"aws_access_key_id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github_token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b`)},
	{"gitlab_pat", regexp.MustCompile(`\bglpat-[0-9A-Za-z_-]{20,64}\b`)},
	{"npm_token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"pypi_token", regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{32,200}\b`)},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,250}\b`)},
	{"slack_webhook", regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}`)},
	{"discord_webhook", regexp.MustCompile(`https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{40,}`)},
	{"sendgrid_key", regexp.MustCompile(`\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b`)},
	{"stripe_secret_key", regexp.MustCompile(`\b(?:[sr]k_live_|whsec_)[0-9a-zA-Z]{16,}\b`)},
	{"twilio_key", regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`)},
	{"shopify_token", regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b`)},
	{"openai_api_key", regexp.MustCompile(`\bsk-(?:proj|svcacct|live)-[0-9A-Za-z_-]{20,200}\b`)},
	{"anthropic_api_key", regexp.MustCompile(`\bsk-ant-[0-9A-Za-z_-]{20,200}\b`)},
	{"openrouter_api_key", regexp.MustCompile(`\bsk-or-v1-[0-9A-Za-z_-]{20,200}\b`)},
	{"groq_api_key", regexp.MustCompile(`\bgsk_[A-Za-z0-9]{20,200}\b`)},
	{"xai_api_key", regexp.MustCompile(`\bxai-[A-Za-z0-9_-]{20,200}\b`)},
	{"perplexity_api_key", regexp.MustCompile(`\bpplx-[A-Za-z0-9_-]{20,200}\b`)},
	{"huggingface_token", regexp.MustCompile(`\bhf_[A-Za-z0-9]{20,200}\b`)},
	{"replicate_token", regexp.MustCompile(`\br8_[A-Za-z0-9]{20,200}\b`)},
	{"digitalocean_token", regexp.MustCompile(`\bdop_v1_[a-f0-9]{64}\b`)},
	{"google_oauth_refresh_token", regexp.MustCompile(`\b1//0[0-9A-Za-z_-]{20,200}\b`)},
	{"google_oauth_access_token", regexp.MustCompile(`\bya29\.[0-9A-Za-z_-]{20,200}\b`)},
	{"supabase_token", regexp.MustCompile(`\bsbp_[0-9a-fA-F]{32,64}\b`)},
	{"mailgun_key", regexp.MustCompile(`\bkey-[0-9a-f]{32}\b`)},
	{"aws_secret_access_key", regexp.MustCompile(`(?i)\baws[_-]?secret[_-]?access[_-]?key\b\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']`)},
	{"azure_storage_account_key", regexp.MustCompile(`(?i)\bAccountKey=([A-Za-z0-9+/=]{40,100})`)},
	{"jwt_signing_secret", regexp.MustCompile(`(?i)\b(?:jwt\.sign|jsonwebtoken\.sign)\s*\([^)]{0,300}?,\s*["']([^"'\s]{8,256})["']`)},
	{"hmac_signing_secret", regexp.MustCompile(`(?i)\bcreateHmac\s*\(\s*["'][^"']+["']\s*,\s*["']([^"'\s]{8,256})["']`)},
	{"db_conn_uri", regexp.MustCompile(`\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqps?)://[^:\s"'/]{2,40}:[^@\s"'/]{4,80}@[A-Za-z0-9.-]+`)},
	{"jwt", regexp.MustCompile(`\beyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\b`)},
	{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----`)},
	{"basic_auth_url", regexp.MustCompile(`https?://[A-Za-z0-9._-]{2,40}:[^@\s"'/]{4,80}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)},
	{"assigned_secret", regexp.MustCompile(`(?i)\b(?:api[_-]?key|apikey|x[_-]?api[_-]?key|secret|client[_-]?secret|signing[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|secret[_-]?access[_-]?key|aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|bearer[_-]?token|session[_-]?token|oauth[_-]?token|csrf[_-]?token|xsrf[_-]?token|session[_-]?id|token|password|passwd|pwd)\b\s*[:=]\s*["']([^"'\s]{12,256})["']`)},
}

// urlQuerySecretPattern catches credentials embedded in URL query strings or
// fragments (for example ?api_key=..., &token=..., #access_token=...). The
// value is reported only as a fingerprint; readback redacts it.
// The key is filtered with sensitiveParamName/valueLooksSecret below so
// compound names (session_id, csrf_token, oauth_token, access_key,
// private_key, x-api-key, X-Amz-Signature, ...) are all covered.
var urlQuerySecretPattern = regexp.MustCompile("([?&#;]([A-Za-z0-9_.%\\-\\[\\]]+)=)([^&;\\s\"'<>`]+)")

type sinkPattern struct {
	kind    string
	re      *regexp.Regexp
	capture bool // true for non-secret attack-surface leads (GraphQL ops, gRPC methods, cloud buckets)
}

var sinkPatterns = []sinkPattern{
	// Classic DOM XSS & code-execution sinks
	{kind: "eval", re: regexp.MustCompile(`\beval\s*\(`)},
	{kind: "new Function", re: regexp.MustCompile(`\bnew\s+Function\s*\(`)},
	{kind: "setTimeout-string", re: regexp.MustCompile("\\bsetTimeout\\s*\\(\\s*[\"'`]")},
	{kind: "setInterval-string", re: regexp.MustCompile("\\bsetInterval\\s*\\(\\s*[\"'`]")},
	{kind: "innerHTML", re: regexp.MustCompile(`\.(?:inner|outer)HTML\s*=`)},
	{kind: "insertAdjacentHTML", re: regexp.MustCompile(`\.insertAdjacentHTML\s*\(`)},
	{kind: "document.write", re: regexp.MustCompile(`\bdocument\.write(?:ln)?\s*\(`)},
	{kind: "dangerouslySetInnerHTML", re: regexp.MustCompile(`\bdangerouslySetInnerHTML\s*[:=]`)},
	{kind: "document.domain", re: regexp.MustCompile(`\bdocument\.domain\s*=`)},
	{kind: "window.name", re: regexp.MustCompile(`\bwindow\.name\b`)},
	{kind: "location-sink", re: regexp.MustCompile(`(?:window\.|document\.)?location\.(?:href|assign|replace)\s*[=(]`)},
	{kind: "window.open", re: regexp.MustCompile(`\bwindow\.open\s*\(`)},

	// Cross-origin postMessage receivers & wildcard senders (high-payout DOM-XSS / token theft)
	{kind: "postMessage-wildcard", re: regexp.MustCompile(`\bpostMessage\s*\([^)]{0,200}?["']\*["']\s*[,)]`)},
	{kind: "postMessage-listener", re: regexp.MustCompile(`(?:addEventListener\s*\(\s*["']message["']|\.onmessage\s*=)`)},

	// Modern API mining leads (GraphQL operations, gRPC/Connect services, WebSockets, tRPC, Cloud storage buckets, client auth gates)
	{kind: "graphql-operation", re: regexp.MustCompile(`\b(?:mutation|query|subscription)\s+([A-Z][A-Za-z0-9_]{2,64})\s*[({]`), capture: true},
	{kind: "grpc-service", re: regexp.MustCompile(`\btypeName\s*:\s*["']([a-zA-Z0-9_.-]{4,100})["']`), capture: true},
	{kind: "websocket-endpoint", re: regexp.MustCompile(`new\s+WebSocket\s*\(\s*["'\x60]([^"'\x60\n]{4,160})["'\x60]`), capture: true},
	{kind: "trpc-procedure", re: regexp.MustCompile(`\btrpc\.([A-Za-z0-9_.]+\.(?:useQuery|useMutation|query|mutate))\b`), capture: true},
	{kind: "cloud-storage", re: regexp.MustCompile(`(?:https?://[a-zA-Z0-9.-]+\.(?:s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|blob\.core\.windows\.net|firebaseio\.com|r2\.dev|supabase\.co|digitaloceanspaces\.com)|https?://storage\.googleapis\.com/[A-Za-z0-9._-]+|s3://[a-z0-9][a-z0-9.-]{2,62})`), capture: true},
	{kind: "client-auth-gate", re: regexp.MustCompile(`\b(?:isAdmin|isSuperAdmin|isStaff|isInternal|hasAdminRole|enableAdmin|canImpersonate|bypassAuth)\b`), capture: true},
	{kind: "env-public-config", re: regexp.MustCompile(`\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]{3,60}\b`), capture: true},
}

type scanOutput struct {
	secrets  []map[string]any
	sinks    []map[string]any
	warnings []string
	degraded bool
}

func scanSecretsAndSinks(body []byte, sourceFile string) scanOutput {
	lines := newLineIndex(body) // TR-15: one precompute for all findings
	var out scanOutput
	var covered [][2]int
	overlaps := func(start, end int) bool {
		for _, span := range covered {
			if start < span[1] && end > span[0] {
				return true
			}
		}
		return false
	}
	seenSecrets := map[string]bool{}
	secretCapped := false
	for _, pattern := range secretPatterns {
		for _, location := range pattern.re.FindAllSubmatchIndex(body, -1) {
			valueStart, valueEnd := location[0], location[1]
			if len(location) >= 4 && location[2] >= 0 {
				valueStart, valueEnd = location[2], location[3]
			}
			if overlaps(valueStart, valueEnd) {
				continue
			}
			value := string(body[valueStart:valueEnd])
			fingerprint := secretFingerprint(pattern.kind, value)
			if seenSecrets[fingerprint] {
				continue
			}
			covered = append(covered, [2]int{valueStart, valueEnd})
			seenSecrets[fingerprint] = true
			if len(out.secrets) >= maxSecretFindings {
				if !secretCapped {
					secretCapped = true
					out.warnings = append(out.warnings, "Secret findings were capped at the analysis limit, so later matches were not recorded.")
					out.degraded = true
				}
				continue
			}
			entry := map[string]any{
				"kind":        pattern.kind,
				"source":      sourceFile,
				"file":        sourceFile,
				"line":        lines.lineAt(valueStart),
				"fingerprint": fingerprint,
				"length":      valueEnd - valueStart,
			}
			if pattern.kind == "jwt" {
				for k, v := range jwtClaimMetadata(value) {
					entry[k] = v
				}
			}
			out.secrets = append(out.secrets, entry)
		}
	}
	// Credential-shaped query/fragment values are redacted from candidate URLs
	// during extraction; record them as safe secret findings too, otherwise the
	// worker sees a redacted endpoint with no lead explaining why it matters.
	for _, location := range urlQuerySecretPattern.FindAllSubmatchIndex(body, -1) {
		if len(location) < 8 || location[6] < 0 || location[7] <= location[6] {
			continue
		}
		valueStart, valueEnd := location[6], location[7]
		if overlaps(valueStart, valueEnd) {
			continue
		}
		value := string(body[valueStart:valueEnd])
		lowerValue := strings.ToLower(value)
		param := strings.ToLower(string(body[location[4]:location[5]]))
		if param == "" || (!sensitiveParamName(param) && !valueLooksSecret(value)) {
			continue
		}
		if len(value) < 6 || strings.HasPrefix(value, "{") || strings.HasPrefix(value, "$") ||
			strings.ContainsAny(value, "<>") || lowerValue == "undefined" || lowerValue == "null" ||
			lowerValue == "true" || lowerValue == "false" || lowerValue == "[redacted]" {
			continue
		}
		fingerprint := secretFingerprint("url_query_secret", value)
		if seenSecrets[fingerprint] {
			continue
		}
		covered = append(covered, [2]int{valueStart, valueEnd})
		seenSecrets[fingerprint] = true
		if len(out.secrets) >= maxSecretFindings {
			if !secretCapped {
				secretCapped = true
				out.warnings = append(out.warnings, "Secret findings were capped at the analysis limit, so later matches were not recorded.")
				out.degraded = true
			}
			continue
		}
		out.secrets = append(out.secrets, map[string]any{
			"kind":        "url_query_secret",
			"source":      sourceFile,
			"file":        sourceFile,
			"line":        lines.lineAt(valueStart),
			"param":       param,
			"fingerprint": fingerprint,
			"length":      valueEnd - valueStart,
		})
	}
	seenSinks := map[string]bool{}
	sinkCapped := false
	for _, pattern := range sinkPatterns {
		for _, location := range pattern.re.FindAllSubmatchIndex(body, -1) {
			snippet := string(body[location[0]:location[1]])
			label := ""
			keyMaterial := snippet
			if pattern.capture {
				rawLabel := ""
				if len(location) >= 4 && location[2] >= 0 {
					rawLabel = strings.TrimSpace(string(body[location[2]:location[3]]))
				} else {
					rawLabel = strings.TrimSpace(snippet)
				}
				// Labels are public output: a captured WebSocket/cloud-storage
				// URL can carry a token in its query string, userinfo or
				// fragment. Redact before truncation so a secret is never cut
				// into a shape the token patterns no longer recognise.
				redactedLabel, _ := redactCandidateURL(rawLabel)
				redactedLabel, _ = RedactText(redactedLabel)
				label = redactedLabel
				if len(label) > 120 {
					label = label[:120]
				}
				keyMaterial = rawLabel
			}
			fingerprint := secretFingerprint(pattern.kind, keyMaterial)
			if seenSinks[fingerprint] {
				continue
			}
			seenSinks[fingerprint] = true
			if len(out.sinks) >= maxSinks {
				if !sinkCapped {
					sinkCapped = true
					out.warnings = append(out.warnings, "Sink citations were capped at the analysis limit, so later matches were not recorded.")
					out.degraded = true
				}
				continue
			}
			entry := map[string]any{
				"kind":        pattern.kind,
				"file":        sourceFile,
				"line":        lines.lineAt(location[0]),
				"fingerprint": fingerprint,
			}
			if label != "" {
				entry["label"] = label
			}
			out.sinks = append(out.sinks, entry)
		}
	}
	return out
}

// lineIndex precomputes the byte offset of every line start so each lookup
// is a binary search instead of an O(n) rescan (TR-15): a 16MiB bundle with
// thousands of findings previously paid a full-body scan per finding.
type lineIndex []int

func newLineIndex(body []byte) lineIndex {
	ix := lineIndex{0}
	for i, c := range body {
		if c == '\n' {
			ix = append(ix, i+1)
		}
	}
	return ix
}

// lineAt returns the 1-based line holding the given byte offset.
func (ix lineIndex) lineAt(offset int) int {
	if offset < 0 {
		offset = 0
	}
	// First line start > offset; the line number is its index.
	idx := sort.Search(len(ix), func(i int) bool { return ix[i] > offset })
	if idx == 0 {
		return 1
	}
	return idx
}

// lineForOffset returns the 1-based line holding the given byte offset.
// Kept for one-off callers; hot paths precompute a lineIndex instead.
func lineForOffset(body []byte, offset int) int {
	line := 1
	for i := 0; i < offset && i < len(body); i++ {
		if body[i] == '\n' {
			line++
		}
	}
	return line
}

// secretFingerprint digests the kind together with the value so identical
// values collapse and different kinds stay distinct, all without ever
// exposing the value itself.
func secretFingerprint(kind, value string) string {
	sum := sha256.Sum256([]byte(kind + ":" + value))
	return hex.EncodeToString(sum[:])[:16]
}
