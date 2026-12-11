package jsanalysis

import (
	"regexp"
	"strings"
)

// DataflowLead captures a high-signal structural security finding mined from
// beautified JavaScript: postMessage origin-check flaws, intra-file DOM
// source->sink flows, CSPT (client-side path traversal), redirect allowlist
// logic, prototype pollution gadgets, client-side auth/role/feature gates,
// crypto/signing routines, and custom auth headers.
type DataflowLead struct {
	Kind       string `json:"kind"`
	Severity   string `json:"severity"` // high | medium | low | info
	Label      string `json:"label"`
	SourceFile string `json:"source_file"`
	Line       int    `json:"line"`
	Detail     string `json:"detail"`
	Snippet    string `json:"snippet,omitempty"`
}

const maxDataflowLeads = 150

var (
	// Message event listeners (we inspect the handler body for origin checks).
	msgListenerPattern = regexp.MustCompile(`(?:addEventListener\s*\(\s*["']message["']\s*,|\.onmessage\s*=)`)
	weakOriginPattern  = regexp.MustCompile(`\.origin\s*\.\s*(?:includes|indexOf|startsWith|endsWith|search|match)\s*\(|\.test\s*\([^)]{0,80}\.origin\b`)
	strictOriginCheck  = regexp.MustCompile(`\.origin\s*(?:===|!==|==|!=)\s*`)

	// Tainted DOM source assignments: `const x = new URLSearchParams(location.search).get("next")` etc.
	taintedVarAssignPattern = regexp.MustCompile(`(?:const|let|var)\s+([A-Za-z_$][\w$]{0,40})\s*=\s*([^\n;]{1,220})`)
	domSourceExprPattern    = regexp.MustCompile(`(?:location\.(?:search|hash|href|pathname)|URLSearchParams|searchParams\.get|document\.referrer|window\.name|event\.data|\.data\b|localStorage\.getItem|sessionStorage\.getItem|document\.cookie)`)

	// Sinks where a tainted variable flowing in is high-signal.
	domXSSSinkLinePattern   = regexp.MustCompile(`\.(?:innerHTML|outerHTML)\s*=|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|\beval\s*\(|new\s+Function\s*\(|dangerouslySetInnerHTML`)
	redirectSinkLinePattern = regexp.MustCompile(`(?:window\.|document\.)?location(?:\.(?:href|assign|replace))?\s*[=(]|window\.open\s*\(`)
	csptFetchLinePattern    = regexp.MustCompile(`(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|\.open)\s*\(\s*(?:\x60[^` + "`" + `\n]*\$\{[^}]+\}[^` + "`" + `\n]*\x60|["'][^"'\n]*\/[^"'\n]*["']\s*\+)`)

	// Client-side redirect allowlist / return-path validator patterns.
	redirectAllowlistPattern = regexp.MustCompile(`(?i)\b(?:allowed[_A-Za-z]*(?:Return|Redirect|Next|Origin|Host|Path|Url)s?|safeRedirect|validateRedirect|isAllowedReturn|returnTo|return_to|nextUrl|redirect_uri)\b`)

	// Client-side auth / role / permission / feature-flag predicates.
	clientAuthLogicPattern = regexp.MustCompile(`(?i)\b(?:isAdmin|isSuperAdmin|isStaff|isInternal|isTrade|isOwner|hasRole|hasPermission|canImpersonate|canApprove|canRefund|featureFlags?|enableAdmin|bypassAuth|debugMode)\b|\.(?:role|roles|tier|plan|accountType|userType)\s*(?:===|!==|==|!=|\.includes\()`)

	// Prototype pollution gadgets.
	protoPollutionPattern = regexp.MustCompile(`(?:__proto__|constructor\s*\[\s*["']prototype["']\s*\]|prototype\s*\]\s*=|\$\.extend\s*\(\s*true\s*,|\b(?:deepMerge|mergeDeep|deparam|qs\.parse)\s*\()`)

	// Client-side crypto / request signing / token derivation.
	clientCryptoPattern = regexp.MustCompile(`(?:crypto\.subtle\.(?:sign|verify|encrypt|decrypt|digest|importKey|deriveKey)|CryptoJS\.(?:Hmac|AES|SHA|MD5)|createHmac\s*\(|X-Signature|X-Request-Signature|X-HMAC)`)

	// Custom auth / internal HTTP headers in JS bundles.
	customHeaderPattern = regexp.MustCompile(`["'](X-(?:API-Key|Auth-Token|Admin-[A-Za-z-]+|Internal-[A-Za-z-]+|Tenant-ID|Org-ID|User-ID|Role|Impersonate[A-Za-z-]*|Signature|CSRF-Token|Forwarded-[A-Za-z-]+|Debug[A-Za-z-]*|Bypass[A-Za-z-]*))["']`)

	// SPA route declarations (React Router / Vue Router / Next.js).
	spaRoutePattern = regexp.MustCompile(`\bpath\s*:\s*["'](/[A-Za-z0-9_/:.*-]{2,120})["']`)

	// OAuth / OIDC / Auth0 / Cognito / Firebase client config leads.
	authConfigPattern = regexp.MustCompile(`(?i)\b(?:client_id|redirect_uri|audience|authority|userPoolId|identityPoolId|cognito|auth0\.com|firebaseConfig|databaseURL|storageBucket|supabaseUrl)\b\s*[:=]\s*["']([^"'\n]{4,160})["']`)

	// High-signal developer comments revealing hidden behavior or shortcuts.
	interestingCommentPattern = regexp.MustCompile(`(?i)//[^\n]{0,180}\b(?:TODO|FIXME|HACK|XXX|backdoor|bypass|temporary|remove before prod|internal only|admin only|secret|debug|hardcoded)\b[^\n]{0,140}`)
)

// analyzeDataflows runs structural & intra-file dataflow analysis on beautified
// JavaScript source so line numbers and context snippets are accurate and readable.
func analyzeDataflows(beautified []byte, sourceFile string) []DataflowLead {
	if len(beautified) == 0 {
		return nil
	}
	text := string(beautified)
	lines := strings.Split(text, "\n")
	lineIx := newLineIndex(beautified) // TR-15

	var out []DataflowLead
	seen := map[string]bool{}
	add := func(lead DataflowLead) {
		if len(out) >= maxDataflowLeads {
			return
		}
		lead.Snippet, _ = RedactText(strings.TrimSpace(lead.Snippet))
		if len(lead.Snippet) > 220 {
			lead.Snippet = lead.Snippet[:220] + "..."
		}
		key := lead.Kind + "|" + lead.Label + "|" + itoaLine(lead.Line)
		if seen[key] {
			return
		}
		seen[key] = true
		lead.SourceFile = sourceFile
		out = append(out, lead)
	}

	// 1. postMessage listener origin-check analysis (inspect balanced handler body).
	for _, loc := range msgListenerPattern.FindAllIndex(beautified, 30) {
		line := lineIx.lineAt(loc[0])
		windowEnd := min(len(beautified), loc[1]+2500)
		// Try to narrow to the actual handler block `{ ... }`.
		braceOffset := strings.IndexByte(string(beautified[loc[1]:windowEnd]), '{')
		handlerBody := string(beautified[loc[1]:windowEnd])
		if braceOffset >= 0 {
			openIdx := loc[1] + braceOffset
			if closeIdx := matchBalancedBrace(beautified, openIdx); closeIdx > openIdx && closeIdx-openIdx <= 12000 {
				handlerBody = string(beautified[openIdx : closeIdx+1])
			}
		}
		snippet := lineSnippet(lines, line)
		hasOriginWord := strings.Contains(handlerBody, ".origin")
		switch {
		case !hasOriginWord:
			add(DataflowLead{
				Kind:     "postmessage_no_origin_check",
				Severity: "high",
				Label:    "message listener without event.origin check",
				Line:     line,
				Detail:   "postMessage handler does not reference .origin; verify whether untrusted cross-origin messages reach sensitive actions or DOM sinks.",
				Snippet:  snippet,
			})
		case weakOriginPattern.MatchString(handlerBody):
			add(DataflowLead{
				Kind:     "postmessage_weak_origin_check",
				Severity: "high",
				Label:    "message listener with weak .origin check",
				Line:     line,
				Detail:   "postMessage handler checks .origin via includes/indexOf/startsWith/endsWith/regex rather than strict equality against an explicit allowlist.",
				Snippet:  snippet,
			})
		case strictOriginCheck.MatchString(handlerBody):
			add(DataflowLead{
				Kind:     "postmessage_strict_listener",
				Severity: "info",
				Label:    "message listener with origin comparison",
				Line:     line,
				Detail:   "postMessage listener compares .origin; inspect allowed origin set and message actions for logic flaws.",
				Snippet:  snippet,
			})
		}
	}

	// 2. Intra-file tainted source -> sink pass (line-by-line over beautified code).
	taintedVars := map[string]struct {
		source string
		line   int
	}{}
	for idx, rawLine := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		// Track variable assignments initialized from DOM sources.
		if m := taintedVarAssignPattern.FindStringSubmatch(trimmed); m != nil {
			varName, rhs := m[1], m[2]
			if len(varName) >= 2 && domSourceExprPattern.MatchString(rhs) {
				taintedVars[varName] = struct {
					source string
					line   int
				}{source: domSourceExprPattern.FindString(rhs), line: lineNum}
			}
		}

		// Check DOM XSS sinks receiving either direct source or tracked tainted var.
		if domXSSSinkLinePattern.MatchString(trimmed) {
			if src := matchTaintedRef(trimmed, taintedVars); src != "" {
				add(DataflowLead{
					Kind:     "dom_xss_dataflow",
					Severity: "high",
					Label:    "DOM source -> XSS sink (" + src + ")",
					Line:     lineNum,
					Detail:   "User-controlled DOM source (" + src + ") reaches HTML/code execution sink; inspect sanitization/encoding.",
					Snippet:  trimmed,
				})
			}
		}

		// Check redirect sinks receiving tainted var or direct DOM source.
		if redirectSinkLinePattern.MatchString(trimmed) {
			if src := matchTaintedRef(trimmed, taintedVars); src != "" {
				add(DataflowLead{
					Kind:     "open_redirect_dataflow",
					Severity: "medium",
					Label:    "DOM source -> navigation sink (" + src + ")",
					Line:     lineNum,
					Detail:   "User-controlled value (" + src + ") flows into location/window.open navigation; check protocol (javascript:) and host/path validation.",
					Snippet:  trimmed,
				})
			}
		}

		// Check CSPT (Client-Side Path Traversal): unencoded dynamic segment in fetch/axios path.
		if csptFetchLinePattern.MatchString(trimmed) && !strings.Contains(trimmed, "encodeURIComponent") {
			if src := matchTaintedRef(trimmed, taintedVars); src != "" {
				add(DataflowLead{
					Kind:     "cspt_dataflow",
					Severity: "high",
					Label:    "CSPT candidate (" + src + " -> fetch path)",
					Line:     lineNum,
					Detail:   "User-controlled input (" + src + ") interpolated into client-side API request path without encodeURIComponent; test ../ path traversal.",
					Snippet:  trimmed,
				})
			}
		}

		// Redirect allowlist / return-path validator logic.
		if redirectAllowlistPattern.MatchString(trimmed) {
			add(DataflowLead{
				Kind:     "redirect_validator_logic",
				Severity: "medium",
				Label:    redirectAllowlistPattern.FindString(trimmed),
				Line:     lineNum,
				Detail:   "Client-side redirect/return-path validator or allowlist detected; inspect boundary/prefix/protocol checks.",
				Snippet:  trimmed,
			})
		}

		// Client-side auth / role / feature gates.
		if clientAuthLogicPattern.MatchString(trimmed) {
			add(DataflowLead{
				Kind:     "client_auth_gate",
				Severity: "medium",
				Label:    clientAuthLogicPattern.FindString(trimmed),
				Line:     lineNum,
				Detail:   "Client-side role/permission/feature check; verify whether corresponding backend API enforces the same authorization.",
				Snippet:  trimmed,
			})
		}

		// Prototype pollution gadgets.
		if protoPollutionPattern.MatchString(trimmed) {
			add(DataflowLead{
				Kind:     "prototype_pollution_gadget",
				Severity: "medium",
				Label:    protoPollutionPattern.FindString(trimmed),
				Line:     lineNum,
				Detail:   "Potential prototype-pollution merge/key-assignment pattern detected.",
				Snippet:  trimmed,
			})
		}

		// Client-side crypto / request signing.
		if clientCryptoPattern.MatchString(trimmed) {
			add(DataflowLead{
				Kind:     "client_crypto_signing",
				Severity: "medium",
				Label:    clientCryptoPattern.FindString(trimmed),
				Line:     lineNum,
				Detail:   "Client-side cryptographic or request-signing routine; inspect key derivation, canonicalization, and nonce handling.",
				Snippet:  trimmed,
			})
		}

		// Custom auth/internal HTTP headers.
		for _, hm := range customHeaderPattern.FindAllStringSubmatch(trimmed, 4) {
			add(DataflowLead{
				Kind:     "custom_http_header",
				Severity: "low",
				Label:    hm[1],
				Line:     lineNum,
				Detail:   "Custom/privileged HTTP header referenced in client JS.",
				Snippet:  trimmed,
			})
		}

		// SPA client-side routes (especially admin/internal/settings/trade/billing routes).
		for _, rm := range spaRoutePattern.FindAllStringSubmatch(trimmed, 4) {
			route := rm[1]
			sev := "info"
			lower := strings.ToLower(route)
			if strings.Contains(lower, "admin") || strings.Contains(lower, "internal") ||
				strings.Contains(lower, "debug") || strings.Contains(lower, "billing") ||
				strings.Contains(lower, "settlement") || strings.Contains(lower, "impersonat") ||
				strings.Contains(lower, "staff") || strings.Contains(lower, "trade") {
				sev = "medium"
			}
			add(DataflowLead{
				Kind:     "spa_route",
				Severity: sev,
				Label:    route,
				Line:     lineNum,
				Detail:   "SPA client-side router path extracted from JS.",
				Snippet:  trimmed,
			})
		}

		// Auth/OIDC/Cloud client configuration.
		if cm := authConfigPattern.FindStringSubmatch(trimmed); cm != nil {
			add(DataflowLead{
				Kind:     "auth_client_config",
				Severity: "low",
				Label:    cm[0],
				Line:     lineNum,
				Detail:   "Identity provider / cloud client configuration reference.",
				Snippet:  trimmed,
			})
		}

		// High-signal developer comments.
		if cm := interestingCommentPattern.FindString(trimmed); cm != "" {
			add(DataflowLead{
				Kind:     "developer_comment",
				Severity: "low",
				Label:    "revealing comment",
				Line:     lineNum,
				Detail:   "Developer comment referencing internal/bypass/TODO/debug behavior.",
				Snippet:  cm,
			})
		}
	}

	return out
}

func matchTaintedRef(line string, tainted map[string]struct {
	source string
	line   int
}) string {
	if domSourceExprPattern.MatchString(line) {
		return domSourceExprPattern.FindString(line)
	}
	for name, info := range tainted {
		if containsIdentifier(line, name) {
			return name + " <- " + info.source
		}
	}
	return ""
}

func containsIdentifier(line, ident string) bool {
	if ident == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(line[start:], ident)
		if idx < 0 {
			return false
		}
		abs := start + idx
		beforeOK := abs == 0 || !isIdentifierByte(line[abs-1])
		afterPos := abs + len(ident)
		afterOK := afterPos == len(line) || !isIdentifierByte(line[afterPos])
		if beforeOK && afterOK {
			return true
		}
		start = abs + len(ident)
	}
}

func lineSnippet(lines []string, line int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	return strings.TrimSpace(lines[line-1])
}
