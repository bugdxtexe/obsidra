package db

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Intent classing.
//
// The frontier orders intents by expected value = payout x likelihood / cost, and the class
// supplies those priors. Measured on this install's database before this file existed: 579
// stored intents, ZERO with a vuln_class. The planner tool documents the field and the model
// still omitted it every time, so every direction fell through to the same default prior and
// the EV ordering was effectively inert - priority was the only thing ordering the frontier.
//
// Two things fix that, and they belong together:
//
//  1. a class is filled in at write time when the planner omits it, derived from the
//     intent's own one-sentence description, with vuln_class_source recording whether it
//     came from the planner or from the classifier (so the estimate stays auditable);
//  2. the compliance is MEASURED (IntentClassCompliance) so "the model usually forgets" is a
//     number on a settings page instead of an assumption.

// intentClassAliases maps the spellings that reach us onto the canonical class names the
// priors are keyed by. Findings in the same database use OWASP-style names
// (information-disclosure, broken-authentication), so both vocabularies have to resolve.
var intentClassAliases = map[string]string{
	"info-disclosure": "info-disclosure", "information-disclosure": "info-disclosure",
	"information disclosure": "info-disclosure", "info disclosure": "info-disclosure",
	"info leak": "info-disclosure", "infoleak": "info-disclosure",
	"auth": "auth-bypass", "authentication": "auth-bypass", "authbypass": "auth-bypass",
	"authentication-bypass": "auth-bypass", "broken-authentication": "auth-bypass",
	"authorization": "auth-bypass", "broken-access-control": "auth-bypass",
	"broken-function-level-authorization": "auth-bypass", "excessive-agency": "auth-bypass",
	"business logic": "business-logic", "businesslogic": "business-logic",
	"graphql-api": "graphql",
	"jwt":         "jwt-weakness", "jwt-attack": "jwt-weakness", "jwt weakness": "jwt-weakness",
	"race": "race-condition", "race condition": "race-condition", "toctou": "race-condition",
	"traversal": "path-traversal", "path traversal": "path-traversal",
	"directory-traversal": "path-traversal", "lfi": "path-traversal",
	"subdomain takeover": "subdomain-takeover", "takeover": "subdomain-takeover",
	"xss": "xss", "cross-site scripting": "xss",
	"sql injection": "sqli", "sql-injection": "sqli", "sqli": "sqli",
	"server-side request forgery": "ssrf", "server side request forgery": "ssrf",
	"open redirect": "open-redirect", "openredirect": "open-redirect",
	"csrf": "csrf", "cross-site request forgery": "csrf",
	"command injection": "command-injection", "cmd-injection": "command-injection", "rce": "command-injection",
	"remote code execution": "command-injection", "os command injection": "command-injection",
	"ssti": "ssti", "template injection": "ssti", "server-side template injection": "ssti",
	"request smuggling": "request-smuggling", "http smuggling": "request-smuggling", "desync": "request-smuggling",
	"http request smuggling": "request-smuggling", "http desync": "request-smuggling",
	"account takeover": "account-takeover", "ato": "account-takeover",
	"privilege escalation": "privilege-escalation", "privesc": "privilege-escalation", "role escalation": "privilege-escalation",
	"file upload": "file-upload", "unrestricted upload": "file-upload", "upload bypass": "file-upload",
	"mass assignment": "mass-assignment", "mass-assignment": "mass-assignment", "autobinding": "mass-assignment", "over-posting": "mass-assignment",
	"oauth": "oauth-oidc", "oidc": "oauth-oidc", "sso": "oauth-oidc", "oauth misconfiguration": "oauth-oidc",
	"insecure deserialization": "deserialization", "deserialization": "deserialization", "java deserialization": "deserialization",
	"xxe": "xxe", "xml external entity": "xxe",
	"nosql": "nosql", "nosql injection": "nosql", "nosqli": "nosql", "mongodb injection": "nosql",
	"prototype pollution": "prototype-pollution", "prototype-pollution": "prototype-pollution",
	"cache poisoning": "cache-poisoning", "web cache poisoning": "cache-poisoning", "cache deception": "cache-poisoning", "web cache deception": "cache-poisoning",
	"secret exposure": "secret-exposure", "exposed secret": "secret-exposure", "exposed key": "secret-exposure", "api key leak": "secret-exposure", "credential leak": "secret-exposure", "hardcoded secret": "secret-exposure",
	"cors": "cors", "cors misconfiguration": "cors", "cross-origin": "cors",
	"host header injection": "host-header-injection", "host header attack": "host-header-injection",
	"user enumeration": "user-enumeration", "username enumeration": "user-enumeration", "email enumeration": "user-enumeration", "account enumeration": "user-enumeration",
	"captcha bypass": "captcha-bypass", "captcha-bypass": "captcha-bypass", "anti-automation": "insufficient-anti-automation", "rate limiting": "insufficient-anti-automation", "rate-limiting": "insufficient-anti-automation",
	"bfla": "bfla", "bola": "idor",
	"payment bypass": "payment-bypass", "billing bypass": "payment-bypass", "quota bypass": "payment-bypass", "entitlement bypass": "payment-bypass", "pricing bypass": "payment-bypass", "paywall bypass": "payment-bypass",
	"tenant isolation": "tenant-isolation", "cross-tenant": "tenant-isolation", "multi-tenant": "tenant-isolation",
	"saml": "saml", "saml bypass": "saml", "xml signature": "saml",
	"scim": "scim", "scim provisioning": "scim",
	"websocket": "websocket", "websockets": "websocket", "cswsh": "websocket",
	"grpc": "grpc", "protobuf": "grpc",
	"prompt injection": "prompt-injection", "indirect prompt injection": "prompt-injection", "llm": "prompt-injection", "ai agent": "prompt-injection", "llm tool abuse": "prompt-injection",
	"postmessage": "postmessage", "post-message": "postmessage",
	"webhook": "webhook-bypass", "webhook bypass": "webhook-bypass", "webhook spoofing": "webhook-bypass",
	"deep link": "mobile-deeplink", "deeplink": "mobile-deeplink", "mobile deeplink": "mobile-deeplink", "intent redirection": "mobile-deeplink",
	"crypto": "cryptographic-weakness", "cryptography": "cryptographic-weakness", "weak crypto": "cryptographic-weakness",
	"ci/cd": "ci-cd", "cicd": "ci-cd", "supply chain": "ci-cd",
}

// NormalizeIntentClass maps a planner-supplied class onto its canonical name. An unknown
// class is returned lowercased and squeezed (so "Broken Auth " and "broken auth" agree) and
// still scores on the default prior, with the basis saying no prior exists.
func NormalizeIntentClass(raw string) string {
	c := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(raw)), " "))
	if c == "" {
		return ""
	}
	if canon, ok := intentClassAliases[c]; ok {
		return canon
	}
	// The same class arrives both spaced and dashed; try the dashed spelling before falling
	// back to it, so "broken access control" and "broken-access-control" agree.
	dashed := strings.ReplaceAll(c, " ", "-")
	if canon, ok := intentClassAliases[dashed]; ok {
		return canon
	}
	return dashed
}

// intentClassSignals are the phrasings that name a class in an intent description. Ordered
// most specific first: "ssrf via the pdf renderer" is ssrf, not generic recon.
var intentClassSignals = []struct {
	class   string
	signals []string
}{
	{"subdomain-takeover", []string{"subdomain takeover", "dangling cname", "unclaimed bucket", "takeover the subdomain"}},
	{"path-traversal", []string{"path traversal", "directory traversal", "traversal", "lfi", "file inclusion", "../"}},
	{"sqli", []string{"sql injection", "sql-injection", "sqli", "union select", "boolean-based", "time-based", "error-based"}},
	{"ssrf", []string{"ssrf", "server-side request", "server side request", "internal metadata", "169.254.169.254", "internal service reachable", "fetch an arbitrary"}},
	{"graphql", []string{"graphql", "introspection query"}},
	{"jwt-weakness", []string{"jwt", "json web token", "alg=none", "signing key"}},
	{"race-condition", []string{"race condition", "race-condition", "toctou", "double spend", "concurrent requests"}},
	{"csrf", []string{"csrf", "cross-site request forgery", "cross site request forgery"}},
	{"open-redirect", []string{"open redirect", "open-redirect", "redirect_uri", "return url", "returnurl"}},
	{"idor", []string{"idor", "bola", "broken object level", "object id", "id swap", "another user", "another tenant", "insecure direct object", "sequential id", "replace the id"}},
	{"auth-bypass", []string{"auth bypass", "authentication bypass", "auth-bypass", "login bypass", "authorization bypass", "privilege escalation", "access control", "broken authentication", "session fixation", "missing authorization"}},
	{"business-logic", []string{"business logic", "business-logic", "price manipulation", "price", "refund", "coupon", "discount", "checkout", "payment logic", "subscription"}},
	{"xss", []string{"xss", "cross-site scripting", "cross site scripting", "script injection"}},
	{"command-injection", []string{"command injection", "cmd injection", "rce", "remote code execution", "os command", "shell injection"}},
	{"ssti", []string{"ssti", "template injection"}},
	{"request-smuggling", []string{"request smuggling", "http smuggling", "desync", "cl.te", "te.cl"}},
	{"account-takeover", []string{"account takeover", "ato", "takeover the account", "reset another user"}},
	{"privilege-escalation", []string{"privilege escalation", "privesc", "role escalation", "become admin", "escalate to admin"}},
	{"file-upload", []string{"file upload", "upload a webshell", "unrestricted upload", "upload bypass", "malicious file"}},
	{"mass-assignment", []string{"mass assignment", "mass-assignment", "autobinding", "over-posting", "extra fields in the body"}},
	{"oauth-oidc", []string{"oauth", "oidc", "sso flow", "redirect_uri", "id_token"}},
	{"deserialization", []string{"deserialization", "deserialize", "pickle", "java object"}},
	{"xxe", []string{"xxe", "xml external entity", "doctype"}},
	{"nosql", []string{"nosql", "mongodb", "$gt", "$ne", "couchdb"}},
	{"prototype-pollution", []string{"prototype pollution", "__proto__", "constructor.prototype"}},
	{"cache-poisoning", []string{"cache poisoning", "cache deception", "web cache", "cached response"}},
	{"secret-exposure", []string{"api key", "secret key", "hardcoded", "private key", "aws_secret", "exposed credential", "token in js"}},
	{"cors", []string{"cors", "access-control-allow-origin", "cross-origin"}},
	{"info-disclosure", []string{"information disclosure", "info disclosure", "info-disclosure", "expose", "exposed", "leak", "debug endpoint", "stack trace", ".git", "backup file", "directory listing", "sensitive data"}},
}

// IntentClassFromSummary derives a class from an intent's description. It returns "" when
// nothing matches, and callers must treat that as "unknown", never as "other": inventing a
// class would put a made-up prior on the frontier.
func IntentClassFromSummary(summary string) string {
	text := " " + strings.ToLower(strings.Join(strings.Fields(summary), " ")) + " "
	if text == "  " {
		return ""
	}
	for _, s := range intentClassSignals {
		for _, sig := range s.signals {
			if signalMatches(text, sig) {
				return s.class
			}
		}
	}
	return ""
}

// signalMatches reports whether sig occurs in text as its own token. A signal that starts or
// ends with an ASCII letter or digit must not be glued to another letter or digit there:
// "rce" matches "RCE via the upload" but not "source", and "ato" matches "ATO via reset" but
// not "operator". Signals bordered by punctuation ("$gt", "../", "__proto__") keep plain
// substring matching on that side.
func signalMatches(text, sig string) bool {
	for from := 0; from < len(text); {
		i := strings.Index(text[from:], sig)
		if i < 0 {
			return false
		}
		i += from
		ok := true
		if isASCIIAlnum(sig[0]) && i > 0 && isASCIIAlnum(text[i-1]) {
			ok = false
		}
		end := i + len(sig)
		if isASCIIAlnum(sig[len(sig)-1]) && end < len(text) && isASCIIAlnum(text[end]) {
			ok = false
		}
		if ok {
			return true
		}
		from = i + 1
	}
	return false
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// IntentEscalationFromSummary recovers the escalation fields from an intent summary
// when the planner wrote them as prose instead of the structured add_intent fields.
// Measured live: one escalation intent carried "escalation_finding_id: 913" only in
// the summary, so the worker's escalation guidance (which keys off the payload field)
// never triggered. The recovery is recorded with a source marker for auditability.
func IntentEscalationFromSummary(summary string) (findingID int64, hypothesis string) {
	flat := strings.Join(strings.Fields(summary), " ")
	if flat == "" {
		return 0, ""
	}
	idRe := regexp.MustCompile(`(?i)escalation_finding_id\s*[:=]?\s*(\d+)`)
	hypRe := regexp.MustCompile(`(?is)escalation_hypothesis\s*[:=]\s*(.+?)(?:\s*(?:expected_impact|parent_ids|vuln_class)\s*[:=]|$)`)
	if m := idRe.FindStringSubmatch(flat); m != nil {
		if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			findingID = n
		}
	}
	if m := hypRe.FindStringSubmatch(flat); m != nil {
		hypothesis = strings.TrimSpace(m[1])
		if len(hypothesis) > 4000 {
			hypothesis = hypothesis[:4000]
		}
	}
	return findingID, hypothesis
}

// IntentClassOf resolves the class stored on an intent payload: the planner's own value when
// present, otherwise the classifier's reading of the summary. The source string returned is
// "planner", "stored-derived", "derived" or "" for none.
func IntentClassOf(payload map[string]any, summary string) (class, source string) {
	if s, ok := payload["vuln_class"].(string); ok && strings.TrimSpace(s) != "" {
		src, _ := payload["vuln_class_source"].(string)
		if src == "" {
			src = "planner"
		}
		return NormalizeIntentClass(s), src
	}
	if c := IntentClassFromSummary(summary); c != "" {
		return c, "derived"
	}
	return "", ""
}

// IntentClassCompliance is the measured answer to "does the planner name the class?".
type IntentClassCompliance struct {
	Intents int `json:"intents"`
	// Explicit counts intents whose class came from the planner.
	Explicit int `json:"explicit"`
	// Derived counts intents classified from their description at write time.
	Derived int `json:"derived"`
	// Unknown counts intents still without a class.
	Unknown int `json:"unknown"`
	// KnownPrior counts intents whose class has an EV prior (explicit or derived).
	KnownPrior int `json:"known_prior"`
	// ExplicitPct is the planner's compliance rate, the number the guidance is judged by.
	ExplicitPct float64 `json:"explicit_pct"`
}

// IntentClassCompliance measures class coverage over every stored intent of every task. It
// classifies rows written before the classifier existed the same way a new write would, so
// the number reflects the current logic rather than only post-fix data.
func (d *DB) IntentClassCompliance(ctx context.Context) (IntentClassCompliance, error) {
	var out IntentClassCompliance
	rows, err := d.QueryContext(ctx, `SELECT payload FROM exploration_nodes WHERE kind='intent'`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return out, err
		}
		payload := decodeJSONMap(raw)
		summary, _ := payload["summary"].(string)
		class, source := IntentClassOf(payload, summary)
		out.Intents++
		switch source {
		case "planner":
			out.Explicit++
		case "derived", "stored-derived":
			out.Derived++
		}
		if class == "" {
			out.Unknown++
		} else if _, ok := intentClassPriors[class]; ok {
			out.KnownPrior++
		}
	}
	if out.Intents > 0 {
		out.ExplicitPct = float64(out.Explicit) * 100 / float64(out.Intents)
	}
	return out, nil
}

// decodeJSONMap decodes a JSONB payload column into a map, tolerating NULL/malformed values
// (a bad payload must not fail the measurement).
func decodeJSONMap(raw []byte) map[string]any {
	payload := map[string]any{}
	if len(raw) == 0 {
		return payload
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return map[string]any{}
	}
	return payload
}

// classNames returns the prior table's classes sorted, for stable reports and tests.
func classNames(m map[string]classPrior) []string {
	out := make([]string, 0, len(m))
	for name := range m {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ClassSpellingsForDedupe returns every stored spelling that resolves to the same
// canonical class as raw (canonical name plus every alias). Dedupe candidate queries
// must use this set: rows written before normalization carry OWASP-style names, so an
// exact-string match on the canonical name hides the duplicate.
func ClassSpellingsForDedupe(raw string) []string {
	canonical := NormalizeIntentClass(raw)
	if canonical == "" {
		return nil
	}
	set := map[string]struct{}{canonical: {}}
	for alias, canon := range intentClassAliases {
		if canon == canonical {
			set[strings.ReplaceAll(alias, " ", "-")] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for spelling := range set {
		out = append(out, spelling)
	}
	sort.Strings(out)
	return out
}
