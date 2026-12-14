package agent

import (
	"strings"
	"testing"
)

func TestFindingAcceptanceBlockedClasses(t *testing.T) {
	cases := []struct {
		vulnClass, name, summary string
		wantBlocked              bool
		wantReasonContains       string
	}{
		{"version disclosure", "Outdated nginx banner", "Server reports nginx 1.18", true, "version or fingerprint"},
		{"clickjacking", "Missing X-Frame-Options on login", "The login page can be framed", true, "clickjacking"},
		{"security headers", "Missing HSTS", "HSTS header is absent", true, "hardening"},
		{"CORS misconfiguration", "Wildcard CORS on api", "Access-Control-Allow-Origin reflects any origin", true, "cors"},
		{"username enumeration", "Login reveals valid users", "Different response for existing accounts", true, "username enumeration"},
		{"rate limiting", "No rate limit on login", "Unlimited attempts accepted", true, "rate limiting"},
		{"best practice", "Informational finding", "Recommendation to add CSP", true, "best practice"},
		// Real bug classes must never be quarantined by the classifier.
		{"SQL injection", "Blind SQLi in product id", "database() recovered via time channel", false, ""},
		{"IDOR", "Order of another tenant readable", "A/B proof with two accounts", false, ""},
		{"SSRF", "Metadata reachable through image import", "Internal 169.254 response body returned", false, ""},
		{"Stored XSS", "Stored XSS in admin comment", "Executes in admin context", false, ""},
		{"RCE", "Command injection in ping endpoint", "id executed on the host", false, ""},
	}
	for _, c := range cases {
		blocked, reason := FindingAcceptanceBlocked(c.vulnClass, c.name, c.summary)
		if blocked != c.wantBlocked {
			t.Errorf("%q: blocked=%v want %v (reason %q)", c.vulnClass, blocked, c.wantBlocked, reason)
			continue
		}
		if blocked && !strings.Contains(strings.ToLower(reason), c.wantReasonContains) {
			t.Errorf("%q: reason %q must mention %q", c.vulnClass, reason, c.wantReasonContains)
		}
		if blocked && !strings.Contains(reason, "fact") && !strings.Contains(reason, "needed") && !strings.Contains(reason, "record") {
			t.Errorf("%q: a quarantine reason must say what to do instead, got %q", c.vulnClass, reason)
		}
	}
}

// Matching is case and whitespace insensitive: the model writes class names however it likes.
func TestFindingAcceptanceBlockedIsCaseInsensitive(t *testing.T) {
	for _, class := range []string{"CLICKJACKING", "Click Jacking", "  clickjacking  ", "Ui Redress"} {
		if blocked, _ := FindingAcceptanceBlocked(class, "", ""); !blocked {
			t.Errorf("%q should be blocked", class)
		}
	}
}

// An upgradeable class is never quarantined: whether its upgrade holds is a judgement the
// keyword matcher must not make, but the model is told what the platform will demand.
func TestFindingAcceptanceWarningsForUpgradeableClasses(t *testing.T) {
	cases := []struct {
		vulnClass, want string
	}{
		{"self-XSS", "self-XSS"},
		{"Reflected XSS", "reflected XSS"},
		{"CSRF on email change", "CSRF"},
		{"IDOR without data", "IDOR"},
		{"SSRF", "SSRF"},
		{"Information disclosure", "information disclosure"},
		{"Weak credentials", "weak credentials"},
	}
	for _, c := range cases {
		if blocked, reason := FindingAcceptanceBlocked(c.vulnClass, "", ""); blocked {
			t.Errorf("%q must not be quarantined, got reason %q", c.vulnClass, reason)
		}
		warnings := FindingAcceptanceWarnings(c.vulnClass, "", "")
		if len(warnings) == 0 {
			t.Errorf("%q should carry an upgrade warning", c.vulnClass)
			continue
		}
		if !strings.Contains(warnings[0], c.want) {
			t.Errorf("%q warning = %q, want it to name %q", c.vulnClass, warnings[0], c.want)
		}
	}
	// A blocked class has no upgrade warning: it is not upgradeable.
	if got := FindingAcceptanceWarnings("clickjacking", "", ""); len(got) != 0 {
		t.Errorf("clickjacking warnings = %v, want none (it is blocked, not upgradeable)", got)
	}
}

func TestSrcMinimumEvidencePerClass(t *testing.T) {
	cases := map[string]string{
		"SQL injection":       "output",
		"IDOR":                "A/B",
		"SSRF":                "internal data",
		"account takeover":    "any user",
		"RCE":                 "command execution",
		"Stored XSS":          "victim browser",
		"data exposure":       "three sensitive fields",
		"business logic":      "another user's real state",
		"unrestricted upload": "executes",
	}
	for class, want := range cases {
		got := SrcMinimumEvidence(class)
		if !strings.Contains(got, want) {
			t.Errorf("%q: minimum evidence %q must contain %q", class, got, want)
		}
	}
	if got := SrcMinimumEvidence("some made up class"); got != "" {
		t.Errorf("an unknown class must not get an invented rule, got %q", got)
	}
}

// The standard text is what agents read, so it must stay ASCII and must state both levels.
func TestSrcAcceptanceStandardText(t *testing.T) {
	if strings.ContainsAny(srcAcceptanceStandard, "\u2013\u2014") || strings.Contains(srcAcceptanceStandard, "\u2212") {
		t.Error("the standard must not contain typographic dashes")
	}
	for _, want := range []string{"Blocked classes", "Upgradeable classes", "Minimum evidence", "Hard gates", "Falsify first", "paste-and-replay"} {
		if !strings.Contains(srcAcceptanceStandard, want) {
			t.Errorf("the standard must state %q", want)
		}
	}
}

// The standard must send proven primitives to the triager instead of teaching the
// worker to self-censor them into facts, and must not claim the recorder quarantines
// when the triager is active (the triager decides the status).
func TestSrcAcceptanceStandardDoesNotSelfCensorProvenPrimitives(t *testing.T) {
	for _, want := range []string{
		"reproducible, evidence-backed primitive",
		"Do not self-censor a proven primitive",
		"The triager",
		"Test them as vectors",
		"upgrade before filing standalone",
		"record_fact is for",
	} {
		if !strings.Contains(srcAcceptanceStandard, want) {
			t.Errorf("the standard must state %q", want)
		}
	}
	for _, forbidden := range []string{
		"Only file a finding you believe a bounty platform would pay for",
		"Do not spend a round on these",
		"the recorder quarantines them",
		"When you are not sure,",
	} {
		if strings.Contains(srcAcceptanceStandard, forbidden) {
			t.Errorf("the standard must not contain %q (self-censoring / false quarantine claim)", forbidden)
		}
	}
}

// A blind class is proof-gated: the claim is that the target contacted us, so without a
// recorded callback there is nothing to stand behind. A time-based or boolean channel is
// in-band proof and must never be gated, and neither must a class that returned a body.
func TestFindingNeedsOOBCallback(t *testing.T) {
	cases := []struct {
		vulnClass, name, summary string
		want                     bool
		wantClass                string
	}{
		{"SSRF", "Blind SSRF in the image importer", "the target fetched our callback url", true, "blind SSRF"},
		{"SSRF", "Blind SSRF", "no response body, only an out-of-band hit", true, "blind SSRF"},
		{"XXE", "Blind XXE in the SOAP endpoint", "external DTD was fetched, no error returned", true, "blind XXE"},
		{"Command injection", "Blind command injection in ping", "target resolved our collaborator hostname", true, "blind command injection"},
		{"RCE", "Blind RCE via log4j", "jndi lookup went out to our dns server", true, "blind command injection"},
		{"SSTI", "Blind SSTI in the template editor", "no output, confirmed via oob callback", true, "blind template injection"},
		{"SQL injection", "Out-of-band SQLi in the export", "dns exfil of the version string", true, "out-of-band SQL injection"},
		// In-band proof present: no callback required.
		{"SQL injection", "Blind SQLi in product id", "database() recovered via time channel", false, ""},
		{"SQL injection", "Time-based blind SQLi", "8s delay with pg_sleep on the injection", false, ""},
		{"SQL injection", "Boolean-based blind SQLi", "true/false oracle on the search endpoint", false, ""},
		{"SSRF", "Metadata reachable through image import", "internal 169.254 response body returned", false, ""},
		{"XXE", "XXE with file disclosure", "the entity reflected /etc/passwd in the response", false, ""},
		{"RCE", "Command injection in ping endpoint", "id executed on the host and printed output", false, ""},
		// Not a blind-class at all.
		{"Stored XSS", "Stored XSS in admin comment", "executes in the admin context", false, ""},
		{"IDOR", "Order of another tenant readable", "A/B proof with two accounts", false, ""},
		{"Source code disclosure", "Source disclosure via backup", "no response for the backup path", false, ""},
	}
	for _, c := range cases {
		got, class := FindingNeedsOOBCallback(c.vulnClass, c.name, c.summary)
		if got != c.want {
			t.Errorf("%s/%s: needs callback=%v want %v (class %q)", c.vulnClass, c.name, got, c.want, class)
			continue
		}
		if got && class != c.wantClass {
			t.Errorf("%s/%s: class=%q want %q", c.vulnClass, c.name, class, c.wantClass)
		}
	}
}

// The gate is documented where the model reads the standard, or it is just a wall.
func TestSrcAcceptanceStandardStatesTheCallbackGate(t *testing.T) {
	for _, want := range []string{"Blind classes", "oob_create", "oob_hits", "record_fact", "time-based"} {
		if !strings.Contains(srcAcceptanceStandard, want) {
			t.Errorf("the standard must state %q", want)
		}
	}
}
