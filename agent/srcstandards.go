package agent

import (
	"regexp"
	"strings"
)

// The bug-bounty acceptance standard. It exists because the expensive mistakes in a bounty
// run are not missed vulnerabilities, they are wasted rounds and worthless submissions: a
// worker that self-censors a proven primitive into a fact (so it never reaches the triager
// or the chain planner), or a report that carries a class no platform pays for. The standard
// is split in two levels on purpose:
//
//   - hard-blocked classes are not reportable on their own. When the triager is active it
//     decides whether to downgrade or quarantine a filed finding; with the triager disabled
//     the legacy keyword gate quarantines at record time. Either way they never reach the
//     deliverable alone, and they stay testable as vectors toward real impact.
//   - upgradeable classes are recorded and only flagged, because whether the upgrade
//     condition holds is a judgement call that keyword matching must not make on its own.
//
// The text is injected into every agent that can file a finding, so the rules are in front
// of the model while it works instead of in a skill it may never load.
const srcAcceptanceStandard = `**Bug bounty acceptance standard (applies to every finding you file)**

File a finding as soon as you have a reproducible, evidence-backed primitive. The triager
decides whether it is paid, quarantined or needs_evidence, and the planner chains it into
higher impact. Do not self-censor a proven primitive into a fact: report_finding is how it
reaches triage and escalation. A filed finding you cannot stand behind costs triage time
and reputation, so state plainly what the proof does and does not show. record_fact is for
negative or partial observations that are not a finding (suspicions, dead ends,
unconfirmed leads, blockers) - not a parking lot for proven primitives.

Blocked classes (not reportable on their own: the triager downgrades or quarantines them,
and the legacy gate quarantines them at record time when the triager is disabled). Do not
file them standalone unless the program explicitly pays for them. Test them as vectors
toward impact: an exhausted hunter must still try them as paths to a real consequence,
upgrade the effect, and file the upgraded impact. To keep a blocked-class observation,
record it as a fact:
- version, banner, fingerprint or port disclosure
- clickjacking or iframe framing with no demonstrated impact
- missing security headers, cookie flags, TLS configuration, SPF/DMARC, CORS policy
- username or account existence enumeration
- rate limiting absent, or no lockout on login
- best-practice advice with no demonstrable harm

Blind classes (the triager downgrades or quarantines them without a recorded callback; with
the triager disabled the legacy gate does the same): blind SSRF, blind XXE, blind command
injection, blind template injection and out-of-band SQL injection are only findings when
the target actually contacted your collaborator. Mint a token with oob_create, embed its
url in the payload, confirm the hit with oob_hits, and cite it (remote_addr and headers)
in the evidence. If nothing ever arrived, file the attempt with record_fact and say what
you sent, instead of filing a blind finding on suspicion. A time-based or boolean channel
is in-band proof and does not need a callback.

Upgradeable classes. Not reportable on their own either: test them as vectors toward
impact and upgrade before filing standalone, otherwise the triager returns them as N/A or
needs_evidence:
- self-XSS, and reflected XSS with no sensitive action: needs a sensitive context (auth,
  payment, profile) and a victim interaction that does something on their behalf
- CSRF on a low-value action: needs a sensitive state change (email, phone, funds, admin)
- JSONP or CRLF with no exploit surface: needs real data exfiltration or a demonstrable effect
- information disclosure (errors, directory listing, .git, backups): needs something
  exploitable recovered from it (source leading to an injection point, credentials, tokens)
- weak or default credentials: needs a privileged account or lateral impact
- IDOR without data proof: needs another user's real record shown, not an empty response
- SSRF without a read: needs an internal response (metadata, service banner, internal page).
  A recorded out-of-band callback proves the request was made, but that alone is not the
  paid impact
- username enumeration leading nowhere: turns into a finding only when it reaches takeover

Minimum evidence per class (if you cannot show this, you do not have the finding):
- injection: confirmed output or side effect, blind needs a time or boolean channel plus data
- IDOR and access control: A/B proof with two accounts, the other account's token reads or
  writes the first account's data and the response is non-empty and owner-equivalent
- data exposure: another user's data, at least three sensitive fields, not sample data
- SSRF: the server made the request and the response body contains internal data
- auth bypass and account takeover: works for any user, not only for the account you control
- RCE: actual command execution
- business logic and payments: the operation takes effect on another user's real state
- file upload: the file executes or a stored script runs, storage alone is not enough

Hard gates every finding must pass:
0. The name is a TITLE: one short line (at most 96 characters) naming the class and the affected
   endpoint or parameter. Impact, escalation, PoC and evidence belong in summary/impact/evidence;
   the recorder shortens longer names, which is a worse title than one you write.
1. Falsify first. Assume it is normal behaviour and run the negative experiment (a value
   that cannot exist, a legal body, a second account). If the negative case reproduces it,
   it is not a finding.
2. The PoC must be paste-and-replay: the raw request, the payload, the account pair.
3. Harm must be the end of the chain (data, takeover, money, execution, internal access),
   not an intermediate signal such as an enumerated user, a leaked token or a mapped host.
4. The effect must be server side and cross a permission boundary, not a rendering artefact.

Severity discipline: critical for RCE, bulk data, or core account takeover; high for stored
XSS, mass access control bypass, payment logic; medium for single-user access control or
upgraded reflected XSS; low only when the three above do not fit but the harm is real. When
unsure of the severity, file at the lower level and say what is missing - a proven
primitive is still a finding, not a fact.`

// blockedClass is a class no bounty platform pays for on its own.
type blockedClass struct {
	name     string
	keywords []string
}

// blockedClasses are matched against the vulnerability class and name ONLY
// (AG-14): summary/evidence routinely quote blocked-class vocabulary
// circumstantially ("the login also has no rate limit… then ATO"), and
// quarantining a real finding for that lost bounty. They are ordered from
// more specific to more general so the reported reason names the closest class.
var blockedClasses = []blockedClass{
	{"version or fingerprint disclosure", []string{"version disclosure", "version disclosure", "fingerprint", "banner grab", "server banner", "outdated version", "software version", "port disclosure", "open port information"}},
	{"clickjacking", []string{"clickjacking", "click jacking", "iframe framing", "framing attack", "ui redress"}},
	{"missing security hardening", []string{"security header", "missing header", "cookie flag", "httponly flag", "secure flag", "samesite", "tls configuration", "weak cipher", "hsts missing", "csp missing", "spf", "dmarc", "dnssec"}},
	{"cors policy", []string{"cors misconfiguration", "cors policy", "permissive cors", "access-control-allow-origin wildcard"}},
	{"username enumeration", []string{"username enumeration", "user enumeration", "account enumeration", "account existence", "user existence", "valid user oracle"}},
	{"rate limiting or lockout", []string{"no rate limit", "rate limiting missing", "missing rate limit", "no lockout", "brute force without lockout", "unlimited attempts"}},
	{"best practice advice", []string{"best practice", "security recommendation", "hardening recommendation", "informational only"}},
}

// upgradeableClass is a class that is only paid for when its upgrade condition is shown.
type upgradeableClass struct {
	name     string
	keywords []string
	upgrade  string
}

var upgradeableClasses = []upgradeableClass{
	{"self-XSS", []string{"self-xss", "self xss", "selfxss"}, "needs a sensitive context (auth, payment, profile) and a victim interaction that acts on their behalf"},
	{"reflected XSS", []string{"reflected xss", "non-persistent xss"}, "needs a sensitive page context and a real victim action, a bare alert box is not paid"},
	{"CSRF", []string{"csrf", "cross-site request forgery"}, "needs a sensitive state change: email, phone, funds, admin action"},
	{"JSONP hijacking", []string{"jsonp"}, "needs real data exfiltration from an authenticated endpoint"},
	{"CRLF injection", []string{"crlf"}, "needs a demonstrable effect such as response splitting or cache poisoning"},
	{"information disclosure", []string{"information disclosure", "info leak", "info disclosure", "directory listing", ".git exposed", "backup file", "error message disclosure", "stack trace"}, "needs something exploitable recovered from it: source leading to an injection point, credentials or tokens"},
	{"weak credentials", []string{"weak password", "default password", "default credentials", "weak credential"}, "needs a privileged account or lateral impact"},
	{"IDOR", []string{"idor", "insecure direct object", "broken object level", "bola"}, "needs A/B proof with another user's real, non-empty data"},
	{"SSRF", []string{"ssrf", "server-side request forgery"}, "a recorded callback proves the request happened, but the paid bar is an internal response body (metadata, internal service, internal page)"},
	{"open redirect", []string{"open redirect"}, "needs a chain into token or credential theft, a redirect by itself is usually N/A"},
	{"subdomain takeover", []string{"subdomain takeover"}, "needs the takeover actually claimed, a dangling record alone is not paid"},
	{"race condition", []string{"race condition", "toctou"}, "needs an effect that changes state beyond what the allowed number of actions permits"},
}

// acceptanceText is the lowercase haystack a class decision is made on.
func acceptanceText(parts ...string) string {
	joined := strings.ToLower(strings.Join(parts, " \n "))
	return strings.Join(strings.Fields(joined), " ")
}

// FindingAcceptanceBlocked reports whether a finding in this class must be quarantined, and
// why. Only the classes that are never paid are blocked; the judgement calls stay warnings
// (FindingAcceptanceWarning) so a real bug in a fuzzy class is never silently dropped.
//
// AG-14: the match haystack is vulnClass + name only. The summary parameter
// is retained for call-site compatibility but deliberately unused for
// blocking — summaries and evidence quote blocked-class vocabulary
// circumstantially, and a finding's own declared class/name is the claim
// being judged. (Warnings below still read the summary.)
func FindingAcceptanceBlocked(vulnClass, name, summary string) (bool, string) {
	_ = summary
	text := acceptanceText(vulnClass, name)
	for _, class := range blockedClasses {
		for _, keyword := range class.keywords {
			if matchAcceptanceKeyword(text, keyword) {
				return true, class.name + " is not paid by bounty platforms on its own: " + acceptanceUpgradeReason(class.name)
			}
		}
	}
	return false, ""
}

// matchAcceptanceKeyword matches a blocked/upgradeable keyword against the
// class haystack. Multi-word phrases match as substrings; short single
// tokens (spf, dmarc, csrf, idor, …) match on word boundaries so a
// substring inside an unrelated word ("aspf") cannot fire the gate.
func matchAcceptanceKeyword(text, kw string) bool {
	if !strings.Contains(kw, " ") && len(kw) <= 5 && isAlphaKeyword(kw) {
		return regexp.MustCompile(`\b` + regexp.QuoteMeta(kw) + `\b`).MatchString(text)
	}
	return strings.Contains(text, kw)
}

func isAlphaKeyword(kw string) bool {
	for _, r := range kw {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return len(kw) > 0
}

// acceptanceUpgradeReason names what would make a blocked class reportable, so the model
// gets a next step instead of a dead end.
func acceptanceUpgradeReason(class string) string {
	switch class {
	case "version or fingerprint disclosure":
		return "keep it as a fact unless the version leads to an actual exploit you can demonstrate"
	case "clickjacking":
		return "needed: a sensitive action that can be triggered by a framed page, shown end to end"
	case "missing security hardening", "cors policy":
		return "these are configuration observations; record them as facts, not findings"
	case "username enumeration", "rate limiting or lockout":
		return "record it as a fact, and turn it into a finding only when it reaches takeover or mass data"
	case "best practice advice":
		return "record it as a fact, or find the harm it enables and report that instead"
	}
	return "record it as a fact unless you can show concrete harm"
}

// FindingAcceptanceWarnings returns one line per upgrade condition that applies to this
// finding's class, so the recorder can attach it to the tool result. It never blocks: the
// model still decides, but it is told what the platform will ask for.
func FindingAcceptanceWarnings(vulnClass, name, summary string) []string {
	text := acceptanceText(vulnClass, name, summary)
	var out []string
	for _, class := range upgradeableClasses {
		for _, keyword := range class.keywords {
			if matchAcceptanceKeyword(text, keyword) {
				out = append(out, class.name+": "+class.upgrade)
				break
			}
		}
	}
	return out
}

// SrcMinimumEvidence returns the minimum proof line for a class, for prompts that want to
// state it next to the class the worker is currently pursuing. Empty when the class is not
// recognized: an unknown class gets the generic hard gates, not an invented rule.
func SrcMinimumEvidence(vulnClass string) string {
	text := acceptanceText(vulnClass)
	switch {
	case containsAny(text, "sql", "nosql", "ssti", "xxe", "injection", "command injection", "template injection"):
		return "confirmed output or side effect; blind needs a time or boolean channel plus recovered data"
	case containsAny(text, "idor", "bola", "access control", "authorization", "privilege"):
		return "A/B proof with two accounts: the other account's token reads or writes the first account's data, non-empty and owner-equivalent"
	case containsAny(text, "ssrf"):
		return "the server made the request and the response body contains internal data"
	case containsAny(text, "auth bypass", "account takeover", "ato", "session", "jwt", "oauth"):
		return "works for any user, not only the account you control; OAuth and JWT need an A/B account pair"
	case containsAny(text, "rce", "command execution", "deserialization"):
		return "actual command execution"
	case containsAny(text, "xss"):
		return "the script executes in a victim browser in a sensitive context, with the request that delivers it"
	case containsAny(text, "data exposure", "data leak", "disclosure", "pii"):
		return "another user's data, at least three sensitive fields, not sample data"
	case containsAny(text, "business logic", "payment", "price", "refund", "race"):
		return "the operation takes effect on another user's real state, shown with before and after"
	case containsAny(text, "upload"):
		return "the uploaded file executes, or a stored script runs from it"
	}
	return ""
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// A blind class is one whose claim cannot be shown from the response at all: the
// finding IS the assertion that the target contacted a host we control. Such a claim
// needs a recorded callback, or it is only a suspicion wearing a finding's clothes.
type blindClass struct {
	name     string
	keywords []string
}

// blindClasses are the classes that become reportable only through an out-of-band
// callback. Detection needs BOTH one of these AND a blindness marker below: a plain
// "SSRF" that returned an internal response body is an in-band finding and is not gated.
var blindClasses = []blindClass{
	{"blind SSRF", []string{"ssrf", "server-side request forgery", "server side request forgery"}},
	{"blind XXE", []string{"xxe", "xml external entity", "external entity"}},
	{"blind command injection", []string{"command injection", "os command injection", "shell injection", "remote code execution", "code execution", "rce"}},
	{"blind template injection", []string{"ssti", "template injection"}},
	{"blind LDAP or XPath injection", []string{"ldap injection", "xpath injection"}},
	{"out-of-band SQL injection", []string{"sqli", "sql injection"}},
}

// blindnessMarkers are the phrasings that mean the result was not visible in the
// response, so verification had to move out of band. "callback" is included on
// purpose: a finding that CLAIMS a callback but cannot produce the recorded hit is
// exactly what the gate is for.
var blindnessMarkers = []string{
	"blind", "out-of-band", "out of band", "oob", "callback", "collaborator",
	"interactsh", "dns exfil", "dns lookup", "dns query", "dns request", "unc path",
	"external dtd", "jndi", "no response", "not reflected", "never returned",
	"could not read the response", "cannot read the response", "no output",
}

// inBandMarkers are channels that prove an injection without any callback: a timing
// difference or a boolean oracle IS the evidence. A time-based blind SQLi must never be
// quarantined for lacking a callback, so their presence cancels the gate.
var inBandMarkers = []string{
	"time-based", "time based", "timing", "time delay", "time channel", "time side channel",
	"delayed response", "sleep(",
	"pg_sleep", "boolean-based", "boolean based", "boolean oracle", "error-based",
	"error based", "content-based", "response differs", "page differs", "true/false",
}

// rceWordRE matches the abbreviation as a word: "source" and "forced" contain the
// letters but are not code execution.
var rceWordRE = regexp.MustCompile(`\brce\b`)

// FindingNeedsOOBCallback reports whether this finding's claim is out-of-band only, and
// which class made it so. The caller then requires a recorded callback before the finding
// can be accepted; the requirement is shown to the model in the acceptance standard so a
// blind claim is filed with its proof instead of being quarantined after the fact.
func FindingNeedsOOBCallback(vulnClass, name, summary string) (bool, string) {
	text := acceptanceText(vulnClass, name, summary)
	if !containsAny(text, blindnessMarkers...) {
		return false, ""
	}
	if containsAny(text, inBandMarkers...) {
		return false, ""
	}
	for _, class := range blindClasses {
		for _, kw := range class.keywords {
			if matchClassKeyword(text, kw) {
				return true, class.name
			}
		}
	}
	return false, ""
}

// matchClassKeyword is strings.Contains except for abbreviations that appear inside
// ordinary words.
func matchClassKeyword(text, kw string) bool {
	if kw == "rce" {
		return rceWordRE.MatchString(text)
	}
	return strings.Contains(text, kw)
}
