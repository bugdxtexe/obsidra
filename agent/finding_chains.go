package agent

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"obsidra/db"
)

// This file ports ARTEX's finding-power and finding-pair tables
// (agent/finding_chains.go) to Obsidra's canonical vulnerability classes. A
// finding power is a reading of the graph and never written to it: the
// capability is not held until a worker showed it and declared it in grants.

// FindingPower says what a class of confirmed finding usually gives, in the
// verbs of the capability vocabulary.
type FindingPower struct {
	Class string `json:"class"`
	// vc matches the vulnclass of a finding and text its summary, both lower
	// case with spaces for "_" and "-". Nil for the classes classifyVulnText
	// already knows; a nil text means vc.
	vc, text *regexp.Regexp
	// Clue: a thing found lying around rather than a flaw. It is also read in
	// a verified fact, and in the summary of a finding filed under no class
	// here.
	Clue bool `json:"clue,omitempty"`
	// Verbs are the capability kinds the class usually gives.
	Verbs []string `json:"verbs"`
	// Action is the lead offered when no path starts from the finding. Empty
	// for a class with a rule of its own.
	Action   string `json:"action,omitempty"`
	Priority int    `json:"priority"`
	// Gadget: worth a lead, but gives nothing alone, so no path starts from it.
	Gadget bool `json:"gadget,omitempty"`
}

// Rule is the chain rule id of the class's first verb.
func (p FindingPower) Rule() string {
	if len(p.Verbs) == 0 {
		return p.Class + "_to_unknown"
	}
	return p.Class + "_to_" + p.Verbs[0]
}

// Says reports whether text affirms the class of p.
func (p FindingPower) Says(text string) bool { return p.says(text) }

// FindingPair is a chain that needs two findings of the same host.
type FindingPair struct {
	Rule string `json:"rule"`
	// A and B are the internal classes, one of each side.
	A        []string `json:"a"`
	B        []string `json:"b"`
	To       string   `json:"to,omitempty"`
	Priority int      `json:"priority"`
	Action   string   `json:"action"`
}

const (
	exposedWords        = `\b(?:exposed|readable|accessible|downloadable|downloaded|dumped|leaked|served|recovered|extracted|disclosed|cracked|hard ?coded)\b`
	disclosureClass     = "info-disclosure"
	headlessRenderClass = "headless_renderer"
)

// exposedRe matches a thing said to be exposed, in either order.
func exposedRe(thing string) *regexp.Regexp {
	return regexp.MustCompile(`(?:` + thing + `)[^;]{0,80}?` + exposedWords + `|` + exposedWords + `[^;]{0,60}?(?:` + thing + `)`)
}

// findingPowers is data like capabilityHops. The first row that matches wins.
var findingPowers = []FindingPower{
	{Class: "ssti", vc: regexp.MustCompile(`\bssti\b|\btemplate injection\b`), Verbs: []string{"execute_command"}, Priority: 89,
		Action: "identify the template engine and show, with a harmless command, that the template reaches code execution"},
	{Class: "deserialization", vc: regexp.MustCompile(`\b(?:de|un)seriali[sz]ation\b|\bobject injection\b`), Verbs: []string{"execute_command"}, Priority: 89,
		Action: "find the library and a gadget the application loads, and show with a harmless command that the payload executes"},
	{Class: "xxe", vc: regexp.MustCompile(`\bxxe\b|\bxml external entit(?:y|ies)\b`), Verbs: []string{"read_file", "request_internal"}, Priority: 88,
		Action: "read a server file through the entity (configuration and keys first), in band or out of band, and try an internal address"},
	{Class: headlessRenderClass,
		vc:    regexp.MustCompile(`\b(?:server side (?:xss|cross site scripting|html(?: injection)?)|ss ?xss|headless (?:browser|renderer|chrom(?:e|ium))|(?:pdf|html to pdf|image|screenshot) (?:injection|renderer|generator))\b`),
		text:  regexp.MustCompile(`\b(?:server side (?:xss|cross site scripting|html(?: injection)?)|ss ?xss)\b|\b(?:(?:html|javascript|script) (?:injection|execution|rendered|executes?)|xss|cross site scripting)\b[^;,.\n()]{0,40}?\b(?:headless (?:browser|chrom(?:e|ium)|firefox|renderer)|wkhtmlto(?:pdf|image)|weasyprint|puppeteer|playwright|gotenberg|princexml|chromium|pdf (?:renderer|generator|export)|screenshot (?:renderer|generator|service))\b|\b(?:headless (?:browser|chrom(?:e|ium)|firefox|renderer)|wkhtmlto(?:pdf|image)|weasyprint|puppeteer|playwright|gotenberg|princexml|pdf (?:renderer|generator|export)|screenshot (?:renderer|generator|service))\b[^;,.\n()]{0,40}?\b(?:(?:html|javascript|script) (?:injection|execution)|xss|cross site scripting|(?:renders?|executes?) (?:user|untrusted|injected|arbitrary))\b`),
		Verbs: []string{"read_file", "request_internal"}, Priority: 88,
		Action: "read a local server file through the renderer (file:///proc/self/cmdline and /proc/self/cwd/ config first; zoom or OCR if the output is an image/PDF) and probe loopback/internal services (metadata, local admin or WebDriver/CDP ports)"},
	{Class: "nosql", vc: regexp.MustCompile(`\bnosqli?\b|\b(?:mongo(?:db)?|operator) injection\b`), Verbs: []string{"read_database", "act_as_user"}, Priority: 86,
		Action: "use the operators to pass the login, and to read accounts, reset tokens or sessions"},
	{Class: "jwt-weakness", vc: regexp.MustCompile(`\bjwt\b|\bjson web tokens?\b|\b(?:session|token|cookie) forg|\b(?:weak|predictable) session\b|\b(?:session|signed) cookies?\b`),
		text:  regexp.MustCompile(`\b(?:jwt|json web token|(?:session|signed) (?:token|cookie))s?\b[^;]{0,80}?\b(?:forge[ds]?|forgeable|forgery|unsigned|cracked|alg(?:orithm)?\W{0,3}none|none algorithm|weak (?:secret|key)|(?:key|algorithm) confusion|signature (?:is )?(?:not|never) (?:verified|checked|validated))\b|\bforg(?:ed?|ing) (?:an? |the )?(?:\w+ )?(?:jwt|token|session)`),
		Verbs: []string{"know_signing_key"}, Priority: 87,
		Action: "forge a token for another account (no algorithm, weak or known secret, key confusion) and show that the application accepts it"},
	{Class: "auth-bypass", vc: regexp.MustCompile(`\b(?:auth(?:entication|orization|n|z)?|login|session) bypass\b|\bbroken auth(?:entication|n)?\b`), Verbs: []string{"act_as_user"}, Priority: 85,
		Action: "list what the bypass opens, administration first, and act there as an existing account"},
	{Class: "csrf", vc: regexp.MustCompile(`\b[cx]srf\b|\bcross site request forgery\b`), Verbs: []string{"act_as_user"}, Priority: 76,
		Action: "find the most powerful action the forged request can reach (role, email or password change, administration) and show it on an account you control"},
	{Class: "open-redirect", vc: regexp.MustCompile(`\bopen redirect(?:ion|s)?\b|\bunvalidated redirects?\b`), Verbs: []string{"act_as_user"}, Priority: 74, Gadget: true,
		Action: "use the redirect as a gadget: a login or OAuth flow that sends a code or token to the redirected address, or a server-side fetch that follows it"},
	{Class: "working_credential", Clue: true, vc: regexp.MustCompile(`\b(?:default|leaked|exposed|hard ?coded|weak) (?:credentials?|passwords?|logins?)\b|\bcredentials? (?:leak|exposure|disclosure)\b`),
		text:  regexp.MustCompile(`\b(?:credentials?|passwords?|logins?)\b[^;]{0,60}?\b(?:works?|worked|accepted|logs? in|logged in)\b`),
		Verbs: []string{"know_credential"}, Priority: 85,
		Action: "sign in with it on every login surface, administration first, and see what the account can do"},
	{Class: "secret-exposure", Clue: true, vc: regexp.MustCompile(`\b(?:signing|secret|private) keys?\b|\bsecrets? (?:leak|exposure|disclosure)\b|\bhard ?coded secrets?\b|\b(?:api key|credential) (?:leak|exposure|disclosure)\b`),
		text:  exposedRe(`\b(?:signing|jwt|hmac|session|flask|django|private|secret|app|machine) ?(?:secret|key)s?\b`),
		Verbs: []string{"know_signing_key"}, Priority: 87,
		Action: "find what the key signs (session, token, serialized data) and show that a value signed with it is accepted"},
	{Class: "exposed_source", Clue: true, vc: regexp.MustCompile(`\bsource (?:code )?(?:leak|exposure|disclosure)\b|\b(?:git|svn|repository) (?:leak|exposure|disclosure)\b|\bexposed (?:git|svn|source|repository)\b`),
		text:  exposedRe(`(?:^|[^\w.])(?:/?\.(?:git|svn|hg)\b|git repository|source ?maps?\b|source code\b|source archive\b)|\.js\.map\b`),
		Verbs: []string{"read_source"}, Priority: 85,
		Action: "recover the source, its history included, into a directory of its own, ingest it (ingest_source_surface), and look for a secret, a login, or an input that reaches a dangerous sink"},

	// Known to pairs only: a disclosure of nothing in particular.
	{Class: disclosureClass, vc: regexp.MustCompile(`\b(?:disclosure|exposures?|exposed|leak(?:age|s)?|info)\b`)},

	// Classes with a rule of their own: here for the paths they can start.
	{Class: "command-injection", Verbs: []string{"execute_command"}},
	{Class: "path-traversal", Verbs: []string{"read_file"}},
	{Class: "ssrf", Verbs: []string{"request_internal"}},
	{Class: "sqli", Verbs: []string{"read_database"}},
	{Class: "xss", Verbs: []string{"run_script_in_browser"}},
	{Class: "idor", Verbs: []string{"read_other_user_data"}},
	{Class: "file-upload", Verbs: []string{"write_file"}},
}

// FindingPowers returns a copy of the finding-power table.
func FindingPowers() []FindingPower {
	out := make([]FindingPower, len(findingPowers))
	for i, p := range findingPowers {
		p.Verbs = slices.Clone(p.Verbs)
		out[i] = p
	}
	return out
}

// FindingPairs returns a copy of the finding-pair table.
func FindingPairs() []FindingPair {
	out := make([]FindingPair, len(findingPairs))
	for i, p := range findingPairs {
		p.A, p.B = slices.Clone(p.A), slices.Clone(p.B)
		out[i] = p
	}
	return out
}

var findingPairs = []FindingPair{
	{Rule: "file_read_upload_to_exec", A: []string{"path-traversal"}, B: []string{"file-upload"}, To: "execute_command", Priority: 93,
		Action: "upload a file the server can run or include, find where it is stored with the file read, and have it included or executed"},
	{Rule: "leak_deserialization_to_exec", A: []string{"secret-exposure", "exposed_source", "path-traversal", disclosureClass}, B: []string{"deserialization"}, To: "execute_command", Priority: 93,
		Action: "take from the disclosure what the payload lacks (signing key, class names, library versions) and trigger the deserialization with it"},
	{Rule: "leak_jwt_to_session_forge", A: []string{"secret-exposure", "exposed_source", "path-traversal", disclosureClass}, B: []string{"jwt-weakness"}, To: "act_as_admin", Priority: 92,
		Action: "look in what is disclosed for the key that signs the token or cookie, and forge the session of an administrator"},
	{Rule: "xss_csrf_to_privileged_action", A: []string{"xss"}, B: []string{"csrf"}, To: "act_as_admin", Priority: 91,
		Action: "have the injected script send the unprotected request from the page of the user who opens it, and show the privileged change it makes"},
	{Rule: "redirect_ssrf_to_internal", A: []string{"open-redirect"}, B: []string{"ssrf"}, To: "", Priority: 91,
		Action: "send the server-side request through the redirect to reach the addresses it refuses directly"},
}

var (
	classWordsReplacer = strings.NewReplacer("_", " ", "-", " ")
	// What takes back a class named next to it, and what takes back a clue
	// anywhere in the same clause. "No authentication" takes nothing back.
	deniedBeforeRe         = regexp.MustCompile(`\b(?:no|not|never|without|nor|possible|possibly|potential|potentially|suspected|may|might|could)\s+(?:\S+\s+){0,2}$`)
	deniedRendererBeforeRe = regexp.MustCompile(`\b(?:cannot|failed|unable)\s+(?:\S+\s+){0,3}$`)
	deniedAfterRe          = regexp.MustCompile(`^\W*(?:\S+\s+){0,2}(?:(?:not|never|cannot|failed|refuted|blocked|unconfirmed|unlikely)\b|ruled out\b|\w+n't\b)`)
	deniedInnerRe          = regexp.MustCompile(`\b(?:no|not|never|cannot|without|nor|failed|refuted|blocked|unconfirmed|unlikely|possible|possibly|potential|potentially|suspected|may|might|could)\b|ruled out\b|\w+n't\b`)
	clientTestHarnessRe    = regexp.MustCompile(`\b(?:reproduc(?:ed|ing)|tested|testing|verified|verifying)\s+(?:in|with|using)\s+(?:playwright|puppeteer|chrom(?:e|ium)|firefox)\b`)
	serverSideRenderRe     = regexp.MustCompile(`\b(?:server side|headless (?:browser|renderer|chrom(?:e|ium)|firefox)|wkhtmlto(?:pdf|image)|weasyprint|gotenberg|princexml|pdf (?:renderer|generator|export)|screenshot (?:renderer|generator|service))\b`)
	deniedClueRe           = regexp.MustCompile(`\b(?:no|not|never|none|cannot|denied|forbidden|blocked|absent|removed|patched|fixed|40[134]|possibl[ey]|potential(?:ly)?|suspected|may|might|could|if)\b|n't\b`)
	noAuthRe               = regexp.MustCompile(`\b(?:no|not requir\w+) (?:any )?(?:auth\w*|login|session)\b`)
	clauseEndRe            = regexp.MustCompile(`[;\n]|\.\s`)

	// Adapted from ARTEX chain_perceptor.go: negated or speculative mentions of
	// RCE do not classify a finding as command execution.
	rceMentionTermPattern   = `(?:(?:remote|arbitrary|os|system|server[- ]side|direct|confirmed)\s+)*(?:rce|rces|cmdi|cmdis|command[\s_-]+injection|command[\s_-]+execution|code[\s_-]+execution)`
	nonConfirmedRCEPrefixRe = regexp.MustCompile(
		`\b(?:` +
			`no(?:\s+(?:evidence|proof|sign|signs|indication|indications|confirmation|path|vector|vectors|finding|findings|impact|possibility|chance)\s+(?:of|for|to|showing|indicating))?` +
			`|absence\s+of` +
			`|lack(?:\s+of|s|ing)?` +
			`|non` +
			`|not(?:\s+(?:vulnerable\s+to|confirmed(?:\s+as)?|reproduced(?:\s+as)?|exploitable(?:\s+as)?|a|an|any|achieving|yielding|allowing|causing))?` +
			`|without(?:\s+(?:any|confirmed|achieving|obtaining|getting|triggering|proving|demonstrating|evidence\s+of))?` +
			`|(?:unable|failed|failing)\s+to(?:\s+(?:achieve|get|confirm|reproduce|exploit|trigger|obtain|demonstrate|prove|verify|execute|reach|escalate\s+to))?` +
			`|(?:did\s+not|didn't|does\s+not|doesn't|do\s+not|don't|cannot|can't|could\s+not|couldn't|will\s+not|won't|would\s+not|wouldn't|never)(?:\s+(?:achieve|achieved|get|got|confirm|confirmed|reproduce|reproduced|exploit|exploited|trigger|triggered|obtain|obtained|demonstrate|demonstrated|prove|proved|proven|verify|verified|execute|executed|allow|enable|permit|provide|yield|result\s+in|lead\s+to|escalate\s+to|reach|reached|observe|observed|find|found|show|indicate))?` +
			`|(?:could|may|might|can|would)\s+(?:lead\s+to|result\s+in|allow|enable|escalate\s+to|cause|yield|potentially\s+lead\s+to|possibly\s+lead\s+to)` +
			`|ruled\s+out|rules\s+out|ruling\s+out|refuted|disproven|dismissed|false\s+positive(?:\s+(?:for|of|on))?` +
			`|unconfirmed|unverified|unreproduced|unproven|unexploitable|unlikely|impossible|potential|potentially|possible|possibly|suspected|speculative|theoretical|theoretically|hypothetical|hypothetically|alleged|claimed` +
			`|rather\s+than|instead\s+of|short\s+of|prevents|prevented|preventing|mitigates|mitigated|excludes|excluded|blocks|blocked` +
			`)(?:\s+|\s*[:\-]\s*)(?:(?:any|a|an|the|further|actual|real)\s+)?` + rceMentionTermPattern + `\b`,
	)
	nonConfirmedRCESuffixRe = regexp.MustCompile(
		`\b` + rceMentionTermPattern +
			`(?:\s*[:\-(]\s*|\s+)` +
			`(?:(?:is|was|were|remains|remained|appears|appeared|seems|seemed|has\s+been|have\s+been|had\s+been|to\s+be|still|also|apparently|probably|a|an|the)\s+){0,4}` +
			`(?:` +
			`ruled\s+out` +
			`|not\s+(?:reproduced|reproducible|confirmed|confirmable|exploitable|vulnerable|achieved|achievable|observed|verified|verifiable|proven|demonstrated|triggered|possible|feasible|found|detected|present|applicable|supported|allowed|permitted|working|valid|evident|established)` +
			`|never\s+(?:reproduced|confirmed|exploited|achieved|observed|verified|proven|demonstrated|triggered|found|detected|reached|succeeded)` +
			`|(?:cannot|can't|could\s+not|couldn't|did\s+not|didn't|does\s+not|doesn't|do\s+not|don't|will\s+not|won't|would\s+not|wouldn't|unable\s+to|failed\s+to|fails\s+to|failing\s+to)\s+(?:be\s+)?(?:reproduced|reproduce|confirmed|confirm|exploited|exploit|achieved|achieve|verified|verify|proven|prove|demonstrated|demonstrate|triggered|trigger|executed|execute|obtained|obtain|worked|work|succeeded|succeed|reached|reach|occur|happen|allowed|allow)` +
			`|failed|failing|unconfirmed|unverified|unreproduced|unreproducible|unproven|unexploitable|unlikely|impossible|improbable|false\s+positive|refuted|disproven|dismissed|denied|rejected|blocked|prevented|mitigated|excluded|absent|none|n/a|negative(?:\s+result)?` +
			`)\b`,
	)
)

var genericVulnClasses = map[string]bool{
	"other":            true,
	"general":          true,
	"misc":             true,
	"unknown":          true,
	"web":              true,
	"app":              true,
	"vulnerability":    true,
	"vuln":             true,
	"security":         true,
	"finding":          true,
	"injection":        true,
	"misconfiguration": true,
	"business_logic":   true,
	"business-logic":   true,
	"logic":            true,
}

func stripNonConfirmedRCEMentions(low string) string {
	low = nonConfirmedRCEPrefixRe.ReplaceAllString(low, " ")
	low = nonConfirmedRCESuffixRe.ReplaceAllString(low, " ")
	return low
}

// classifyVulnText maps a free-text class or summary onto the internal class
// used by findingPowers, or "".
func classifyVulnText(low string) string {
	switch {
	case containsWord(low, "rce", "cmdi") || containsAny(low, "command injection", "command_injection", "command-injection", "code execution", "code_execution", "code-execution"):
		return "command-injection"
	case containsWord(low, "lfi") || containsAny(low, "path traversal", "path_traversal", "path-traversal", "arbitrary file read", "file_read", "file read", "directory traversal", "directory_traversal", "directory-traversal"):
		return "path-traversal"
	case containsWord(low, "ssrf") || containsAny(low, "server-side request forgery", "server_side_request_forgery"):
		return "ssrf"
	case containsWord(low, "sqli") || containsAny(low, "sql injection", "sql_injection", "sql-injection"):
		return "sqli"
	case containsWord(low, "xss") || containsAny(low, "cross-site scripting", "cross_site_scripting"):
		return "xss"
	case containsWord(low, "bola", "idor") || containsAny(low, "broken object", "broken_object"):
		return "idor"
	case containsAny(low, "upload", "unrestricted file", "unrestricted_file"):
		return "file-upload"
	default:
		return ""
	}
}

// classifyFindingVulnClass resolves a finding's filed class (through
// Obsidra's canonical alias table) or, for a generic class, its summary.
func classifyFindingVulnClass(vulnClass, summary string) string {
	vc := strings.ToLower(strings.TrimSpace(vulnClass))
	if vc != "" {
		norm := db.NormalizeIntentClass(vc)
		if cls := classifyVulnText(stripNonConfirmedRCEMentions(norm)); cls != "" {
			return cls
		}
		if !genericVulnClasses[vc] && !genericVulnClasses[norm] {
			return ""
		}
	}
	return classifyVulnText(stripNonConfirmedRCEMentions(strings.ToLower(summary)))
}

// says reports whether text affirms the class of p.
func (p FindingPower) says(text string) bool {
	re := cmp.Or(p.text, p.vc)
	if re == nil {
		return false
	}
	for _, clause := range clauseEndRe.Split(classWordsReplacer.Replace(strings.ToLower(text)), -1) {
		if p.Clue && deniedClueRe.MatchString(noAuthRe.ReplaceAllString(clause, " ")) {
			continue
		}
		at := re.FindStringIndex(clause)
		if at == nil {
			continue
		}
		if p.Class == headlessRenderClass {
			if deniedInnerRe.MatchString(noAuthRe.ReplaceAllString(clause[at[0]:at[1]], " ")) ||
				deniedRendererBeforeRe.MatchString(clause[:at[0]]) ||
				(clientTestHarnessRe.MatchString(clause) && !serverSideRenderRe.MatchString(clause)) {
				continue
			}
		}
		if p.Clue || !deniedBeforeRe.MatchString(clause[:at[0]]) && !deniedAfterRe.MatchString(clause[at[1]:]) {
			return true
		}
	}
	return false
}

// FindingPowerByClass returns the finding-power entry for class, or nil.
func FindingPowerByClass(class string) *FindingPower {
	for i := range findingPowers {
		if findingPowers[i].Class == class {
			return &findingPowers[i]
		}
	}
	return nil
}

// FindingPowerOf returns the row of a finding. The class it was filed under
// decides. Its summary is read for any class when that one says nothing, and
// for a clue when it is none of these classes or only says something was
// disclosed.
func FindingPowerOf(vulnClass, summary string) *FindingPower {
	known := classifyFindingVulnClass(vulnClass, summary)
	vc := strings.ToLower(strings.TrimSpace(vulnClass))
	norm := db.NormalizeIntentClass(vc)
	open := vc == "" || genericVulnClasses[vc] || genericVulnClasses[norm]
	words := classWordsReplacer.Replace(norm)
	if known == "xss" || words == "html injection" || norm == "html-injection" {
		if hr := FindingPowerByClass(headlessRenderClass); hr != nil && ((!open && hr.vc.MatchString(words)) || hr.says(summary)) {
			return hr
		}
	}
	var disclosure *FindingPower
	for i := range findingPowers {
		p := &findingPowers[i]
		switch {
		case known != "":
			if p.Class == known {
				return p
			}
		case p.vc == nil:
		case !open && p.vc.MatchString(words):
			if p.Class != disclosureClass {
				return p
			}
			disclosure = p
		case open && p.Class != disclosureClass && p.says(summary):
			return p
		}
	}
	if clue := cluePowerOf(summary); clue != nil {
		return clue
	}
	return disclosure
}

// cluePowerOf returns the row of a clue that text says was found.
func cluePowerOf(text string) *FindingPower {
	for i := range findingPowers {
		if p := &findingPowers[i]; p.Clue && p.says(text) {
			return p
		}
	}
	return nil
}

// ClassedFinding is a confirmed finding, or a clue proven by a verified fact,
// with the capability power its class usually gives.
type ClassedFinding struct {
	ID    int64         `json:"id"`
	Host  string        `json:"host,omitempty"`
	Power *FindingPower `json:"power,omitempty"`
}

// ClassedFindings reads active, deliverable findings (empty status is treated
// as an unknown fixture) into their power rows. A finding whose triage status
// is not deliverable mints no lead.
func ClassedFindings(findings []*db.Node) []ClassedFinding {
	return ClassedFindingsWithStatus(findings, nil)
}

// FindingStatusOf returns the authoritative triage status of a finding node:
// the supplied map entry when present (db.FindingStatusByNode / the findings
// row), otherwise the payload status. Obsidra finding node payloads never
// carry triage status, so callers with DB access should pass the status map.
func FindingStatusOf(n *db.Node, statusByNode map[int64]string) string {
	if n != nil {
		if st, ok := statusByNode[n.ID]; ok && strings.TrimSpace(st) != "" {
			return strings.ToLower(strings.TrimSpace(st))
		}
		var p struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(n.Payload, &p) == nil {
			return strings.ToLower(strings.TrimSpace(p.Status))
		}
	}
	return ""
}

// ClassedFindingsWithStatus is ClassedFindings with an optional node-ID ->
// triage-status override map (db.FindingStatusByNode). Only deliverable
// findings (confirmed/resolved/fixed/risk-accepted) seed a power; an unknown
// status (absent from both map and payload) is treated as a pure fixture.
func ClassedFindingsWithStatus(findings []*db.Node, statusByNode map[int64]string) []ClassedFinding {
	var out []ClassedFinding
	for _, n := range findings {
		if n == nil || isInactiveChainNode(n) {
			continue
		}
		var raw map[string]any
		var p struct {
			VulnClass string          `json:"vulnclass"`
			Name      string          `json:"name"`
			Summary   string          `json:"summary"`
			Evidence  json.RawMessage `json:"evidence"`
		}
		if json.Unmarshal(n.Payload, &raw) != nil || json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		st := FindingStatusOf(n, statusByNode)
		if st != "" && !db.DeliverableFindingStatus(st) {
			continue
		}
		power := FindingPowerOf(p.VulnClass, p.Summary)
		if power == nil {
			continue
		}
		text := p.Name + "\n" + p.Summary + "\n" + evidencePoC(p.Evidence)
		out = append(out, ClassedFinding{ID: n.ID, Host: extractFindingHost(raw, text), Power: power})
	}
	return out
}

// ClassedCluesFromFacts reads verified facts that say a clue (exposed key,
// working credential, exposed source) was found. Inferred, negative,
// non-observation and target-planted facts never produce a clue.
func ClassedCluesFromFacts(facts []*db.Node) []ClassedFinding {
	var out []ClassedFinding
	for _, n := range facts {
		if n == nil || isInactiveChainNode(n) {
			continue
		}
		if _, ok := isCapabilityNode(n); ok {
			continue
		}
		var p map[string]any
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if isNonObservationChainFact(n, p) || isUntrustedChainFact(n, p) {
			continue
		}
		if neg, _ := chainFactNegative(n, p); neg {
			continue
		}
		if outcome, _ := p["outcome"].(string); strings.EqualFold(strings.TrimSpace(outcome), "negative") ||
			strings.EqualFold(strings.TrimSpace(outcome), "blocked") ||
			strings.EqualFold(strings.TrimSpace(outcome), "incomplete") {
			continue
		}
		conf, _ := p["confidence"].(string)
		prov, _ := p["provenance"].(string)
		verified := strings.EqualFold(strings.TrimSpace(conf), "verified") ||
			prov == factProvenanceRecorded || prov == factProvenanceOperator
		if !verified {
			continue
		}
		summ, _ := p["summary"].(string)
		if strings.TrimSpace(summ) == "" {
			continue
		}
		if power := cluePowerOf(summ); power != nil {
			out = append(out, ClassedFinding{ID: n.ID, Host: extractFactHost(p, summ), Power: power})
		}
	}
	return out
}

// isNonObservationChainFact reports whether a fact is a ledger/derived node
// that is not an observation of the target (capability, hypothesis, gate
// constant, fingerprint, discovery coverage).
func isNonObservationChainFact(n *db.Node, p map[string]any) bool {
	if n != nil && n.State == db.StateOrigin {
		return true
	}
	if p == nil {
		return false
	}
	st, _ := p["subtype"].(string)
	switch st {
	case db.FactSubtypeCapability, db.FactSubtypeHypothesis, db.FactSubtypeGateConstant,
		db.FactSubtypeTargetFingerprint, db.FactSubtypeDiscoveryCoverage:
		return true
	}
	return false
}

func extractFactHost(p map[string]any, summ string) string {
	if h := extractFirstHost(summ); h != "" {
		return h
	}
	if p == nil {
		return ""
	}
	if scopeMap, ok := p["observation_scope"].(map[string]any); ok {
		if raw, _ := scopeMap["host"].(string); raw != "" {
			if h := normalizeChainHost(raw); h != "" {
				return h
			}
		}
	}
	for _, key := range []string{"host", "domain", "url"} {
		if raw, _ := p[key].(string); raw != "" {
			if h := normalizeChainHost(raw); h != "" {
				return h
			}
		}
	}
	return ""
}

func extractFindingHost(p map[string]any, text string) string {
	if h := extractFirstHost(text); h != "" {
		return h
	}
	if p == nil {
		return ""
	}
	for _, key := range []string{"host", "asset_host", "target_host", "domain", "url"} {
		if raw, _ := p[key].(string); raw != "" {
			if h := normalizeChainHost(raw); h != "" {
				return h
			}
		}
	}
	if scopeMap, ok := p["observation_scope"].(map[string]any); ok {
		if raw, _ := scopeMap["host"].(string); raw != "" {
			if h := normalizeChainHost(raw); h != "" {
				return h
			}
		}
	}
	if assetMap, ok := p["asset"].(map[string]any); ok {
		for _, key := range []string{"host", "domain", "url"} {
			if raw, _ := assetMap[key].(string); raw != "" {
				if h := normalizeChainHost(raw); h != "" {
					return h
				}
			}
		}
	}
	if assets, ok := p["assets"].([]any); ok {
		for _, item := range assets {
			switch v := item.(type) {
			case string:
				if h := normalizeChainHost(v); h != "" {
					return h
				}
			case map[string]any:
				for _, key := range []string{"host", "domain", "url"} {
					if raw, _ := v[key].(string); raw != "" {
						if h := normalizeChainHost(raw); h != "" {
							return h
						}
					}
				}
			}
		}
	}
	return ""
}

// ProjectedCapabilities reads what the nodes usually give as capabilities
// toward want, for CapabilityPath. The object is empty: nothing was declared.
func ProjectedCapabilities(nodes []ClassedFinding, want string, granted func(verb string, n ClassedFinding) bool) []CapabilityRef {
	var out []CapabilityRef
	for _, n := range nodes {
		if n.Power == nil {
			continue
		}
		// A finding that gives what is wanted needs no path: it has its own lead.
		if n.Power.Gadget || slices.Contains(n.Power.Verbs, want) {
			continue
		}
		for _, verb := range n.Power.Verbs {
			if granted == nil || !granted(verb, n) {
				out = append(out, CapabilityRef{ID: n.ID, Host: n.Host, Verb: verb})
			}
		}
	}
	return out
}

// ProjectedPathChain is CapabilityPathChain for a path that starts from a
// finding whose capability nobody declared: showing it is part of the step.
func ProjectedPathChain(required CapabilityRef, start ClassedFinding, path []CapabilityHop) UnlockedChain {
	c := CapabilityPathChain(required, CapabilityRef{ID: start.ID, Host: start.Host}, path)
	c.Priority = 94 // after what is really held
	c.Assumed = true
	c.Preconditions[0] = fmt.Sprintf("vuln_confirmed(%s, %s)", start.Power.Class, chainHostLabel(start.Host))
	c.NextAction = fmt.Sprintf("step 1 of %d toward %q on %q: node #%d (%s) usually gives %s, which no grant shows yet: show it and grant it, then %s; expected grant: %s",
		len(path), required.Verb, required.Object, start.ID, start.Power.Class, path[0].From, path[0].How, path[0].To)
	return c
}

// FindingLeads returns one lead per class and host for the classes without a
// rule of their own, except for the nodes a path already starts from.
func FindingLeads(nodes []ClassedFinding, onPath map[int64]bool, skip func(n ClassedFinding) bool) []UnlockedChain {
	type key struct{ rule, host string }
	at := map[key]int{}
	var out []UnlockedChain
	for _, n := range nodes {
		if n.Power == nil || n.Power.Action == "" || onPath[n.ID] || (skip != nil && skip(n)) {
			continue
		}
		k := key{n.Power.Rule(), n.Host}
		if i, ok := at[k]; ok {
			if len(out[i].EvidenceNodeIDs) < 3 {
				out[i].EvidenceNodeIDs = append(out[i].EvidenceNodeIDs, n.ID)
			}
			continue
		}
		at[k] = len(out)
		out = append(out, UnlockedChain{
			ID:       k.rule + "@" + chainHostLabel(n.Host),
			RuleID:   k.rule,
			Priority: n.Power.Priority,
			Host:     n.Host,
			Preconditions: []string{
				fmt.Sprintf("vuln_confirmed(%s, %s)", n.Power.Class, chainHostLabel(n.Host)),
			},
			NextAction:      n.Power.Action + "; expected grant: " + strings.Join(n.Power.Verbs, " or "),
			EvidenceNodeIDs: []int64{n.ID},
			Assumed:         true,
		})
	}
	return out
}

// PairLeads returns the chains that two nodes of one host open together. Nodes
// without a host are not paired: nothing says they are on the same one.
func PairLeads(nodes []ClassedFinding, skip func(p FindingPair, host string, since int64) bool) []UnlockedChain {
	newest := map[string]map[string]ClassedFinding{} // host -> class
	for _, n := range nodes {
		if n.Host == "" || n.Power == nil {
			continue
		}
		if newest[n.Host] == nil {
			newest[n.Host] = map[string]ClassedFinding{}
		}
		if n.ID > newest[n.Host][n.Power.Class].ID {
			newest[n.Host][n.Power.Class] = n
		}
	}
	hosts := make([]string, 0, len(newest))
	for host := range newest {
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)
	var out []UnlockedChain
	for _, host := range hosts {
		byClass := newest[host]
		side := func(classes []string) (ClassedFinding, bool) {
			for _, class := range classes {
				if n, ok := byClass[class]; ok {
					return n, true
				}
			}
			return ClassedFinding{}, false
		}
		for _, p := range findingPairs {
			a, okA := side(p.A)
			b, okB := side(p.B)
			if !okA || !okB || (skip != nil && skip(p, host, max(a.ID, b.ID))) {
				continue
			}
			c := UnlockedChain{RuleID: p.Rule, ID: p.Rule + "@" + host, Priority: p.Priority, Host: host, NextAction: p.Action, Pair: true}
			for _, n := range []ClassedFinding{a, b} {
				c.Preconditions = append(c.Preconditions, fmt.Sprintf("vuln_confirmed(%s, %s)", n.Power.Class, host))
				c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, n.ID)
			}
			if p.To != "" {
				c.NextAction += "; expected grant: " + p.To
			}
			out = append(out, c)
		}
	}
	return out
}

// TypedChainInput collects the exploration graph slices needed to synthesize
// deterministic typed chains: capability paths, finding leads/pairs, and
// variant sweeps.
type TypedChainInput struct {
	Facts    []*db.Node
	Findings []*db.Node
	// FindingStatus overrides the triage status by finding node ID (from
	// db.FindingStatusByNode); nil falls back to the payload status.
	FindingStatus map[int64]string
	OpenIntents   []*db.Node
	History       ChainHistory
	Routes        []db.CanonicalRoute
	Inputs        []db.CanonicalInput
	// Room caps the returned leads; 0 means maxUnlockedChains (10).
	Room int
}

// SynthesizeTypedChains returns ranked, deduplicated deterministic chain leads:
// capability paths/bridges from verified held capabilities, finding-class
// leads, finding pairs, and variant sweeps. It is pure and never mutates its
// inputs.
func SynthesizeTypedChains(in TypedChainInput) []UnlockedChain {
	open := activeChainIntents(in.OpenIntents)
	held, required, closedCaps := CollectCapabilityRefs(in.Facts)
	classed := append(ClassedFindingsWithStatus(in.Findings, in.FindingStatus), ClassedCluesFromFacts(in.Facts)...)

	hasRCEOnHost := func(host string) bool {
		if host == "" {
			return false
		}
		for _, n := range classed {
			if n.Host == host && n.Power != nil && n.Power.Class == "command-injection" {
				return true
			}
		}
		return false
	}
	settledOn := func(verb, host string, since int64) bool {
		on := func(c CapabilityRef) bool {
			h := c.HostName()
			return capabilityKind(c.Verb) == verb && (h == "" || host == "" || h == host)
		}
		return slices.ContainsFunc(held, on) || slices.ContainsFunc(closedCaps, func(c CapabilityRef) bool { return c.ID > since && on(c) })
	}
	granted := func(verb string, n ClassedFinding) bool { return settledOn(verb, n.Host, n.ID) }
	closed := func(id string, evidence []int64) bool {
		return in.History.ClosedNegative(UnlockedChain{ID: id, EvidenceNodeIDs: evidence}, in.Facts, in.Findings)
	}
	seeks := func(r CapabilityRef, host string) bool {
		return slices.ContainsFunc(open, func(node *db.Node) bool { return IntentSeeksCapability(node, r, host) })
	}

	var chains []UnlockedChain
	onPath := map[int64]bool{}
	projected := map[int64]bool{}

	// Rule 1: capability path, projected path, scoped path, and bridge.
	for _, r := range required {
		if strings.TrimSpace(r.Verb) == "" && strings.TrimSpace(r.Object) == "" {
			continue
		}
		if CapabilitySettled(r, held, closedCaps) {
			continue
		}
		if start, path := CapabilityPath(r, held, closed); len(path) > 0 {
			for _, id := range start.ProvingIDs {
				onPath[id] = true
			}
			if c := CapabilityPathChain(r, start, path); !seeks(r, c.Host) {
				chains = append(chains, c)
			}
		} else {
			want := capabilityKind(r.Verb)
			if want != "" && !settledOn(want, r.HostName(), r.ID) {
				if from, path := CapabilityPath(r, ProjectedCapabilities(classed, want, granted), closed); len(path) > 0 {
					if i := slices.IndexFunc(classed, func(n ClassedFinding) bool { return n.ID == from.ID }); i >= 0 {
						node := classed[i]
						projected[node.ID] = true
						if c := ProjectedPathChain(r, node, path); !seeks(r, c.Host) {
							chains = append(chains, c)
						}
					}
				} else if start, path := ScopedCapabilityPath(r, held, closed); len(path) > 0 {
					c := CapabilityPathChain(r, start, path)
					c.Priority = 94 // after what is held on the host itself
					if !seeks(r, c.Host) {
						chains = append(chains, c)
					}
				}
			}
		}
		if c, ok := CapabilityBridgeChain(r, held); ok && !seeks(r, c.Host) {
			chains = append(chains, c)
		}
	}

	// Rule 2: finding-class leads and finding pairs.
	openTexts := make([]string, 0, len(open))
	for _, node := range open {
		var p struct {
			Summary string `json:"summary"`
		}
		if json.Unmarshal(node.Payload, &p) == nil && p.Summary != "" {
			openTexts = append(openTexts, strings.ToLower(p.Summary))
		}
	}
	chains = append(chains, FindingLeads(classed, projected, func(n ClassedFinding) bool {
		if hasRCEOnHost(n.Host) || slices.ContainsFunc(n.Power.Verbs, func(verb string) bool { return granted(verb, n) }) {
			return true
		}
		for _, txt := range openTexts {
			if n.Host != "" && !strings.Contains(txt, n.Host) {
				continue
			}
			if n.Power.vc != nil && n.Power.vc.MatchString(classWordsReplacer.Replace(txt)) {
				return true
			}
		}
		return false
	})...)
	chains = append(chains, PairLeads(classed, func(p FindingPair, host string, since int64) bool {
		return p.To != "act_as_admin" && hasRCEOnHost(host) || p.To != "" && settledOn(p.To, host, since)
	})...)

	// Rule 3: variant sweeps on sibling routes of confirmed findings.
	room := in.Room
	if room <= 0 {
		room = maxUnlockedChains
	}
	sweepRoom := room - len(chains)
	if sweepRoom > 0 {
		chains = append(chains, GenerateVariantSweeps(VariantSweepInput{
			Findings: in.Findings, Facts: in.Facts,
			FindingStatus: in.FindingStatus,
			Routes:        SweepRoutesFromCanonical(in.Routes, in.Inputs),
			OpenIntents:   open, History: in.History, Room: sweepRoom,
		})...)
	}

	for i := range chains {
		if chains[i].ID == "" {
			chains[i].ID = chains[i].RuleID + "@" + chainHostLabel(chains[i].Host)
		}
	}
	// The path says more than the rule of the finding class it starts from.
	chains = slices.DeleteFunc(chains, func(c UnlockedChain) bool {
		if !c.Pair && len(c.EvidenceNodeIDs) > 0 && !slices.ContainsFunc(c.EvidenceNodeIDs, func(id int64) bool {
			return !onPath[id] || !slices.ContainsFunc(in.Findings, func(n *db.Node) bool { return n != nil && n.ID == id })
		}) {
			return true
		}
		return ChainSuppressed(c, open, in.Facts, in.Findings, in.History)
	})

	slices.SortFunc(chains, func(a, b UnlockedChain) int {
		return cmp.Or(
			cmp.Compare(b.Priority, a.Priority),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Host, b.Host),
			cmp.Compare(a.NextAction, b.NextAction),
		)
	})
	// Deduplicate by ID while keeping the best-ranked entry.
	seen := map[string]bool{}
	chains = slices.DeleteFunc(chains, func(c UnlockedChain) bool {
		if seen[c.ID] {
			return true
		}
		seen[c.ID] = true
		return false
	})
	if len(chains) > room {
		paths, others := 0, 0
		for _, c := range chains {
			if c.RuleID == chainRuleCapabilityPath {
				paths++
			} else {
				others++
			}
		}
		maxPaths := min(maxUnlockedChainPaths, room)
		pathShare := room - min(others, room-maxPaths)
		if paths > pathShare {
			kept := make([]UnlockedChain, 0, room)
			usedPaths := 0
			for _, c := range chains {
				if c.RuleID == chainRuleCapabilityPath {
					if usedPaths >= pathShare {
						continue
					}
					usedPaths++
				}
				kept = append(kept, c)
			}
			chains = kept
		}
		if len(chains) > room {
			chains = chains[:room]
		}
	}
	return chains
}
