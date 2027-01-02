package server

import (
	"log"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	pgdb "obsidra/db"
	"obsidra/traffic"
)

// uaSuffixRegex finds the token a program requires appended to the User-Agent, e.g.
// "Append the string `(h1)` to your user-agent" or "User-Agent: [..] (h1)".
var uaSuffixRegex = regexp.MustCompile(`\(([A-Za-z0-9_-]{1,16})\)`)

// parseRequiredUASuffix extracts the program-required User-Agent suffix from a task
// description. Empty means the program states no suffix rule.
func parseRequiredUASuffix(description string) string {
	lines := strings.Split(description, "\n")
	for _, line := range lines {
		low := strings.ToLower(line)
		if !strings.Contains(low, "user-agent") && !strings.Contains(low, "user agent") {
			continue
		}
		if m := uaSuffixRegex.FindStringSubmatch(line); len(m) > 1 {
			return "(" + m[1] + ")"
		}
	}
	// The rule sometimes spans lines (heading "Header:" then the append instruction).
	if idx := strings.Index(strings.ToLower(description), "append the string"); idx >= 0 {
		window := description[idx:]
		if end := strings.IndexByte(window, '\n'); end > 0 {
			window = window[:end]
		}
		if m := uaSuffixRegex.FindStringSubmatch(window); len(m) > 1 {
			return "(" + m[1] + ")"
		}
	}
	return ""
}

// policyConstraint is one program-rule-derived operation constraint.
type policyConstraint struct {
	Kind string
	Text string
}

var policyConstraintRules = []struct {
	re   *regexp.Regexp
	text string
}{
	{regexp.MustCompile(`(?i)denial[- ]of[- ]service|\bstress test|\bdos\b`),
		"Denial-of-service, stress, or availability testing is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)brute[- ]?forc|credential[- ]?stuff`),
		"Brute-force or credential-stuffing activity is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)social engineer`),
		"Social engineering of staff or users is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)physical (?:access|testing|security)`),
		"Physical testing or access is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)\b(?:malware|ransomware|backdoor)\b`),
		"Malware, ransomware, or backdoor deployment is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)\b(?:spam\w*|phishing)\b`),
		"Spam or phishing activity is prohibited by the program policy."},
	{regexp.MustCompile(`(?i)(?:medical|clinical) (?:professional|staff|provider)`),
		"Interaction with clinicians, medical staff, or real patients is prohibited by the program policy."},
}

// policyProhibitionCue marks a sentence as a program rule, so "(h1) in the UA" or scope
// prose never turns into an operation constraint.
var policyProhibitionCue = regexp.MustCompile(`(?i)\b(?:do not|don't|must not|may not|prohibited|forbidden|not allowed|cannot)\b`)

// parsePolicyConstraints extracts the operation constraints a bug-bounty policy states in
// the task description (no DoS/brute force/social engineering/physical/…). These become
// task_constraints so planner and worker prompts frame the exploration boundary instead of
// agents discovering the rules mid-run.
func parsePolicyConstraints(description string) []policyConstraint {
	sentences := policySentenceSplit.Split(description, -1)
	seen := map[string]bool{}
	out := make([]policyConstraint, 0, 4)
	for _, sentence := range sentences {
		if !policyProhibitionCue.MatchString(sentence) {
			continue
		}
		for _, rule := range policyConstraintRules {
			if seen[rule.text] || !rule.re.MatchString(sentence) {
				continue
			}
			seen[rule.text] = true
			out = append(out, policyConstraint{Kind: "deny", Text: rule.text})
		}
	}
	out = append(out, parseOutOfScopeClasses(description, seen)...)
	return out
}

var outOfScopeHeading = regexp.MustCompile(`(?i)^#+\s*out[ -]?of[ -]?scope`)
var policyBullet = regexp.MustCompile(`^\s*[-*+]\s+(.+)$`)

// parseOutOfScopeClasses turns the program's explicit out-of-scope class list into deny
// constraints, so agents stop treating e.g. APK-manifest findings as reportable.
func parseOutOfScopeClasses(description string, seen map[string]bool) []policyConstraint {
	var out []policyConstraint
	inSection := false
	for _, line := range strings.Split(description, "\n") {
		if outOfScopeHeading.MatchString(strings.TrimSpace(line)) {
			inSection = true
			continue
		}
		if !inSection {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || outOfScopeHeading.MatchString(trimmed) {
			break // next section
		}
		m := policyBullet.FindStringSubmatch(line)
		if len(m) < 2 {
			continue
		}
		text := strings.TrimSpace(m[1])
		if len(text) > 220 {
			text = text[:220] + "…"
		}
		label := "Out of scope by program policy: " + text
		if seen[label] {
			continue
		}
		seen[label] = true
		out = append(out, policyConstraint{Kind: "deny", Text: label})
		if len(out) >= 15 {
			break
		}
	}
	return out
}

var policySentenceSplit = regexp.MustCompile(`[.!?\n]+`)

// seedPolicyConstraints persists the description's program rules for a task at launch
// AND wires deterministic runtime enforcement (out-of-scope host exclusions, mandatory
// researcher headers, and per-host rate limits on the capture proxy).
func (s *Server) seedPolicyConstraints(t *Task) {
	seedPolicyConstraintsForTask(t)
	if s != nil && s.m != nil {
		applyTaskPolicyRuntime(s.m.pg, s.m.assets, s.m.traffic, t)
	}
}

// seedPolicyConstraintsForTask is the shared, idempotent backfill used both at task
// launch and when an existing task is reloaded after a restart, so rules stated only in
// the description reach running hunts too.
func seedPolicyConstraintsForTask(t *Task) {
	if t == nil || t.Store == nil {
		return
	}
	parsed := parsePolicyConstraints(t.Description)
	if len(parsed) == 0 {
		return
	}
	existing, err := t.Store.ListConstraints()
	if err != nil {
		log.Printf("[policy] task %s: list constraints: %v", t.ID, err)
		return
	}
	have := make(map[string]bool, len(existing))
	for _, c := range existing {
		have[c.Text] = true
	}
	added := 0
	for _, pc := range parsed {
		if have[pc.Text] {
			continue
		}
		if _, err := t.Store.AddConstraint(pc.Kind, pc.Text, "system"); err != nil {
			log.Printf("[policy] task %s: add constraint: %v", t.ID, err)
			continue
		}
		added++
	}
	if added > 0 {
		log.Printf("[policy] task %s: added %d program-policy constraint(s) from the description", t.ID, added)
	}
}

// uaPolicy is the parsed program User-Agent rule. Literal is a fixed token from the
// description (K Health "(h1)"); UsernamePlaceholder means the policy asks for the
// researcher's HackerOne username instead.
type uaPolicy struct {
	Literal             string
	UsernamePlaceholder bool
}

var uaUsernamePlaceholderRe = regexp.MustCompile(`(?i)[\(\[\{<]\s*(?:your[ _-]?)?(?:hackerone[ _-]?)?(?:user[ _-]?name|handle|researcher|your[ _-]?name)\s*[\)\]\}>]`)

// parseUAPolicy distinguishes a literal suffix from a username placeholder. A policy
// that says "append your HackerOne username" must never be satisfied with the literal
// text "(username)".
func parseUAPolicy(description string) uaPolicy {
	lines := strings.Split(description, "\n")
	for _, line := range lines {
		low := strings.ToLower(line)
		if !strings.Contains(low, "user-agent") && !strings.Contains(low, "user agent") {
			continue
		}
		if uaUsernamePlaceholderRe.MatchString(line) || strings.Contains(low, "username") || strings.Contains(low, "user name") || strings.Contains(low, "your handle") {
			return uaPolicy{UsernamePlaceholder: true}
		}
		if m := uaSuffixRegex.FindStringSubmatch(line); len(m) > 1 {
			token := strings.ToLower(m[1])
			switch token {
			case "username", "yourusername", "your-username", "your_username", "h1username",
				"h1-username", "h1_username", "handle", "researcher", "name", "yourname":
				return uaPolicy{UsernamePlaceholder: true}
			}
			return uaPolicy{Literal: "(" + m[1] + ")"}
		}
	}
	// Rule may span lines ("Append the string ..." then a User-Agent example).
	if idx := strings.Index(strings.ToLower(description), "append the string"); idx >= 0 {
		window := description[idx:]
		if end := strings.IndexByte(window, '\n'); end > 0 {
			window = window[:end]
		}
		if m := uaSuffixRegex.FindStringSubmatch(window); len(m) > 1 {
			return uaPolicy{Literal: "(" + m[1] + ")"}
		}
	}
	return uaPolicy{}
}

// hackeroneUsername returns the configured researcher username used to satisfy
// username-placeholder UA policies. Empty means unknown: callers must fail closed.
func hackeroneUsername(pg *pgdb.DB) string {
	if pg != nil {
		// Explicit override, then the HackerOne program identity the platform already
		// stores (programs.hackerone.username), then the derived researcher email alias
		// (bugdotexe@wearehackerone.com / bugdotexe+tag@...).
		for _, key := range []string{"hackerone_username", "programs.hackerone.username"} {
			if v, ok, _ := pg.GetSetting(key); ok {
				if u := sanitizeHackeroneUsername(v); u != "" {
					return u
				}
			}
		}
		if v, ok, _ := pg.GetSetting("test_email.researcher_alias"); ok {
			if u := usernameFromResearcherAlias(v); u != "" {
				return u
			}
		}
	}
	if u := sanitizeHackeroneUsername(os.Getenv("OBSIDRA_HACKERONE_USERNAME")); u != "" {
		return u
	}
	return ""
}

// usernameFromResearcherAlias extracts the HackerOne username from a researcher alias
// address: "bugdotexe+task123@wearehackerone.com" -> "bugdotexe".
func usernameFromResearcherAlias(alias string) string {
	local := strings.TrimSpace(alias)
	if at := strings.IndexByte(local, '@'); at >= 0 {
		local = local[:at]
	}
	if plus := strings.IndexByte(local, '+'); plus >= 0 {
		local = local[:plus]
	}
	return sanitizeHackeroneUsername(local)
}

func sanitizeHackeroneUsername(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "(")
	v = strings.TrimSuffix(v, ")")
	for _, r := range v {
		if !(r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return ""
		}
	}
	return v
}

// resolveTaskUASuffix resolves the policy to a wire-ready suffix. A username rule with
// no configured username resolves to "" (and logs), never to a placeholder literal.
func resolveTaskUASuffix(pg *pgdb.DB, description string) string {
	pol := parseUAPolicy(description)
	if pol.Literal != "" {
		return pol.Literal
	}
	if !pol.UsernamePlaceholder {
		return ""
	}
	user := hackeroneUsername(pg)
	if user == "" {
		log.Printf("[policy] User-Agent rule requires the HackerOne username but none is configured (set hackerone_username or OBSIDRA_HACKERONE_USERNAME); omitting the suffix rather than sending a placeholder")
		return ""
	}
	return "(" + user + ")"
}

var (
	oosAssetsHeadingRe  = regexp.MustCompile(`(?i)^[#*\s]*out[- ]of[- ]scope\s+(?:assets|domains|products|urls|websites|applications?)\b`)
	oosInScopeHeadingRe = regexp.MustCompile(`(?i)^[#*\s]*in[- ]scope(?:\s*$|[\s:#*])`)
	oosNumberedBulletRe = regexp.MustCompile(`^\d{1,3}[.)]\s+`)
	oosMarkdownLinkRe   = regexp.MustCompile(`^\[([^\]]+)\]\([^)]*\)$`)
	oosHostTokenRe      = regexp.MustCompile(`^(?:\*\.)?([a-z0-9*](?:[a-z0-9*-]{0,61}[a-z0-9*])?(?:\.[a-z0-9*](?:[a-z0-9*-]{0,61}[a-z0-9*])?)+)$`)
	policyReqPerSecRe   = regexp.MustCompile(`(?i)\b(\d+(?:\.\d+)?)\s*(?:requests?|reqs?)\s*(?:/|per\s+)(?:s|sec|second)\b`)
	policyReqPerMinRe   = regexp.MustCompile(`(?i)\b(\d+(?:\.\d+)?)\s*(?:requests?|reqs?)\s*(?:/|per\s+)(?:m|min|minute)\b`)
	// Bare `HackerOne:` is the header Stripchat (and some other programs) require;
	// keep the X-HackerOne alternatives first so `X-HackerOne:` is never truncated
	// to the bare `HackerOne` match.
	policyHeaderKeyRe = regexp.MustCompile(`(?i)\b(X-HackerOne(?:-Research)?|X-Bugcrowd|X-Intigriti|X-YesWeHack|HackerOne)\s*:\s*([^\s,;."')]+)`)
	policyH1UserAgent = regexp.MustCompile(`(?i)User-Agent\s*:\s*HackerOne/([^\s,;."')]+)`)
)

// oosPathRule is a path-scoped out-of-scope exclusion such as
// https://stripchat.com/wiki or https://stripchat.com/page*. It must never be
// flattened into a host-wide exclusion for the whole domain.
type oosPathRule struct {
	Host    string
	Pattern string
}

// parseOutOfScopeRules extracts explicit out-of-scope entries from an
// "Out-of-scope assets" section. Host entries and path-scoped entries are kept
// separate so a rule for https://host/wiki does not exclude every subdomain of
// host.
func parseOutOfScopeRules(description string) (hosts []string, paths []oosPathRule, packages []string) {
	seenHost := map[string]bool{}
	seenPath := map[string]bool{}
	seenPkg := map[string]bool{}
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if m := oosHostTokenRe.FindStringSubmatch(h); len(m) > 1 && !seenHost[m[1]] {
			seenHost[m[1]] = true
			hosts = append(hosts, m[1])
		}
	}
	addPath := func(host, pattern string) {
		if pattern == "" || pattern == "/" {
			return
		}
		if pathHost, ok := oosPathHost(host); ok {
			key := pathHost + pattern
			if !seenPath[key] {
				seenPath[key] = true
				paths = append(paths, oosPathRule{Host: pathHost, Pattern: pattern})
			}
		}
	}
	addPkg := func(pkg string) {
		pkg = strings.ToLower(strings.TrimSpace(pkg))
		if pkg != "" && !seenPkg[pkg] {
			seenPkg[pkg] = true
			packages = append(packages, pkg)
		}
	}
	inOOS := false
	for _, rawLine := range strings.Split(description, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if oosAssetsHeadingRe.MatchString(trimmed) {
			inOOS = true
			continue
		}
		if !inOOS {
			continue
		}
		if trimmed == "" || oosInScopeHeadingRe.MatchString(trimmed) || strings.HasPrefix(trimmed, "#") {
			if len(hosts) > 0 || len(paths) > 0 || len(packages) > 0 ||
				strings.HasPrefix(trimmed, "#") || oosInScopeHeadingRe.MatchString(trimmed) {
				break
			}
			continue
		}
		raw := normalizeOOSEntry(trimmed)
		if raw == "" {
			continue
		}
		// Mobile package/bundle ids (com.paypal.here, com.paypal.herehd) are
		// not hostnames; keep them in a separate package namespace.
		if isOutOfScopePackage(raw) {
			pkg := strings.ToLower(raw)
			addPkg(pkg)
			// A hostname like app.example.com has a reverse-DNS-looking first
			// label; keep the package interpretation but also enforce it as a
			// host so the web asset is never left unblocked.
			if oosPackageAlsoHost(pkg) {
				addHost(pkg)
			}
			continue
		}
		// URL entries with a path are path-scoped exclusions. Only the host is
		// extracted from bare-host entries.
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" && (u.Scheme == "http" || u.Scheme == "https") {
			host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			p := u.Path
			if isOutOfScopePackage(host) {
				addPkg(host)
				addPath(host, p)
				if oosPackageAlsoHost(host) {
					addHost(host)
				}
				continue
			}
			if p == "" || p == "/" {
				addHost(host)
				continue
			}
			addPath(host, p)
			continue
		}
		// Scheme-less host/path entries are also path-scoped.
		if slash := strings.IndexByte(raw, '/'); slash > 0 {
			host := strings.ToLower(strings.TrimSuffix(raw[:slash], "."))
			p := raw[slash:]
			addPath(host, p)
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://"), "."))
		addHost(host)
	}
	return hosts, paths, packages
}

// normalizeOOSEntry strips common Markdown list/emphasis/link syntax and any
// query/fragment suffix so an OOS entry like "- **payments.example.com**" or
// "1. [admin.example.com](https://...)" parses the same as a bare host.
func normalizeOOSEntry(trimmed string) string {
	s := strings.TrimSpace(trimmed)
	for {
		changed := false
		for _, pref := range []string{"- ", "+ ", "• ", "* "} {
			if strings.HasPrefix(s, pref) {
				s = strings.TrimSpace(s[len(pref):])
				changed = true
				break
			}
		}
		if !changed {
			if m := oosNumberedBulletRe.FindString(s); m != "" {
				s = strings.TrimSpace(s[len(m):])
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	for _, wrap := range []string{"**", "__", "`", "*"} {
		if strings.HasPrefix(s, wrap) && strings.HasSuffix(s, wrap) && len(s) > 2*len(wrap) {
			s = strings.TrimSpace(s[len(wrap) : len(s)-len(wrap)])
		}
	}
	if m := oosMarkdownLinkRe.FindStringSubmatch(s); len(m) > 1 {
		s = strings.TrimSpace(m[1])
	}
	if idx := strings.IndexAny(s, " \t[("); idx > 0 {
		s = s[:idx]
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}

// oosPathHost keeps a leading "*." wildcard for path-scoped rules. Host-only
// rules intentionally store the base domain (which covers subdomains), but a
// path rule on *.example.com must not become an exact example.com path rule.
func oosPathHost(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	wildcard := strings.HasPrefix(host, "*.")
	if wildcard {
		host = strings.TrimPrefix(host, "*.")
	}
	m := oosHostTokenRe.FindStringSubmatch(host)
	if len(m) < 2 {
		return "", false
	}
	if wildcard {
		return "*." + m[1], true
	}
	return m[1], true
}

// parseOutOfScopeHosts returns only host-scoped exclusions. Path-scoped rules
// are returned by parseOutOfScopePaths and enforced separately.
func parseOutOfScopeHosts(description string) []string {
	hosts, _, _ := parseOutOfScopeRules(description)
	return hosts
}

// parseOutOfScopePaths returns path-scoped exclusions (for example
// https://stripchat.com/wiki -> host=stripchat.com, pattern=/wiki).
func parseOutOfScopePaths(description string) []oosPathRule {
	_, paths, _ := parseOutOfScopeRules(description)
	return paths
}

// parseOutOfScopePackages returns mobile package/bundle ids excluded by the
// program policy.
func parseOutOfScopePackages(description string) []string {
	_, _, packages := parseOutOfScopeRules(description)
	return packages
}

// parseProgramScopeExclusion classifies one company_program_scope identifier as
// a host, path-scoped host/path rule, or mobile package rule. Path-scoped
// program entries must never become host-wide exclusions.
func parseProgramScopeExclusion(ident string) (kind, value string) {
	raw := strings.TrimSpace(ident)
	low := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(low, "https://"):
		raw = raw[len("https://"):]
	case strings.HasPrefix(low, "http://"):
		raw = raw[len("http://"):]
	}
	if raw == "" {
		return "", ""
	}
	if u, err := url.Parse("https://" + raw); err == nil && u.Hostname() != "" {
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if isOutOfScopePackage(host) {
			return "package", "pkg:" + host
		}
		if p := u.Path; p != "" && p != "/" {
			if pathHost, ok := oosPathHost(host); ok {
				return "path", pathHost + p
			}
		}
		host = strings.TrimPrefix(host, "*.")
		if m := oosHostTokenRe.FindStringSubmatch(host); len(m) > 1 {
			return "host", m[1]
		}
		return "", ""
	}
	if isOutOfScopePackage(raw) {
		return "package", "pkg:" + strings.ToLower(raw)
	}
	if slash := strings.IndexByte(raw, '/'); slash > 0 {
		host := strings.ToLower(strings.TrimSuffix(raw[:slash], "."))
		p := raw[slash:]
		if p != "" && p != "/" {
			if pathHost, ok := oosPathHost(host); ok {
				return "path", pathHost + p
			}
		}
	}
	host := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(raw, ".")), "*.")
	if m := oosHostTokenRe.FindStringSubmatch(host); len(m) > 1 {
		return "host", m[1]
	}
	return "", ""
}

// taskPackageExcluded checks whether app is a mobile package explicitly listed
// as out-of-scope for the task.
func (s *Server) taskPackageExcluded(taskID int64, app string) (bool, string) {
	if s == nil || s.m == nil || taskID <= 0 {
		return false, ""
	}
	app = strings.TrimSpace(app)
	assets := s.m.Assets()
	if assets == nil {
		return false, ""
	}
	for _, candidate := range packageCandidatesFromApp(app) {
		excluded, reason, err := assets.TaskExcludesPackage(taskID, candidate)
		if err != nil {
			// Scope gates fail closed on a lookup error.
			return true, "package exclusion lookup failed: " + err.Error()
		}
		if excluded {
			return true, reason
		}
	}
	return false, ""
}

// packageCandidatesFromApp extracts package/bundle identifiers from the shapes
// the mobile tools accept: a bare package id, pkg:<id>, a Play Store URL with
// ?id=, or an APK/IPA path/URL whose basename is the package id.
func packageCandidatesFromApp(app string) []string {
	app = strings.TrimSpace(app)
	if app == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, "pkg:")
		if s != "" && isOutOfScopePackage(s) && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	trimmed := strings.TrimPrefix(strings.TrimPrefix(app, "pkg:"), "PKG:")
	add(strings.Trim(trimmed, "/"))
	if u, err := url.Parse(app); err == nil {
		if id := strings.TrimSpace(u.Query().Get("id")); id != "" {
			add(id)
		}
		base := u.Path
		if i := strings.LastIndexAny(base, `/\`); i >= 0 {
			base = base[i+1:]
		}
		for _, ext := range []string{".apk", ".ipa", ".aab"} {
			if strings.HasSuffix(strings.ToLower(base), ext) {
				add(base[:len(base)-len(ext)])
				break
			}
		}
	}
	// Local APK path without a URL scheme.
	base := app
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	for _, ext := range []string{".apk", ".ipa", ".aab"} {
		if strings.HasSuffix(strings.ToLower(base), ext) {
			add(base[:len(base)-len(ext)])
			break
		}
	}
	return out
}

var oosPackagePrefixes = map[string]bool{
	"com": true, "org": true, "net": true, "io": true, "app": true,
	"cn": true, "co": true, "uk": true, "de": true, "jp": true, "fr": true,
	"au": true, "ca": true, "in": true, "br": true, "ru": true, "ch": true,
	"se": true, "nl": true, "es": true, "it": true, "pl": true, "kr": true,
	"tw": true, "hk": true, "sg": true, "me": true, "tv": true, "us": true,
	"eu": true, "edu": true, "gov": true, "biz": true, "info": true, "xyz": true,
	"cloud": true, "tech": true, "online": true, "site": true, "ai": true,
	"dev": true, "test": true, "example": true,
}

// hostLikeTLDs are endings that make a dotted token far more likely to be a
// web hostname than a reverse-DNS mobile package. A weak first label (app, io,
// de, ...) plus one of these endings is parsed as a host/path, not a package;
// strong reverse-DNS prefixes (com/org/net/co/edu/gov) ending in a TLD are
// enforced in both namespaces (see oosPackageAlsoHost).
var hostLikeTLDs = map[string]bool{
	"com": true, "org": true, "net": true, "io": true, "app": true,
	"cn": true, "co": true, "uk": true, "de": true, "jp": true, "fr": true,
	"au": true, "ca": true, "in": true, "br": true, "ru": true, "ch": true,
	"se": true, "nl": true, "es": true, "it": true, "pl": true, "kr": true,
	"tw": true, "hk": true, "sg": true, "me": true, "tv": true, "us": true,
	"eu": true, "edu": true, "gov": true, "biz": true, "info": true, "xyz": true,
	"cloud": true, "tech": true, "online": true, "site": true, "ai": true,
	"dev": true, "test": true, "example": true,
}

var strongPackagePrefixes = map[string]bool{
	"com": true, "org": true, "net": true, "co": true, "edu": true, "gov": true,
}

// isOutOfScopePackage recognizes a reverse-DNS mobile package id without
// mistaking ordinary web hostnames (www.example.com, braintree.com) for one.
func isOutOfScopePackage(raw string) bool {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" || strings.ContainsAny(raw, "/:@?[] \t") {
		return false
	}
	parts := strings.Split(raw, ".")
	if len(parts) < 3 || !oosPackagePrefixes[parts[0]] {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-' && r != '*' {
				return false
			}
		}
	}
	if hostLikeTLDs[parts[len(parts)-1]] && !strongPackagePrefixes[parts[0]] {
		return false
	}
	return true
}

// oosPackageAlsoHost reports whether a package-shaped identifier ends in a
// common TLD and could equally be a web hostname (app.example.com,
// com.example.app). Those ambiguous entries must be enforced in both namespaces
// rather than silently treated as package-only and leaving the web host open.
func oosPackageAlsoHost(pkg string) bool {
	pkg = strings.ToLower(strings.TrimSpace(pkg))
	parts := strings.Split(pkg, ".")
	if len(parts) < 2 {
		return false
	}
	return hostLikeTLDs[parts[len(parts)-1]]
}

// parsePolicyRateLimitRPS extracts the strictest explicit request rate limit from a
// task description or constraint set (in requests per second). Returns 0 if none stated.
func parsePolicyRateLimitRPS(text string) float64 {
	best := 0.0
	consider := func(rps float64) {
		if rps <= 0 {
			return
		}
		if best == 0 || rps < best {
			best = rps
		}
	}
	for _, m := range policyReqPerSecRe.FindAllStringSubmatch(text, -1) {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil && v > 0 {
			consider(v)
		}
	}
	for _, m := range policyReqPerMinRe.FindAllStringSubmatch(text, -1) {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil && v > 0 {
			consider(v / 60.0)
		}
	}
	return best
}

// parseRequiredPolicyHeaders extracts mandatory researcher identification headers
// (X-HackerOne, X-HackerOne-Research, User-Agent: HackerOne/<handle>, etc.) and resolves
// placeholders using the operator's configured HackerOne handle. Never emits placeholders.
func parseRequiredPolicyHeaders(pg *pgdb.DB, text string) map[string]string {
	user := hackeroneUsername(pg)
	headers := map[string]string{}

	resolveVal := func(raw string) string {
		clean := strings.TrimSpace(raw)
		low := strings.ToLower(clean)
		if strings.Contains(clean, "<") || strings.Contains(clean, ">") ||
			strings.Contains(clean, "{") || strings.Contains(clean, "[") ||
			strings.Contains(low, "handle") || strings.Contains(low, "username") || strings.Contains(low, "researcher") {
			return user
		}
		return clean
	}

	for _, m := range policyHeaderKeyRe.FindAllStringSubmatch(text, -1) {
		key := strings.TrimSpace(m[1])
		val := resolveVal(m[2])
		if key != "" && val != "" {
			headers[key] = val
		}
	}
	if m := policyH1UserAgent.FindStringSubmatch(text); len(m) > 1 {
		if val := resolveVal(m[1]); val != "" {
			headers["User-Agent"] = "HackerOne/" + val
		}
	}
	return headers
}

// taskPolicyCorpus is the text used for program-policy extraction: the task
// description plus any operation constraints persisted for it.
func taskPolicyCorpus(t *Task) string {
	if t == nil {
		return ""
	}
	var corpus strings.Builder
	corpus.WriteString(t.Description)
	if t.Store != nil {
		if cs, cerr := t.Store.ListConstraints(); cerr == nil {
			for _, c := range cs {
				corpus.WriteByte('\n')
				corpus.WriteString(c.Text)
			}
		}
	}
	return corpus.String()
}

// resolveTaskPolicyHeaders returns the mandatory researcher headers for a task,
// resolved against the operator's configured HackerOne handle.
func resolveTaskPolicyHeaders(pg *pgdb.DB, t *Task) map[string]string {
	if t == nil {
		return nil
	}
	return parseRequiredPolicyHeaders(pg, taskPolicyCorpus(t))
}

// applyTaskPolicyRuntime enforces deterministic runtime policies for a task:
//  1. Syncs explicit out-of-scope hostnames from description + linked company programs
//     into task_scope_exclusion (hard-blocked by the guard even in warn mode).
//  2. Registers mandatory researcher headers & per-host RPS caps on the recording proxy
//     for all of the task's authorized scope hosts.
func applyTaskPolicyRuntime(pg *pgdb.DB, assets *pgdb.AssetStore, tr *traffic.Traffic, t *Task) {
	if t == nil {
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tid <= 0 {
		return
	}

	// 1. Sync explicit out-of-scope hosts into task_scope_exclusion.
	if assets != nil {
		var policyKeep []string
		for _, host := range parseOutOfScopeHosts(t.Description) {
			_ = assets.AddScopeExclusion(tid, host, "description out-of-scope asset", "policy")
			policyKeep = append(policyKeep, strings.ToLower(host))
		}
		for _, rule := range parseOutOfScopePaths(t.Description) {
			_ = assets.AddScopeExclusion(tid, rule.Host+rule.Pattern, "description out-of-scope path", "policy")
			policyKeep = append(policyKeep, strings.ToLower(rule.Host+rule.Pattern))
		}
		for _, pkg := range parseOutOfScopePackages(t.Description) {
			rule := "pkg:" + pkg
			_ = assets.AddScopeExclusion(tid, rule, "description out-of-scope package", "policy")
			policyKeep = append(policyKeep, rule)
		}
		// Drop stale policy rows left by an older parser (for example a root
		// domain created from a path-scoped URL) so existing tasks recover on reload.
		_ = assets.PruneDescriptionScopeExclusions(tid, policyKeep)
		if pg != nil {
			// Also sync any non-submission-eligible program assets for associated companies.
			rows, qerr := pg.Query(`
SELECT DISTINCT cps.identifier
FROM task_scope ts
JOIN company_programs cp ON cp.company_id = ts.company_id
JOIN company_program_scope cps ON cps.company_program_id = cp.id
WHERE ts.task_id = $1 AND ts.kind = 'company' AND cps.eligible_for_submission = false`, tid)
			if qerr == nil {
				programKeep := []string{}
				for rows.Next() {
					var ident string
					if rows.Scan(&ident) == nil {
						kind, value := parseProgramScopeExclusion(ident)
						if value == "" {
							continue
						}
						reason := "program out-of-scope exclusion (" + ident + ")"
						switch kind {
						case "path":
							reason = "program out-of-scope path (" + ident + ")"
						case "package":
							reason = "program out-of-scope package (" + ident + ")"
						}
						_ = assets.AddScopeExclusion(tid, value, reason, "program")
						programKeep = append(programKeep, strings.ToLower(value))
						if kind == "package" && oosPackageAlsoHost(strings.TrimPrefix(value, "pkg:")) {
							host := strings.TrimPrefix(value, "pkg:")
							_ = assets.AddScopeExclusion(tid, host, "program out-of-scope host ("+ident+")", "program")
							programKeep = append(programKeep, strings.ToLower(host))
						}
					}
				}
				rows.Close()
				_ = assets.PruneProgramScopeExclusions(tid, programKeep)
			}
		}
	}

	// 2. Wire mandatory headers & per-task rate limits into the recording proxy (:8788).
	if tr == nil || assets == nil {
		return
	}
	fullText := taskPolicyCorpus(t)
	rps := parsePolicyRateLimitRPS(fullText)
	headers := parseRequiredPolicyHeaders(pg, fullText)
	if rps <= 0 && len(headers) == 0 {
		return
	}
	scopeRows, serr := assets.ListTaskScope(tid)
	if serr != nil {
		return
	}
	pol := traffic.HostTrafficPolicy{
		MaxRPS:                       rps,
		RequiredHeaders:              headers,
		ForceOverrideIdentityHeaders: strings.EqualFold(strings.TrimSpace(t.AccountIdentity), "researcher_alias"),
	}
	registered := 0
	for _, r := range scopeRows {
		dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Domain), "."))
		if dom == "" {
			continue
		}
		// TR-13: register under the owning task so task teardown can remove
		// exactly this task's policies via ClearHostPoliciesForTask.
		if r.Kind == "root_domain" {
			tr.SetHostPolicyForTask(tid, "*."+dom, pol)
		} else {
			tr.SetHostPolicyForTask(tid, dom, pol)
		}
		registered++
	}
	if registered > 0 {
		log.Printf("[policy] task %d wired runtime traffic policy onto %d scope host(s): max_rps=%.2f required_headers=%d",
			tid, registered, rps, len(headers))
	}
}

// refreshTaskPolicyRuntime reapplies a task's program-policy headers and rate
// limits, for example after the operator changes hackerone_username or resumes
// a task whose cached agent prompts predate the change.
func (s *Server) refreshTaskPolicyRuntime(t *Task) {
	if s == nil || s.m == nil || t == nil {
		return
	}
	applyTaskPolicyRuntime(s.m.pg, s.m.assets, s.m.traffic, t)
}

// reapplyTaskPolicyRuntimes refreshes every loaded task after a setting that
// affects program-policy resolution changes. Agent bundles are invalidated so
// the next planner/worker run receives the resolved handle in its prompt.
func (s *Server) reapplyTaskPolicyRuntimes() {
	if s == nil || s.m == nil {
		return
	}
	for _, t := range s.m.List() {
		s.refreshTaskPolicyRuntime(t)
	}
	s.invalidateTaskAgents()
}
