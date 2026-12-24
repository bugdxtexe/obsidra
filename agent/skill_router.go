package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"obsidra/db"
	"obsidra/pathguard"
)

var (
	skillRootMu      sync.RWMutex
	skillRoot        string
	skillCatalogRoot string
	skillCatalogSig  string
	skillCatalogIdx  []skillCatalogMeta
)

type skillCatalogMeta struct {
	Slug     string
	Haystack string // lowercased slug + name + description + tags/aliases
}

// SetSkillRoot configures the root directory containing Obsidra's offensive skills
// (each as <root>/<slug>/SKILL.md) so workers receive relevant skill playbooks
// automatically instead of relying on voluntary Skill tool calls.
func SetSkillRoot(dir string) {
	skillRootMu.Lock()
	skillRoot = strings.TrimSpace(dir)
	skillCatalogRoot = ""
	skillCatalogSig = ""
	skillCatalogIdx = nil
	skillRootMu.Unlock()
}

func currentSkillRoot() string {
	skillRootMu.RLock()
	defer skillRootMu.RUnlock()
	return skillRoot
}

// readSkillMDConfined reads <root>/<slug>/SKILL.md only when the slug
// directory stays under root and SKILL.md stays under that directory, so a
// planted symlink cannot make the router digest text from outside the skill
// catalog. A SKILL.md symlink whose target stays inside its own skill
// directory is permitted.
func readSkillMDConfined(root, slug string) ([]byte, bool) {
	exists, cp, err := pathguard.ResolveSkillFile(root, slug, "SKILL.md")
	if err != nil || !exists || !cp.Exists {
		return nil, false
	}
	if fi, serr := os.Stat(cp.RealPath); serr != nil || fi.IsDir() {
		return nil, false
	}
	data, rerr := os.ReadFile(cp.RealPath)
	if rerr != nil {
		return nil, false
	}
	return data, true
}

// skillCatalogSignature fingerprints the catalog entries that can change the
// index: every skill directory name plus SKILL.md size/mtime and the directory
// mtime. Add, delete, rename or edit of a SKILL.md changes the signature, so the
// cache below refreshes in-process without waiting for a restart (F-L10).
func skillCatalogSignature(root string) string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	var sb strings.Builder
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		slug := ent.Name()
		sb.WriteString(slug)
		sb.WriteByte(':')
		if info, serr := os.Stat(filepath.Join(root, slug, "SKILL.md")); serr == nil {
			sb.WriteString(strconv.FormatInt(info.ModTime().UnixNano(), 10))
			sb.WriteByte(':')
			sb.WriteString(strconv.FormatInt(info.Size(), 10))
		} else {
			sb.WriteString("missing")
		}
		if dinfo, derr := ent.Info(); derr == nil {
			sb.WriteByte(':')
			sb.WriteString(strconv.FormatInt(dinfo.ModTime().UnixNano(), 10))
		}
		sb.WriteByte(';')
	}
	return sb.String()
}

// loadSkillCatalogIndex caches frontmatter metadata across every <root>/*/SKILL.md
// so SelectSkillsForIntent can dynamically match all 400+ shipped skills for any
// novel or unlisted vulnerability class, not just the static seed table. The
// cache is keyed by the catalog signature above, so skill add/delete/edit is
// observed on the next routing call (F-L10).
func loadSkillCatalogIndex(root string) []skillCatalogMeta {
	root = strings.TrimSpace(root)
	if root == "" {
		return nil
	}
	sig := skillCatalogSignature(root)
	skillRootMu.RLock()
	if skillCatalogRoot == root && skillCatalogSig == sig && sig != "" && len(skillCatalogIdx) > 0 {
		out := skillCatalogIdx
		skillRootMu.RUnlock()
		return out
	}
	skillRootMu.RUnlock()

	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var idx []skillCatalogMeta
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		slug := ent.Name()
		raw, ok := readSkillMDConfined(root, slug)
		if !ok || len(raw) == 0 {
			continue
		}
		head := string(raw)
		if len(head) > 1024 {
			head = runeBoundaryHead(head, 1024)
		}
		// Keep frontmatter (or first 512 bytes) for fast, low-noise keyword scoring.
		if strings.HasPrefix(head, "---") {
			if end := strings.Index(head[3:], "\n---"); end >= 0 {
				head = head[3 : 3+end]
			}
		} else if len(head) > 512 {
			head = runeBoundaryHead(head, 512)
		}
		hay := strings.ToLower(strings.ReplaceAll(slug, "-", " ") + " " + head)
		idx = append(idx, skillCatalogMeta{Slug: slug, Haystack: hay})
	}
	skillRootMu.Lock()
	skillCatalogRoot = root
	skillCatalogSig = sig
	skillCatalogIdx = idx
	skillRootMu.Unlock()
	return idx
}

func dynamicMatchCatalogSkills(root, vulnClass, summary string, maxMatches int) []string {
	if root == "" || maxMatches <= 0 {
		return nil
	}
	idx := loadSkillCatalogIndex(root)
	if len(idx) == 0 {
		return nil
	}
	stop := map[string]bool{
		"test": true, "check": true, "verify": true, "probe": true, "target": true,
		"endpoint": true, "endpoints": true, "route": true, "routes": true, "host": true,
		"http": true, "https": true, "with": true, "from": true, "that": true, "this": true,
		"into": true, "over": true, "user": true, "users": true, "account": true, "accounts": true,
		"bypass": true, "attack": true, "attacks": true, "security": true, "issue": true,
	}
	var tokens []string
	seenTok := map[string]bool{}
	rawQuery := strings.ToLower(strings.ReplaceAll(vulnClass+" "+summary, "-", " "))
	for _, tok := range strings.FieldsFunc(rawQuery, func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		if len(tok) < 3 || stop[tok] || seenTok[tok] {
			continue
		}
		seenTok[tok] = true
		tokens = append(tokens, tok)
	}
	if len(tokens) == 0 {
		return nil
	}
	type scored struct {
		slug  string
		score int
	}
	var hits []scored
	for _, item := range idx {
		sc := 0
		slugSpaced := strings.ReplaceAll(strings.ToLower(item.Slug), "-", " ")
		for _, tok := range tokens {
			if strings.Contains(slugSpaced, tok) {
				sc += 3
			} else if strings.Contains(item.Haystack, tok) {
				sc++
			}
		}
		if sc >= 3 {
			hits = append(hits, scored{slug: item.Slug, score: sc})
		}
	}
	for i := 0; i < len(hits); i++ {
		for j := i + 1; j < len(hits); j++ {
			if hits[j].score > hits[i].score || (hits[j].score == hits[i].score && hits[j].slug < hits[i].slug) {
				hits[i], hits[j] = hits[j], hits[i]
			}
		}
	}
	var out []string
	for _, h := range hits {
		out = append(out, h.slug)
		if len(out) >= maxMatches {
			break
		}
	}
	return out
}

// classSkillMap maps normalized intent vulnerability classes to concrete skill slugs
// shipped under skills/. Ordered by highest bug-bounty signal first.
var classSkillMap = map[string][]string{
	"idor":                 {"auth-matrix-systematic", "authorization-semantics-review"},
	"bfla":                 {"auth-matrix-systematic", "authority-graph"},
	"auth-bypass":          {"authorization-semantics-review", "auth-matrix-systematic"},
	"oauth-oidc":           {"consumer-auth", "authorization-semantics-review"},
	"account-takeover":     {"consumer-auth", "auth-matrix-systematic"},
	"jwt-weakness":         {"request-signing-replay", "consumer-auth"},
	"privilege-escalation": {"authority-graph", "auth-matrix-systematic"},
	"race-condition":       {"race-conditions-methodology", "invariant-extraction"},
	"business-logic":       {"business-logic-mapper", "state-machine-traversal"},
	"mass-assignment":      {"authorization-semantics-review", "boundary-spec-violation"},
	"request-smuggling":    {"http-desync-and-cache", "boundary-spec-violation"},
	"cache-poisoning":      {"http-desync-and-cache", "differential-archaeology"},
	"graphql":              {"api-recon", "authorization-semantics-review"},
	"cors":                 {"boundary-spec-violation", "authorization-semantics-review"},
	"open-redirect":        {"secondary-context-mapper", "assumption-ledger"},
	"prototype-pollution":  {"boundary-spec-violation", "invariant-extraction"},
	"ssrf":                 {"secondary-context-mapper", "oast-out-of-band"},
	"sqli":                 {"boundary-spec-violation", "invariant-extraction"},
	"nosql":                {"boundary-spec-violation", "invariant-extraction"},
	"ssti":                 {"boundary-spec-violation", "parser-differential-kit"},
	"command-injection":    {"boundary-spec-violation", "cargo-cult-validation"},
	"deserialization":      {"boundary-spec-violation", "client-protocol-reversing"},
	"xxe":                  {"parser-differential-kit", "oast-out-of-band"},
	"file-upload":          {"upload-handler-enumeration", "boundary-spec-violation"},
	"path-traversal":       {"parser-differential-kit", "secondary-context-mapper"},
	"xss":                  {"parser-differential-kit", "boundary-spec-violation"},
	"websocket":            {"client-protocol-reversing", "parser-differential-kit"},
	"secret-exposure":      {"recon-code-leaks", "source-aware-sast"},
	"subdomain-takeover":   {"recon-subdomains", "recon-asset-discovery"},
}

// signalSkillRules attaches tech/surface-specific skills when the intent summary
// mentions a concrete stack, protocol, or client artifact.
var signalSkillRules = []struct {
	keywords []string
	slug     string
}{
	{[]string{"graphql", "/graphql"}, "api-recon"},
	{[]string{"grpc", "protobuf", "connect-protocol"}, "api-recon"},
	{[]string{"oauth", "oidc", "redirect_uri", "pkce", "authorize", "workos"}, "consumer-auth"},
	{[]string{"saml", "xml signature", "assertion"}, "parser-differential-kit"},
	{[]string{"electron", "appimage", "desktop app", "cursor", "grok build", "grok bot"}, "electron-app-testing"},
	{[]string{"android", ".apk", "google play", "deep link"}, "android-pentesting"},
	{[]string{"ios", ".ipa", "apple store"}, "ios-testing"},
	{[]string{"cloudfront", "s3.amazonaws"}, "recon-cloud-storage"},
	{[]string{"vercel"}, "recon-asset-discovery"},
	{[]string{"race", "concurrent", "toctou", "double spend", "coupon", "redeem", "transfer"}, "race-conditions-methodology"},
	{[]string{"cache", "cdn", "fastly", "akamai"}, "http-desync-and-cache"},
	{[]string{"websocket", "wss://", "ws://"}, "client-protocol-reversing"},
	{[]string{"scim", "/scim/"}, "authorization-semantics-review"},
	{[]string{"webhook", "callback"}, "request-signing-replay"},
	{[]string{"waf", "cloudflare", "403 bypass", "castle", "turnstile"}, "waf-bypass-hunter"},
	{[]string{"chain", "escalat", "pivot"}, "hunting-decision-logic"},
}

// SelectSkillsForIntent chooses up to maxSkills (default 2) concrete skill slugs from
// the intent's normalized class and summary text cues.
func SelectSkillsForIntent(vulnClass, summary string, maxSkills int) []string {
	if maxSkills <= 0 {
		maxSkills = 2
	}
	seen := map[string]bool{}
	var out []string
	add := func(slug string) {
		if slug == "" || seen[slug] || len(out) >= maxSkills {
			return
		}
		seen[slug] = true
		out = append(out, slug)
	}

	norm := db.NormalizeIntentClass(vulnClass)
	if norm == "" {
		norm = strings.ToLower(strings.TrimSpace(vulnClass))
	}
	for _, slug := range classSkillMap[norm] {
		add(slug)
	}
	low := strings.ToLower(summary)
	for _, rule := range signalSkillRules {
		if len(out) >= maxSkills {
			break
		}
		for _, kw := range rule.keywords {
			if strings.Contains(low, kw) {
				add(rule.slug)
				break
			}
		}
	}
	// Dynamic fallback across the full local skills/*/SKILL.md catalog so novel or
	// unlisted classes (payment/billing, AI/LLM, SAML, gRPC, mobile, cloud, etc.)
	// automatically pick up relevant playbooks without needing static map entries.
	if len(out) < maxSkills {
		for _, slug := range dynamicMatchCatalogSkills(currentSkillRoot(), vulnClass, summary, maxSkills-len(out)+2) {
			add(slug)
		}
	}
	return out
}

// loadSkillDigest reads <root>/<slug>/SKILL.md, strips YAML frontmatter, and clips to
// maxChars on a clean line boundary so auto-routed skills stay high-signal and bounded.
func loadSkillDigest(root, slug string, maxChars int) string {
	if root == "" || slug == "" {
		return ""
	}
	raw, ok := readSkillMDConfined(root, slug)
	if !ok || len(raw) == 0 {
		return ""
	}
	text := strings.TrimSpace(string(raw))
	// Strip leading YAML frontmatter (`---\n...\n---`).
	if strings.HasPrefix(text, "---") {
		if end := strings.Index(text[3:], "\n---"); end >= 0 {
			text = strings.TrimSpace(text[3+end+4:])
		}
	}
	if text == "" {
		return ""
	}
	if maxChars > 0 && len(text) > maxChars {
		cut := runeBoundaryHead(text, maxChars)
		if nl := strings.LastIndexByte(cut, '\n'); nl > maxChars/2 {
			cut = cut[:nl]
		}
		text = strings.TrimSpace(cut) + "\n[truncated: call Skill(\"" + slug + "\") for full playbook]"
	}
	return text
}

// workerSkillDigestChars is the per-skill head injected into the worker prompt. 4000
// chars carries the overview, the entry table and the first actionable technique while
// keeping the two-skill block bounded; the full playbook stays one Skill call away.
const workerSkillDigestChars = 4000

// filterVisibleSkills keeps only the skill directories the worker agent is
// allowed to use. A nil map means visibility could not be loaded and preserves
// the legacy unrestricted route; an empty non-nil map means nothing is enabled
// and routes nothing.
func filterVisibleSkills(slugs []string, visible map[string]bool) []string {
	if visible == nil {
		return slugs
	}
	out := make([]string, 0, len(slugs))
	for _, slug := range slugs {
		if visible[slug] {
			out = append(out, slug)
		}
	}
	return out
}

// routeWorkerSkillsBlock resolves the intent's class + text cues into auto-loaded
// tactical skill digests from Obsidra's local skill catalog, plus concise chaining
// discipline so workers systematically convert partial findings into Critical chains.
func routeWorkerSkillsBlock(intent *db.Node, visible map[string]bool) string {
	return routeWorkerSkillsBlockWithOverlays(intent, visible, nil)
}

// routeWorkerSkillsBlockWithOverlays is routeWorkerSkillsBlock plus active
// skill-overlay substitution. Visibility/eligibility filtering happens before
// overlays are consulted, so an invisible skill can never be routed or overlaid.
func routeWorkerSkillsBlockWithOverlays(intent *db.Node, visible map[string]bool, overlays map[string]string) string {
	if intent == nil {
		return ""
	}
	var payload struct {
		Summary string `json:"summary"`
		EV      struct {
			Class string `json:"class"`
		} `json:"ev"`
	}
	_ = json.Unmarshal(intent.Payload, &payload)
	slugs := SelectSkillsForIntent(payload.EV.Class, payload.Summary, 2)
	slugs = filterVisibleSkills(slugs, visible)
	return renderWorkerSkillsBlock(slugs, overlays)
}

// renderWorkerSkillsBlock renders the auto-routed skill digest block for an
// already-selected (and visibility-filtered) slug list, applying overlays only
// after selection. Shared by base routing and feedback-adjusted routing (T084).
func renderWorkerSkillsBlock(slugs []string, overlays map[string]string) string {
	root := currentSkillRoot()

	var sb strings.Builder
	loaded := 0
	for _, slug := range slugs {
		digest := strategySkillDigestForRouting(slug, loadSkillDigest(root, slug, workerSkillDigestChars), overlays)
		if digest == "" {
			continue
		}
		if loaded == 0 {
			sb.WriteString("\n\n=== AUTO-ROUTED OFFENSIVE PLAYBOOK (matched to this intent) ===")
		}
		sb.WriteString("\n\n[Skill: ")
		sb.WriteString(slug)
		sb.WriteString("]\n")
		sb.WriteString(digest)
		loaded++
	}
	if loaded > 0 {
		sb.WriteString("\n\nChaining & ledger discipline: whenever a test uncovers a reusable token/cookie, internal object ID, hidden route, or partial primitive (open redirect, CORS, info leak, weak role gate), immediately persist it via record_capability or propose_hypothesis so sibling workers can chain it into High/Critical impact.")
	}
	return sb.String()
}

// segmentTokens splits a path template, authority, or content type into
// lowercase alphanumeric segment tokens (AG-9): matching is segment-wise, so
// "/returns-policy" yields {returns, policy} — never the substring "return" —
// and "author.example.com" yields {author, example, com}, never "auth".
func segmentTokens(s string) map[string]bool {
	out := map[string]bool{}
	for _, tok := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		if tok != "" {
			out[tok] = true
		}
	}
	return out
}

// segmentMatch reports whether any wanted token appears as a whole segment
// token. Plain plurals tolerate ("webhooks" matches "webhook"), except the
// strict tokens return/next/plan which require exact segment equality —
// their plural/derived forms (returns, planet) are the classic false hits.
func segmentMatch(tokens map[string]bool, wants ...string) bool {
	for _, w := range wants {
		if tokens[w] {
			return true
		}
		switch w {
		case "return", "next", "plan":
			continue
		}
		if tokens[w+"s"] {
			return true
		}
		if strings.HasSuffix(w, "s") && tokens[w[:len(w)-1]] {
			return true
		}
	}
	return false
}

// RecommendUntestedClasses inspects observed canonical routes for a task and returns
// modern high-EV bug-bounty classes that fit observed target signals yet have not
// been covered across matching routes/hosts.
func RecommendUntestedClasses(routes []db.CanonicalRoute, dispatched map[string]int) []map[string]string {
	return RecommendUntestedClassesForSurface(routes, nil, dispatched)
}

// RecommendUntestedClassesForSurface checks per-route canonical input tested_classes
// (when present) and distinct matching hosts (when inputs are absent), so dispatching
// a class once on one host never suppresses recommendations for untouched hosts/routes.
func RecommendUntestedClassesForSurface(routes []db.CanonicalRoute, inputs []db.CanonicalInput, dispatched map[string]int) []map[string]string {
	return RecommendUntestedClassesForSurfaceDispatched(routes, inputs, dispatched, nil)
}

// RecommendUntestedClassesForSurfaceDispatched is RecommendUntestedClassesForSurface
// with per-host dispatched counts (dispatchedByHost[class][host]): an
// input-less matching route stays recommendable until its own host has a
// dispatch for the class (AG-9). A nil dispatchedByHost falls back to the
// legacy global-count comparison against distinct matching hosts.
func RecommendUntestedClassesForSurfaceDispatched(routes []db.CanonicalRoute, inputs []db.CanonicalInput, dispatched map[string]int, dispatchedByHost map[string]map[string]int) []map[string]string {
	if len(routes) == 0 {
		return nil
	}
	inputsByRoute := map[int64][]db.CanonicalInput{}
	for _, in := range inputs {
		if in.RouteID > 0 {
			inputsByRoute[in.RouteID] = append(inputsByRoute[in.RouteID], in)
		}
	}

	matchedRoutes := matchedRoutesByClass(routes)

	inputHasClass := func(in db.CanonicalInput, class string) bool {
		for _, tc := range in.TestedClasses {
			if db.NormalizeIntentClass(tc) == class {
				return true
			}
		}
		return false
	}

	hasUntestedSurface := func(class string, rs []db.CanonicalRoute) (bool, int) {
		if len(rs) == 0 {
			return false, 0
		}
		// Per-input tested_classes are ground truth where inputs exist; a
		// matching route with NO canonical inputs is still untested surface
		// (AG-9) — it stays recommendable until its own host is dispatched
		// for the class (per-host sets) or, in legacy global-count mode,
		// until the dispatch count covers every distinct matching host.
		untestedInputs := 0
		hosts := map[string]bool{}
		inputlessHosts := map[string]bool{}
		for _, r := range rs {
			h := strings.ToLower(strings.TrimSpace(r.Authority))
			if h != "" {
				hosts[h] = true
			}
			if ins := inputsByRoute[r.ID]; len(ins) > 0 {
				for _, in := range ins {
					if !inputHasClass(in, class) {
						untestedInputs++
					}
				}
			} else {
				inputlessHosts[h] = true
			}
		}
		if untestedInputs > 0 {
			return true, untestedInputs
		}
		if len(inputlessHosts) == 0 {
			return false, 0
		}
		if dispatchedByHost != nil {
			rem := 0
			for h := range inputlessHosts {
				if dispatchedByHost[class][h] == 0 {
					rem++
				}
			}
			return rem > 0, rem
		}
		targetCount := len(hosts)
		if targetCount < 1 {
			targetCount = 1
		}
		rem := targetCount - dispatched[class]
		return rem > 0, rem
	}

	var recs []map[string]string
	add := func(class, reason string) {
		rs := matchedRoutes[class]
		if ok, rem := hasUntestedSurface(class, rs); ok {
			if rem > 1 && dispatched[class] > 0 {
				reason = fmt.Sprintf("%s (%d matching routes/inputs still untested for %s)", reason, rem, class)
			}
			recs = append(recs, map[string]string{"class": class, "reason": reason})
		}
	}
	add("idor", "Object-scoped or tenant-scoped routes observed; verify bidirectional A<->B authorization and attacker-reachable victim ID acquisition.")
	add("payment-bypass", "Billing/checkout/plan/quota routes observed; test entitlement bypass, price/quantity tampering, free-tier quota bypass, and state skips.")
	add("ssrf", "Webhook/import/fetch/render/export routes observed; test OOB SSRF (oob_create/oob_hits), redirect chains, and internal service/IMDS reach.")
	add("oauth-oidc", "OAuth/OIDC/SSO routes observed; test redirect_uri bypass, state/PKCE omission, audience/client confusion, and account-linking takeover.")
	add("saml", "SAML/SSO assertion routes observed; test XML signature wrapping, comment/canonicalization confusion, and assertion replay.")
	add("race-condition", "State-mutating workflow routes observed (transfer/billing/coupon/invite/enrol/claim); test single-packet parallel TOCTOU double-spend or duplicate grant.")
	add("graphql", "GraphQL endpoint observed; test introspection/field suggestion, batching rate-limit bypass, and nested field-level authorization (BOLA/BFLA).")
	add("mass-assignment", "Account/org/settings write endpoints observed; test injecting privileged JSON fields (role, is_admin, plan, org_id, verified, balance).")
	add("prompt-injection", "AI/assistant/chat/agent routes observed; test indirect prompt injection, cross-tenant retrieval leakage, and unauthorized tool invocation.")
	add("websocket", "WebSocket endpoints observed; test CSWSH (missing Origin validation), cross-tenant subscription hijack, and unauthenticated event injection.")
	add("sqli", "Search/filter/query/report routes observed; test paired boolean/time-based SQLi and NoSQL operator injection on structured inputs.")
	add("cache-poisoning", "CDN/proxy-backed hosts observed; test unkeyed headers (X-Forwarded-Host, X-Original-URL) and web cache deception path delimiters (/me.css, /me;a.js).")
	add("file-upload", "Upload/import routes observed; test polyglot/SVG/HTML XSS, path traversal in filename, SSRF via remote import URL, and storage ACL bypass.")
	add("open-redirect", "Login/redirect routes observed; test open redirect chaining with OAuth redirect_uri or token leakage via Referer.")
	if len(routes) >= 10 {
		for _, broad := range []struct{ class, reason string }{
			{"cors", "Multi-endpoint API surface observed; test reflected Origin/null/subdomain-prefix CORS with Access-Control-Allow-Credentials: true on authenticated JSON routes."},
			{"request-smuggling", "Multi-tier web surface observed; test HTTP/1.1 CL.TE/TE.CL and H2.CL desync or front-end/back-end path normalization mismatches (..;/, %2f)."},
		} {
			if dispatched[broad.class] == 0 {
				recs = append(recs, map[string]string{"class": broad.class, "reason": broad.reason})
			}
		}
	}
	return recs
}

// matchedRoutesByClass is the route-signal matcher shared by the coverage
// worklist and the precomputed eligible route x class denominator.
func matchedRoutesByClass(routes []db.CanonicalRoute) map[string][]db.CanonicalRoute {
	matchedRoutes := map[string][]db.CanonicalRoute{}
	recordMatch := func(class string, r db.CanonicalRoute) {
		matchedRoutes[class] = append(matchedRoutes[class], r)
	}
	for _, r := range routes {
		seg := segmentTokens(r.PathTemplate)
		host := segmentTokens(r.Authority)
		m := db.CanonicalMethodLabel(r.Method)
		ct := segmentTokens(r.ContentType)
		mutating := m == "POST" || m == "PUT" || m == "PATCH"

		if segmentMatch(seg, "oauth", "authorize", "callback", "sso", "oidc") || segmentMatch(host, "auth") {
			recordMatch("oauth-oidc", r)
		}
		if segmentMatch(seg, "graphql") || segmentMatch(ct, "graphql") {
			recordMatch("graphql", r)
		}
		if mutating && segmentMatch(seg, "transfer", "redeem", "coupon", "billing", "credit", "checkout", "invite", "enrol", "claim", "order") {
			recordMatch("race-condition", r)
		}
		if mutating && segmentMatch(seg, "profile", "account", "user", "member", "org", "team", "settings") {
			recordMatch("mass-assignment", r)
		}
		if segmentMatch(seg, "upload", "import", "avatar", "attachment") || segmentMatch(ct, "multipart") {
			recordMatch("file-upload", r)
		}
		if segmentMatch(host, "cdn", "cloudfront", "vercel", "fastly") || segmentMatch(seg, "static", "assets") {
			recordMatch("cache-poisoning", r)
		}
		if segmentMatch(seg, "redirect", "return", "next", "login") {
			recordMatch("open-redirect", r)
		}
		if strings.Contains(r.PathTemplate, "{") || segmentMatch(seg, "users", "orders", "orgs", "projects", "tenants", "invoices", "stores") {
			recordMatch("idor", r)
		}
		if segmentMatch(seg, "billing", "payment", "checkout", "subscription", "plan", "quota", "credit", "refund", "price") {
			recordMatch("payment-bypass", r)
		}
		if segmentMatch(seg, "webhook", "fetch", "proxy", "import", "export", "pdf", "render", "preview") {
			recordMatch("ssrf", r)
		}
		if segmentMatch(seg, "saml", "assertion") {
			recordMatch("saml", r)
		}
		if segmentMatch(seg, "ws", "socket") {
			recordMatch("websocket", r)
		}
		if segmentMatch(seg, "ai", "assistant", "copilot", "sidekick", "chat", "llm", "completions", "agent") {
			recordMatch("prompt-injection", r)
		}
		if segmentMatch(seg, "search", "filter", "query", "report", "sort") {
			recordMatch("sqli", r)
		}
	}
	return matchedRoutes
}
