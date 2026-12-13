package skillcheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"obsidra-sdk/skill"

	"obsidra/traffic"
)

// loadLibrary loads the real library through the production loader, from the repository root
// regardless of where the test is run from.
func loadLibrary(t *testing.T) *skill.Registry {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := skill.LoadDir(filepath.Join(root, "skills"))
	if err != nil {
		t.Fatalf("loading the skills library: %v", err)
	}
	return reg
}

// routingProbes are realistic tasks with the skill that should answer them. They are the
// reason discovery matters: a model that cannot find the skill cannot use it.
var routingProbes = []struct{ task, want string }{
	{"find an IDOR in the orders API", "idor"},
	{"test the search box for reflected XSS", "xss"},
	{"scan the target's ports", "naabu"},
	{"drive a logged-in browser and capture evidence", "browser-session"},
	{"automate a page with the playwright CLI", "playwright-cli"},
	{"click through the app with agent-browser", "agent-browser"},
	{"create a disposable inbox to receive a verification link", "obsidra-test-account"},
	{"prove SSRF against the cloud metadata endpoint", "ssrf"},
	{"attack the JWT signing configuration", "authentication-jwt"},
	{"chain prototype pollution into RCE", "prototype-pollution"},
	{"race two coupon redemptions", "race-conditions"},
	{"abuse GraphQL introspection", "graphql"},
	{"check whether this finding is submittable before reporting it", "triage-validity"},
	{"decide if this alert is a false positive", "kill-signals"},
	{"port scanning tool for hosts in scope", "naabu"},
	{"turn recorded traffic into a replayable client for fuzzing", "traffic-to-client"},
	{"attach to an Electron desktop app over its debugging port", "electron-app-testing"},
	{"invoke a tool the page announces through webmcp", "agent-browser"},
	// The retired-surface, blind-proof and filter-isolation procedures were added from the
	// write-up research; each must be findable by the words a hunter actually uses.
	{"hunt a deprecated app whose retired endpoints are still live", "legacy-surface-hunt"},
	{"check whether a retired API version still enforces MFA and ownership", "retired-endpoint-drift"},
	{"prove command injection on an endpoint that returns no output", "blind-evidence-and-exfil"},
	{"exfiltrate command output over DNS with a collaborator callback", "blind-evidence-and-exfil"},
	{"get javascript execution past a redirect filter and a WAF", "filter-layer-isolation"},
	{"steal localStorage from a retired page through window.opener", "postmessage-security"},
	// Recon depth: the derivation-closure workflow, the surface model, origin discovery and
	// learned subdomain patterns must be findable by the words a planner uses.
	{"discover every external asset a company owns starting from one domain", "recon-asset-discovery"},
	{"map the API inputs and authorization boundaries before testing", "attack-surface-analysis"},
	{"find the real origin IP behind Cloudflare", "origin-ip-discovery"},
	{"learn subdomain naming patterns and generate candidates", "recon-subdomains"},
	// Methodology depth: workflow invariants, the hunting decision engine and the
	// write-up-to-technique router must be findable by the words a hunter uses.
	{"test a checkout workflow for step skipping and replay", "workflow-invariant-testing"},
	{"decide when to pivot, park or stop a dead-end hunt", "hunting-decision-logic"},
	{"turn a disclosed write-up into a test for my target", "disclosure-to-technique"},
	// Depth pass C: reversing and prioritization are findable by the task words.
	{"reverse an Android APK to find hidden endpoints", "mobile-app-reversing"},
	{"recover the request signing code from a minified JavaScript bundle", "client-protocol-reversing"},
	{"triage a Go binary for endpoints and versions", "binary-client-reversing"},
	{"rank which asset to hunt next by expected value", "asset-prioritization"},
	// Depth pass D: frontier classes are findable by the words a hunter uses.
	{"agent tool abuse where the tool has more authority than the caller", "agent-tool-abuse"},
	{"response queue poisoning from a parser framing disagreement", "http-desync-and-cache"},
	{"turn an SSRF into cloud credentials through the metadata service", "cloud-credential-path"},
	// Corpus-derived cross-cutting skills must be findable by their task words.
	{"find a parser differential between the CDN and the app server", "parser-differential-kit"},
	{"extract data through a blind timing oracle", "blind-oracle-harness"},
	{"review authorization predicates for default-state bypasses", "authorization-semantics-review"},
	{"decide what evidence actually proves a stored XSS finding", "class-evidence-gate"},
	// Effectiveness pass: the deepened class skills must be findable by their task words.
	{"test a file upload endpoint for content-type and parser bypass", "insecure-file-uploads"},
	{"find blind SQL injection with a time-based oracle", "sql-injection"},
	{"detect and fingerprint a server-side template injection engine", "ssti"},
	{"read files outside the web root with path traversal", "path-traversal-lfi-rfi"},
	{"leak data cross-site through a cache timing oracle", "xs-leaks-client-side"},
	{"bypass function-level authorization on an admin endpoint", "broken-function-level-authorization"},
	// Second effectiveness batch: deepened classes must be findable by their task words.
	{"test a state-changing endpoint for cross-site request forgery", "csrf"},
	{"attack a CI pipeline through pull_request_target", "cicd-security"},
	{"get code execution from an insecure deserialization sink", "insecure-deserialization"},
	{"read a local file with an XML external entity", "xxe"},
	{"exploit a permissive CORS policy to read authenticated data", "cors-misconfiguration"},
	{"trick a CDN into caching an authenticated response", "web-cache-deception"},
	{"take over a private package with dependency confusion", "dependency-confusion"},
	{"execute OS commands through a command injection parameter", "command-injection"},
	// Third effectiveness batch: deepened classes must be findable by their task words.
	{"forge or tamper a SAML assertion to bypass SSO", "saml"},
	{"steal an authorization code through redirect_uri and state handling", "oauth"},
	{"frame a sensitive action to trick a click", "clickjacking"},
	{"http request smuggling with conflicting length headers", "http-request-smuggling"},
	{"poison the cache with an unkeyed header", "cache-poisoning"},
	{"bypass authentication with an LDAP injection filter", "ldap-injection"},
	{"extract data through an XPath injection predicate", "xpath-injection"},
	// Fourth effectiveness batch: deepened classes must be findable by their task words.
	{"turn a server-side request forgery into internal network access", "ssrf"},
	{"poison the response queue through a front-end parser disagreement", "http-desync-and-cache"},
	{"GraphQL batching, aliasing and field expansion abuse", "graphql-attacks"},
	{"abuse an OAuth mix-up to steal a token", "oauth-oidc-attacks"},
	{"inject MongoDB operators to bypass authentication", "nosql-injection"},
	{"prove an AI agent has more authority than its user", "ai-authorization"},
	{"attack the software supply chain through a compromised dependency", "supply-chain"},
	{"bypass authentication through a path traversal on the auth middleware", "auth-bypass"},
	// Fifth effectiveness batch: AI family and csv, findable by their task words.
	{"inject instructions through a retrieved document into an AI agent", "ai-context-injection"},
	{"turn an LLM output into stored XSS through a rendering sink", "ai-output-handling"},
	{"bypass a prompt injection filter with encoding", "prompt-injection-defense-bypass"},
	{"run a canary battery against an agent for tool coercion and markdown exfiltration", "ai-agent-security"},
	{"extract a model behavior through repeated queries", "model-extraction"},
	{"override an AI agent system role with a user turn", "ai-role-override"},
	{"inject a formula into a CSV export", "csv-injection"},
	{"leak an AI system prompt through a side channel", "ai-system-prompt-disclosure"},
	// Sixth effectiveness batch: remaining AI family and telecom, findable by task words.
	{"shape the conversation to control an LLM input", "ai-input-validation"},
	{"route an LLM and AI security surface to the right class owner", "llm-ai-security"},
	{"smuggle instructions through a tool response into the agent", "tool-response-smuggling"},
	{"poison a RAG knowledge base with a malicious document", "rag-poisoning"},
	{"make an AI agent read another tenant database through its tools", "ai-database-access"},
	{"inject a malicious MCP server into an agent", "mcp-plugin-injection"},
	{"bypass a voice OTP through voicemail interception", "voice-otp-bypass"},
	{"abuse a SIM swap or eSIM transfer to intercept OTP", "sim-swap"},
	// Seventh effectiveness batch: remaining telecom and two PARTIAL classes.
	{"test an SS7 or Diameter signaling exposure", "ss7"},
	{"abuse eSIM activation and profile transfer", "esim-provisioning"},
	{"exploit SMS pumping and A2P sender ID spoofing", "messaging-abuse"},
	{"leak precise location through a geofence API", "location-services"},
	{"test a carrier API for authentication gaps", "carrier-api-misconfig"},
	{"enumerate phone numbers through a validation oracle", "msisdn-enumeration"},
	{"poison an AI agent memory across sessions", "agent-memory-context-exploitation"},
	{"inject forged entries into a log stream", "log-injection"},
	// Eighth effectiveness batch: remaining PARTIAL rows.
	{"triage a SaaS AI feature surface end to end", "ai-saas"},
	{"stored payload detonates later in an admin export or scheduled job", "second-order"},
	{"exploit a JNDI lookup through a log or header injection", "jndi-injection"},
	{"evaluate an expression language injection in a Java parameter", "expression-language-injection"},
	{"find a business logic flaw in a checkout flow", "business-logic"},
	{"stack coupons to exceed the discount cap", "coupon-abuse"},
	{"inject CRLF to split a response header", "crlf-injection"},
	{"bypass an API rate limit with header and key rotation", "rate-limiting-bypass"},
	// Ninth effectiveness batch: specialists and the money family.
	{"poison a password reset link with a forged Host header", "host-header-injection"},
	{"abuse a WebSocket handshake that skips authorization", "websocket-security"},
	{"inject an XXE payload into a SOAP endpoint", "soap"},
	{"test amount and intent substitution at a payment handoff", "payment-ecommerce"},
	{"test a money transfer flow for value manipulation", "fintech"},
	{"bypass identity verification in a KYC flow", "kyc-bypass"},
	{"abuse a referral program with self-referral", "referral-fraud"},
	{"keep paid features after downgrading a subscription", "subscription-bypass"},
	// Final batch: last two shallow specialists.
	{"pivot through an open forward proxy to internal services", "open-proxy"},
	{"desync HTTP/3 QUIC streams to smuggle a request", "http3-stream-smuggling"},
}

// Every skill must parse into a usable entry. An empty description is the failure mode that hid
// a skill from the model entirely (an unquoted colon made the YAML invalid), and it is silent at
// runtime, so it fails here instead.
func TestEverySkillLoadsWithADescription(t *testing.T) {
	reg := loadLibrary(t)
	list := reg.List()
	if len(list) < MinSkills {
		t.Fatalf("loaded %d skills, want at least %d: a loader change is dropping skills", len(list), MinSkills)
	}
	seen := map[string]string{}
	categorized := 0
	for _, sk := range list {
		if strings.TrimSpace(sk.Name) == "" {
			t.Errorf("a skill in %s has no name", sk.Dir)
			continue
		}
		if prev, dup := seen[sk.Name]; dup {
			t.Errorf("duplicate skill name %q in %s and %s", sk.Name, prev, sk.Dir)
		}
		seen[sk.Name] = sk.Dir
		if strings.TrimSpace(sk.Description) == "" && strings.TrimSpace(sk.WhenToUse) == "" {
			t.Errorf("%s has no description, so skill_search can only match its name", sk.Name)
		}
		if len(sk.Instructions) == 0 {
			t.Errorf("%s has an empty body", sk.Name)
		}
		if n := len(sk.Description); n > MaxDescriptionChars {
			t.Errorf("%s description is %d bytes, over the %d byte clip so part of it is wasted",
				sk.Name, n, MaxDescriptionChars)
		}
		if strings.TrimSpace(sk.Category) != "" {
			categorized++
		}
	}
	t.Logf("%d skills, %d with a category (the index groups by it)", len(list), categorized)
	// The directory name is the name agents invoke, so it must match the frontmatter.
	root, _ := filepath.Abs("..")
	entries, err := os.ReadDir(filepath.Join(root, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, ok := reg.Get(e.Name()); !ok {
			t.Errorf("directory skills/%s does not load as a skill named %q", e.Name(), e.Name())
		}
	}
}

// The index in the Skill prompt is paid for on every request, so it must stay small, and it must
// account for every skill: a category count that does not add up means a skill is unreachable
// through the index.
func TestSkillIndexIsSmallAndComplete(t *testing.T) {
	reg := loadLibrary(t)
	prompt := reg.Tool().Prompt()
	t.Logf("category index: %d chars (approx %d tokens per turn), was 14620 chars for the flat listing",
		len(prompt), len(prompt)/4)
	if len(prompt) > MaxIndexChars {
		t.Errorf("index is %d chars, ceiling is %d", len(prompt), MaxIndexChars)
	}
	if !strings.Contains(prompt, "load one with Skill") {
		t.Error("the index must tell the model to load a skill by its exact name")
	}
	// Every category present in the library must be named in the index.
	cats := map[string]bool{}
	for _, sk := range reg.List() {
		cat := strings.TrimSpace(sk.Category)
		if cat == "" {
			cat = "uncategorized"
		}
		cats[cat] = true
	}
	for cat := range cats {
		if !strings.Contains(prompt, "- "+cat+" (") {
			t.Errorf("category %q is missing from the index", cat)
		}
	}
}

// Discovery is only fixed if search actually finds the skill a realistic task needs.
func TestSearchFindsTheRightSkillForRealisticTasks(t *testing.T) {
	reg := loadLibrary(t)
	hits := 0
	for _, probe := range routingProbes {
		matches := reg.Search(probe.task, "", 3)
		found := -1
		for i, m := range matches {
			if m.Name == probe.want {
				found = i
				break
			}
		}
		if found < 0 {
			var got []string
			for _, m := range matches {
				got = append(got, m.Name)
			}
			t.Errorf("task %q: %q not in the top 3 (got %v)", probe.task, probe.want, got)
			continue
		}
		hits++
		if found != 0 {
			t.Logf("task %q ranked %q at position %d", probe.task, probe.want, found+1)
		}
	}
	recall := float64(hits) / float64(len(routingProbes))
	t.Logf("search recall at top 3: %d/%d (%.0f%%)", hits, len(routingProbes), recall*100)
	if recall < MinSearchRecall {
		t.Errorf("recall %.2f is below the %.2f floor", recall, MinSearchRecall)
	}
}

// External CLI skills must be findable and state their install precondition.
func TestExternalSkillsAreDiscoverable(t *testing.T) {
	reg := loadLibrary(t)
	for _, name := range []string{"agent-browser"} {
		sk, ok := reg.Get(name)
		if !ok {
			t.Fatalf("%s does not load", name)
		}
		if len(reg.Search(name, "", 3)) == 0 || reg.Search(name, "", 3)[0].Name != name {
			t.Errorf("%s does not rank first for its own name", name)
		}
		if !strings.Contains(strings.ToLower(sk.Description), "installed") {
			t.Errorf("%s must state the install precondition in its description", name)
		}
	}
}

// Typographic dashes are banned in new content. The existing backlog is large, so this is a
// ratchet on the count rather than a per-file failure.
func TestTypographicDashesDoNotSpread(t *testing.T) {
	root, _ := filepath.Abs("..")
	entries, err := os.ReadDir(filepath.Join(root, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	dashed := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		body, err := os.ReadFile(filepath.Join(root, "skills", e.Name(), "SKILL.md"))
		if err != nil {
			continue
		}
		if strings.ContainsAny(string(body), "\u2013\u2014\u2212") {
			dashed++
		}
	}
	t.Logf("%d of %d skill files contain typographic dashes (backlog, must not grow)", dashed, len(entries))
	if dashed > MaxDashedFiles {
		t.Errorf("%d skill files contain typographic dashes, floor is %d: new content must use ASCII", dashed, MaxDashedFiles)
	}
}

// Aliases are the synonyms the skill authors wrote for discovery (480 declarations across the
// library, ignored by the loader until now). They must resolve to the skill that declares them,
// unless another skill literally has that name, which is the one case where it should not.
func TestDeclaredAliasesResolveToTheirSkill(t *testing.T) {
	reg := loadLibrary(t)
	total, top1, top3 := 0, 0, 0
	var misses []string
	for _, sk := range reg.List() {
		for _, alias := range sk.Aliases {
			alias = strings.TrimSpace(alias)
			if alias == "" {
				continue
			}
			total++
			rank := -1
			for i, m := range reg.Search(alias, "", 3) {
				if m.Name == sk.Name {
					rank = i
					break
				}
			}
			switch {
			case rank == 0:
				top1++
				top3++
			case rank > 0:
				top3++
				misses = append(misses, sk.Name+" <- "+alias+" at #"+strconv.Itoa(rank+1))
			default:
				misses = append(misses, sk.Name+" <- "+alias+" MISS")
			}
		}
	}
	t.Logf("aliases: %d | resolved at #1: %d (%.0f%%) | within top 3: %d (%.0f%%)",
		total, top1, float64(top1)/float64(total)*100, top3, float64(top3)/float64(total)*100)
	for _, m := range misses {
		t.Logf("  not first: %s", m)
	}
	if float64(top3) < 0.99*float64(total) {
		t.Errorf("only %d of %d aliases resolve within the top 3", top3, total)
	}
	if float64(top1) < 0.9*float64(total) {
		t.Errorf("only %d of %d aliases resolve first", top1, total)
	}
}

// A tool skill is executable specification: every tool it tells an agent to call must exist. An
// invented tool name is worse than no skill, because the agent spends a turn discovering the
// failure. This checks the tool names cited in the tool-operation skills against the real catalog.
func TestCitedToolNamesExist(t *testing.T) {
	// Traffic tools come from the package itself, so this list cannot drift from the code.
	known := map[string]bool{}
	for _, tool := range traffic.SeedToolMetas() {
		known[tool.Name()] = true
	}
	// Host tools are Server methods and need a live server to enumerate; these are the ones the
	// skills may cite. A name added here without a matching tool is exactly what this test is for.
	for _, name := range []string{"browser_session", "WebFetch", "Skill", "skill_search"} {
		known[name] = true
	}

	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	// Only the tool-operation skills are checked: their snake_case tokens are tool names. Older
	// skills use snake_case for action names and result fields too (`audit_identity`,
	// `resumed_from`), which are not tools, so including them would produce noise rather than a
	// check.
	files := []string{
		"skills/traffic-to-client/SKILL.md",
		"skills/electron-app-testing/SKILL.md",
		"skills/agent-browser/SKILL.md",
	}
	// snake_case tokens inside backticks are the shape a tool name takes in these skills.
	pattern := regexp.MustCompile("`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`")
	checked := 0
	for _, rel := range files {
		body, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("reading %s: %v", rel, err)
		}
		for _, match := range pattern.FindAllStringSubmatch(string(body), -1) {
			name := match[1]
			// Field names and file names are snake_case too; only flag tokens that look like a
			// tool call the skill tells the agent to make.
			if strings.HasSuffix(name, "_txt") || strings.HasSuffix(name, "_json") {
				continue
			}
			checked++
			if !known[name] {
				t.Errorf("%s cites `%s`, which is not a tool in the catalog", rel, name)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no tool names were checked; the pattern stopped matching and this test is now blind")
	}
	t.Logf("checked %d cited tool names against %d known tools", checked, len(known))
}

// Every OBSIDRA_* name a skill tells an agent to read must exist in the code. A skill naming an
// environment variable that does not exist sends the agent looking for configuration that cannot be
// set: one such name survived here for hours because the sweep that removed it was reverted with a
// batch of unrelated documentation edits.
func TestCitedEnvNamesExist(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`OBSIDRA_[A-Z0-9_]+`)
	skips := map[string]bool{".git": true, ".agents": true, "node_modules": true, "dist": true, "web": true, ".next": true}
	code := map[string]bool{}
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if skips[name] || strings.HasPrefix(name, ".") && name != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		for _, m := range pattern.FindAllString(string(body), -1) {
			code[m] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(code) == 0 {
		t.Fatal("no env names found in the code; the walk is broken and this test is blind")
	}

	skillFiles, err := filepath.Glob(filepath.Join(root, "skills", "*", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range skillFiles {
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("reading %s: %v", path, readErr)
		}
		rel, _ := filepath.Rel(root, path)
		for _, name := range pattern.FindAllString(string(body), -1) {
			checked++
			if !code[name] {
				t.Errorf("%s cites %s, which does not exist in the code", rel, name)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no env names were checked in the skills; the pattern stopped matching")
	}
	t.Logf("checked %d env name citations against %d names present in the code", checked, len(code))
}

// Every declared dependency must resolve to a real skill, and the written name must be the
// directory name. The field was parsed by nothing and 72 of its 172 references were addressable
// only in another spelling or not at all, so it was decoration that looked like a graph.
func TestDeclaredDependenciesResolve(t *testing.T) {
	reg := loadLibrary(t)
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := os.ReadDir(filepath.Join(root, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, d := range dirs {
		if d.IsDir() {
			names[d.Name()] = true
		}
	}
	entries := 0
	for _, sk := range reg.List() {
		resolved, unresolved := reg.Dependencies(sk)
		_ = resolved
		for _, name := range sk.DependsOn {
			entries++
			if !names[strings.TrimSpace(name)] {
				t.Errorf("%s depends on %q, which is not a skill directory; write the directory name", sk.Name, name)
			}
		}
		if len(unresolved) > 0 {
			t.Errorf("%s has dependencies that do not resolve: %v", sk.Name, unresolved)
		}
	}
	if entries == 0 {
		t.Fatal("no dependencies were checked; the frontmatter stopped being read and this test is blind")
	}
	t.Logf("%d dependency references across %d skills, all resolving to a directory", entries, len(reg.List()))
}

// A skill that says "see `ssrf.md`" points at a file the flat-to-directory migration removed, so
// the instruction is dead. 41 of those were repaired once and then lost in a revert, together with
// a js_pipeline API that never existed, so this checks the whole library instead of trusting one
// pass: every .md reference must be a file inside the skill, a real skill named as a skill, or one
// of the artifacts an agent is told to write.
func TestSkillCrossReferencesResolve(t *testing.T) {
	// Output artifacts the skills ask the agent to write, not library files.
	artifacts := map[string]bool{
		"forensic-report.md": true, "chains.md": true, "exploitation-report.md": true,
		"hypothesis-001.md": true, "evidence-verification-report.md": true, "notes.md": true,
		"validation-report.md": true, "hypothesis-001-rebuttal.md": true, "hypothesis-001-confirmed.md": true,
		"recon_summary.md": true,
		// electron-desktop-security protocol-handler output artefacts.
		"link-inputs.md": true, "classification.md": true,
		"handler-inventory.md": true, "client-sync-map.md": true,
		"wrapper-sinks.md": true, "translation-proof.md": true,
		"report-draft.md": true,
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	dirNames := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			dirNames[e.Name()] = true
		}
	}
	canon := func(s string) string { return strings.ReplaceAll(strings.ToLower(s), "_", "-") }
	byCanon := map[string]string{}
	for name := range dirNames {
		byCanon[canon(name)] = name
	}

	pattern := regexp.MustCompile(`([a-z0-9][a-z0-9_-]*)\.md`)
	snakeRE := regexp.MustCompile("`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`")
	toolNames := map[string]bool{"browser_session": true, "obsidra_test_account": true}
	snakeHits := 0
	checked, dead := 0, 0
	for dir := range dirNames {
		path := filepath.Join(root, "skills", dir, "SKILL.md")
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("reading %s: %v", path, err)
		}
		bodyText := string(body)
		for _, loc := range pattern.FindAllStringSubmatchIndex(bodyText, -1) {
			// A URL host can end in .md (https://skillvault.md/...): that is an attribution, not a
			// reference to a file in this library. A bare path prefix like `methodology/` is not a
			// URL and must be checked, or the dead flat-layout paths pass silently.
			if inURLToken(bodyText, loc[0]) {
				continue
			}
			m := pattern.FindStringSubmatch(bodyText[loc[0]:loc[1]])
			file := m[1] + ".md"
			if artifacts[file] {
				continue
			}
			checked++
			// A reference file can live in the skill root or in one of its subdirectories
			// (references/, templates/), and the skill may write it with or without the prefix.
			if underDir(filepath.Join(root, "skills", dir), file) {
				continue
			}
			dead++
			if real, ok := byCanon[canon(m[1])]; ok {
				t.Errorf("%s tells the agent to read %q; that file is gone. Name the %q skill instead", dir, file, real)
				continue
			}
			t.Errorf("%s tells the agent to read %q, which is neither a file in the skill nor a skill", dir, file)
		}
		for _, m := range snakeRE.FindAllStringSubmatch(bodyText, -1) {
			token := m[1]
			if toolNames[token] {
				continue // host tool names are snake_case too
			}
			if real, ok := byCanon[canon(token)]; ok {
				snakeHits++
				t.Errorf("%s names `%s`; write the %q skill name", dir, token, real)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no cross references were checked; the migration introduced this class and this test is blind")
	}
	t.Logf("checked %d .md references and %d snake_case references across %d skills, %d dead", checked, snakeHits, len(dirNames), dead)
}

// inURLToken reports whether the reference at pos sits inside a whitespace-delimited
// token that contains a URL scheme (an attribution host ending in .md), so a real
// library path that merely starts with a category segment is not skipped.
func inURLToken(body string, pos int) bool {
	start := pos
	for start > 0 && !strings.ContainsRune(" \t\n`", rune(body[start-1])) {
		start--
	}
	return strings.Contains(body[start:pos], "://") || (pos > 0 && body[pos-1] == '.')
}

// underDir reports whether a file with this basename exists anywhere under dir.
func underDir(dir, basename string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || found {
			return nil
		}
		if !d.IsDir() && d.Name() == basename {
			found = true
		}
		return nil
	})
	return found
}

// TestDeepenedClassSkillsCarryEvidenceAndTools enforces the effectiveness contract on the
// class skills the audit found shallow: an executable procedure is only useful if it states
// what proves the finding and which platform tools to call. The list is the ratchet; a skill
// is added when it is deepened and must not regress.
func TestDeepenedClassSkillsCarryEvidenceAndTools(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	deepened := []string{
		"authentication-jwt", "broken-function-level-authorization",
		"sql-injection", "insecure-file-uploads",
		"graphql", "xs-leaks-client-side", "ssti", "path-traversal-lfi-rfi",
		"csrf", "cicd-security", "insecure-deserialization", "xxe",
		"cors-misconfiguration", "web-cache-deception", "dependency-confusion", "command-injection",
		"saml", "oauth", "race-conditions", "clickjacking",
		"http-request-smuggling", "cache-poisoning", "ldap-injection", "xpath-injection",
		"ssrf", "http-desync-and-cache", "graphql-attacks", "oauth-oidc-attacks",
		"nosql-injection", "ai-authorization", "supply-chain", "auth-bypass",
		"ai-context-injection", "ai-output-handling", "prompt-injection-defense-bypass",
		"ai-agent-security", "model-extraction", "ai-role-override", "csv-injection",
		"ai-system-prompt-disclosure", "ai-input-validation", "llm-ai-security",
		"tool-response-smuggling", "rag-poisoning", "ai-database-access",
		"mcp-plugin-injection", "voice-otp-bypass", "sim-swap",
		"ss7", "esim-provisioning", "messaging-abuse", "location-services",
		"carrier-api-misconfig", "msisdn-enumeration",
		"agent-memory-context-exploitation", "log-injection",
		"ai-saas", "second-order", "jndi-injection", "expression-language-injection",
		"business-logic", "coupon-abuse", "crlf-injection", "rate-limiting-bypass",
		"host-header-injection", "websocket-security", "soap", "payment-ecommerce",
		"fintech", "kyc-bypass", "referral-fraud", "subscription-bypass",
		"open-proxy", "http3-stream-smuggling",
	}
	tools := []string{
		"obsidra_test_account", "traffic_search", "traffic_get", "record_fact",
		"report_finding", "bind_finding_traffic", "program_intel",
		"oob_create", "oob_hits", "browser_session",
	}
	validationRE := regexp.MustCompile(`(?m)^##\s+(validation|false positive)`)
	evidenceRE := regexp.MustCompile(`(?m)^##\s+(evidence|impact)`)
	platformRE := regexp.MustCompile(`(?m)^##\s+platform execution`)
	seen := map[string]bool{}
	for _, name := range deepened {
		if seen[name] {
			t.Errorf("%s: listed twice in the deepened set", name)
		}
		seen[name] = true
		body, readErr := os.ReadFile(filepath.Join(root, "skills", name, "SKILL.md"))
		if readErr != nil {
			t.Errorf("%s: cannot read SKILL.md: %v", name, readErr)
			continue
		}
		text := string(body)
		lower := strings.ToLower(text)
		if !validationRE.MatchString(lower) {
			t.Errorf("%s: no validation or false-positive section heading", name)
		}
		if !evidenceRE.MatchString(lower) {
			t.Errorf("%s: no evidence or impact section heading", name)
		}
		if !platformRE.MatchString(lower) {
			t.Errorf("%s: no platform execution path section heading", name)
			continue
		}
		// The path section must itself name at least one real platform tool; a bare heading
		// above a generic footer is not a platform execution path.
		start := platformRE.FindStringIndex(lower)[0]
		rest := lower[start:]
		if i := strings.Index(rest[len("## platform execution"):], "\n## "); i >= 0 {
			rest = rest[:len("## platform execution")+i]
		}
		cited := 0
		for _, tool := range tools {
			if strings.Contains(rest, tool) {
				cited++
			}
		}
		if cited < 1 {
			t.Errorf("%s: platform execution path cites no real tool", name)
		}
	}
}
