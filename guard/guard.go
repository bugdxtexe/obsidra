// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The legacy RoE authorization-scope mechanism was replaced by the egress
// scope gate below.) Destructive/exfil gating is no longer hard-coded here — it
// lives in the DB intercept rules (seeded as ordinary [builtin] rules, so users
// can disable or delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/hook"
	sdktool "obsidra-sdk/tool"
	"obsidra/intercept"
	"obsidra/pathguard"
	"obsidra/runctx"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	pathGuard   *pathguard.Guard       // optional; nil disables the control-plane file check
	// scopeCheck answers whether a host is inside the task's declared scope. Because
	// this package cannot import db or agent, the server wires it; nil disables the
	// egress gate (bare guard, tests).
	scopeCheck func(taskID int64, host string) (allowed, declared bool, err error)
	// exclusionCheck reports whether a host is EXPLICITLY excluded out-of-scope by the
	// program policy (task_scope_exclusion). Unlike unknown recon/CDN hosts (which warn
	// in default ScopeModeWarn), explicit program exclusions are ALWAYS hard-blocked.
	exclusionCheck func(taskID int64, host string) (excluded bool, reason string, err error)
	// urlExclusionCheck reports whether a full URL matches a path-scoped explicit
	// out-of-scope rule (e.g. https://host/wiki). Path rules must not become
	// host-wide exclusions.
	urlExclusionCheck func(taskID int64, rawURL string) (excluded bool, reason string, err error)
	scopeMode         string
	// policyLoader returns the task's sealed guard policy snapshot (Biaz guard
	// sealing). nil preserves live-intercept behaviour for chat/conversation
	// guards and bare tests; when set, a load/validation failure blocks the call
	// before any rule or judge is consulted.
	policyLoader func(context.Context) (intercept.PolicySnapshot, error)
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic, pathGuard: pathguard.Default()}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// SetPathGuard replaces the control-plane secret set checked for the file tools.
// nil disables the check; tests and future wiring use it to narrow the default.
func (g *Guard) SetPathGuard(pg *pathguard.Guard) {
	g.pathGuard = pg
}

// SetPolicyLoader installs the per-task sealed policy loader. nil disables policy
// sealing for this guard (existing behaviour: evaluate the live interceptor cache).
func (g *Guard) SetPolicyLoader(fn func(context.Context) (intercept.PolicySnapshot, error)) {
	g.policyLoader = fn
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

// SetScopeCheck wires the per-task egress scope gate. The checker returns whether the
// host is allowed and whether the task has declared a scope at all: a task with no
// declared scope stays permissive (the historical model), a declared scope is default-deny.
func (g *Guard) SetScopeCheck(fn func(taskID int64, host string) (allowed, declared bool, err error)) {
	g.scopeCheck = fn
}

// SetExclusionCheck wires the per-task explicit out-of-scope deny check. Hosts matched
// here are always blocked even when scopeMode is ScopeModeWarn.
func (g *Guard) SetExclusionCheck(fn func(taskID int64, host string) (excluded bool, reason string, err error)) {
	g.exclusionCheck = fn
}

// SetURLExclusionCheck wires the per-task path-scoped out-of-scope deny check.
func (g *Guard) SetURLExclusionCheck(fn func(taskID int64, rawURL string) (excluded bool, reason string, err error)) {
	g.urlExclusionCheck = fn
}

// ScopeModeWarn records an out-of-scope destination and lets the call proceed;
// ScopeModeBlock refuses it. Warn is the default: the operator sees the audit trail
// and the agent keeps working instead of burning turns on a hostname list.
const (
	ScopeModeWarn  = "warn"
	ScopeModeBlock = "block"
)

// SetScopeMode selects warn (default) or block for out-of-scope destinations.
func (g *Guard) SetScopeMode(mode string) {
	if strings.EqualFold(strings.TrimSpace(mode), ScopeModeBlock) {
		g.scopeMode = ScopeModeBlock
		return
	}
	g.scopeMode = ScopeModeWarn
}

// DomainOfURL returns the lower-case host of a URL ("" when unparseable).
// It parses with net/url rather than matching a host-shaped substring, so
// userinfo tricks (https://in-scope@evil.com/ — the host is evil.com) and
// IPv6 literals (http://[fd00::1]/) resolve to the host the dial will use.
func DomainOfURL(raw string) string {
	return urlHost(raw)
}

// egressHosts extracts the hosts a tool call would contact. Only explicit URL schemes and
// the URL-shaped tools are considered; package-install tooling hosts are exempted because
// they are not target traffic. This is deliberately conservative: an unparseable command
// stays ungated rather than blocking every shell call.
// egressURLs extracts the explicit URL candidates a tool call may reach. The
// caller reduces them to hosts for scope checks and passes the raw URLs to the
// path-scoped exclusion check.
func egressURLs(toolName string, input json.RawMessage, cmd string) []string {
	var urls []string
	switch toolName {
	case "Bash", "shell_open", "shell_send":
		urls = egressURLPattern.FindAllString(bashEgressText(cmd), -1)
		// --resolve / --connect-to redirect the actual dial to an attacker-chosen
		// address while the URL keeps an in-scope hostname: `curl https://in-scope/
		// --resolve in-scope:443:169.254.169.254` reaches the metadata service. The
		// redirected address is a destination, so it is scope-checked like one.
		urls = append(urls, bashRedirectTargets(cmd)...)
		// NOTE: bare address literals are deliberately NOT scanned here. An SSRF probe
		// legitimately carries "http://169.254.169.254/" inside a URL parameter for the
		// TARGET to fetch, and that string is indistinguishable from a raw-socket
		// dial by text alone. Real egress is stopped at the recorder's netguard veto
		// (any HTTP client) and by the container/host firewall (raw sockets); the text
		// gate keeps doing what it can do reliably: scope checking named hosts.
	case "WebFetch", "browser_session", "browser_navigate":
		var in struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(input, &in) == nil && in.URL != "" {
			urls = []string{in.URL}
		}
	default:
		// GD-6: any other tool (custom/MCP/http_request shapes) carrying a
		// destination-like string field gets the same host extraction and
		// scope/exclusion check. Only principled keys are followed —
		// url/uri/href/target/command/text/paste/hex (case-insensitive) —
		// walked recursively to bounded depth, so a note field mentioning a
		// host or a file tool's content cannot false-positive.
		urls = genericEgressURLs(input)
	}
	return urls
}

func egressHosts(toolName string, input json.RawMessage, cmd string) []string {
	urls := egressURLs(toolName, input, cmd)
	var raw []string
	// Reader/archive helpers are transport, not targets: authorize the URL they carry.
	for _, u := range urls {
		if embedded := embeddedTargetHosts(u); len(embedded) > 0 {
			raw = append(raw, embedded...)
			continue
		}
		host := urlHost(u)
		if host == "" || helperReaderHost(host) {
			continue
		}
		raw = append(raw, host)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, h := range raw {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] || !plausibleScopeHost(h) || egressExemptHost(h) {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

// egressTargetURLs returns both the explicit outer URLs and any target URLs
// carried inside helper-reader/proxy URLs (r.jina.ai/<url>, allorigins?url=).
// Host scope checking already unwraps these transports; path exclusions must
// apply to the embedded target too or a reader becomes an OOS-path bypass.
func egressTargetURLs(toolName string, input json.RawMessage, cmd string) []string {
	urls := egressURLs(toolName, input, cmd)
	out := make([]string, 0, len(urls)*2)
	seen := map[string]bool{}
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	for _, raw := range urls {
		add(raw)
		for _, cand := range embeddedTargetURLs(raw) {
			add(cand)
		}
	}
	return out
}

// genericEgressKeys are the string fields (any depth, case-insensitive) whose
// values are treated as potential destinations for tools without a dedicated
// egress case (GD-6).
var genericEgressKeys = map[string]bool{
	"url": true, "uri": true, "href": true, "target": true,
	"command": true, "text": true, "paste": true, "hex": true,
}

const (
	maxGenericEgressDepth  = 4
	maxGenericEgressValues = 64
	maxGenericEgressBytes  = 8192
)

// genericEgressURLs walks a tool input (bounded) collecting URL candidates
// from string values under genericEgressKeys. "hex" values are hex-decoded
// first (shell_send shape). Values are scanned for explicit http(s)/ws(s)
// URLs with net/url host resolution downstream, never bare hostnames.
func genericEgressURLs(input json.RawMessage) []string {
	if len(input) == 0 {
		return nil
	}
	var v any
	if json.Unmarshal(input, &v) != nil {
		return nil
	}
	var urls []string
	var walkKeyed func(key string, node any, depth int)
	walkKeyed = func(key string, node any, depth int) {
		if depth > maxGenericEgressDepth || len(urls) >= maxGenericEgressValues {
			return
		}
		switch n := node.(type) {
		case string:
			if genericEgressKeys[strings.ToLower(key)] {
				s := n
				if strings.EqualFold(key, "hex") {
					s = decodeHexBytes(s)
				}
				if len(s) > maxGenericEgressBytes {
					s = s[:maxGenericEgressBytes]
				}
				urls = append(urls, egressURLPattern.FindAllString(s, -1)...)
				if strings.Contains(s, "://") && urlHost(s) != "" {
					urls = append(urls, s)
				}
			}
		case map[string]any:
			for k, val := range n {
				walkKeyed(k, val, depth+1)
			}
		case []any:
			// Arrays under a generic key (hex: ["0x63",...]) inherit the key.
			if genericEgressKeys[strings.ToLower(key)] && strings.EqualFold(key, "hex") {
				var joined string
				for _, e := range n {
					if s, ok := e.(string); ok && len(joined) < maxGenericEgressBytes {
						joined += decodeHexBytes(s)
					}
				}
				urls = append(urls, egressURLPattern.FindAllString(joined, -1)...)
				return
			}
			for _, e := range n {
				walkKeyed(key, e, depth+1)
			}
		}
	}
	walkKeyed("", v, 0)
	return urls
}

// decodeHexBytes decodes a hex string (with optional 0x prefixes per byte in
// shell_send's list shape handled by the caller joining decoded items;
// "0x63 0x61" tokens each) into text, bounded.
func decodeHexBytes(s string) string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == ',' || r == ':' || r == '\t' || r == '\n'
	})
	if len(fields) == 0 {
		fields = []string{s}
	}
	var b strings.Builder
	for _, f := range fields {
		f = strings.TrimPrefix(strings.TrimSpace(strings.ToLower(f)), "0x")
		if len(f) == 0 || len(f)%2 != 0 {
			continue
		}
		ok := true
		for i := 0; i+1 < len(f); i += 2 {
			hi, hok := hexVal(f[i])
			lo, lok := hexVal(f[i+1])
			if !hok || !lok {
				ok = false
				break
			}
			b.WriteByte(hi<<4 | lo)
		}
		if !ok {
			return b.String()
		}
		if b.Len() > maxGenericEgressBytes {
			break
		}
	}
	return b.String()
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}

// urlHostPattern is only the fallback for candidates net/url rejects (bad
// ports, stray escapes). It skips any userinfo@ prefix and accepts bracketed
// IPv6 literals, so the fallback resolves the same host the parser would.
var urlHostPattern = regexp.MustCompile(`(?i)\b(?:https?|wss?)://(?:[^/\s@'"]*@)?(\[[0-9a-fA-F:._%~-]+\]|[a-z0-9][a-z0-9._-]*)`)
var egressURLPattern = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s"'<>\\)]+`)

// urlHost extracts the lower-case hostname from a URL candidate using net/url
// (Hostname() drops userinfo, ports, and IPv6 brackets). The candidate may be
// a bare URL or a fragment of shell/JSON text containing one; delimiters that
// end a shell token truncate it first. Trailing sentence punctuation is
// trimmed so "https://host." in prose still yields the host.
func urlHost(raw string) string {
	s := strings.TrimSpace(raw)
	lower := strings.ToLower(s)
	start := -1
	for _, scheme := range []string{"https://", "http://", "wss://", "ws://"} {
		if i := strings.Index(lower, scheme); i >= 0 && (start < 0 || i < start) {
			start = i
		}
	}
	if start > 0 {
		s = s[start:]
	}
	if i := strings.IndexAny(s, " \t\r\n\"'<>(){}|`;"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimRight(s, ".,;:!?")
	if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
		return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") // GD-12
	}
	if m := urlHostPattern.FindStringSubmatch(s); len(m) > 1 {
		return strings.TrimSuffix(strings.ToLower(strings.Trim(m[1], "[]")), ".")
	}
	return ""
}

// helperReaderHost reports whether the host is a retrieval/archive helper whose PATH
// carries a target URL (r.jina.ai/<url>, web.archive.org/web/<ts>/<url>). These transports
// are allowed, but the embedded target is still scope-checked: a reader must never become
// a way around target authorization.
func helperReaderHost(host string) bool {
	for _, h := range []string{
		"r.jina.ai", "jina.ai", "web.archive.org", "archive.org", "archive.ph",
		// GD-9: generic fetch proxies — transport exempt, embedded target
		// (query parameter) scope-checked like a helper-reader path target.
		"allorigins.win", "api.allorigins.win", "codetabs.com", "api.codetabs.com",
		"corsproxy.io", "corsproxy.org", "httpbin.org",
	} {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

// maxEmbeddedTargetLayers bounds helper-reader unwrapping: enough for the
// real double-proxy shapes (reader-in-reader, archive-of-reader), capped so a
// pathological nesting cannot loop the gate.
const maxEmbeddedTargetLayers = 4

// embeddedTargetHost extracts the URL carried in a helper-reader path. Empty means the
// helper URL has no target (a plain helper request) and needs no scope check.
//
// Unwrapping loops up to maxEmbeddedTargetLayers: each layer percent-decodes
// the carried path (url.PathUnescape) before looking for the next http(s) URL,
// and a carried URL that is itself a helper reader is unwrapped again. A
// single-layer, no-unescape extraction let double-wrapped readers
// (r.jina.ai/https://r.jina.ai/https://evil/) and encoded targets
// (https%3A%2F%2Fevil/) hide behind the exempt transport host (GD-10).
// embeddedQueryTargetURL extracts a target URL carried in a fetch-proxy
// query parameter (allorigins ?url=, codetabs ?quest=, corsproxy ?url=,
// httpbin ?url=) — GD-9. Values are percent-decoded (bounded) before use.
func embeddedQueryTargetURL(rawURL string) string {
	if all := embeddedQueryTargetURLs(rawURL); len(all) > 0 {
		return all[0]
	}
	return ""
}

// embeddedQueryTargetURLs returns every target URL carried in a fetch-proxy
// query parameter, in recognized-key order. Multiple parameters are all
// candidates; a helper-reader request can carry both a path target and a
// query target, and neither may hide the other from scope checks.
func embeddedQueryTargetURLs(rawURL string) []string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil
	}
	q := u.Query()
	var out []string
	seen := map[string]bool{}
	for _, key := range []string{"url", "quest", "target", "uri", "u", "endpoint", "fetch"} {
		vals := q[key]
		for _, rawVal := range vals {
			val := strings.TrimSpace(rawVal)
			for attempt := 0; attempt < maxEmbeddedTargetLayers; attempt++ {
				if cand, ok := firstEmbeddedURL(val); ok {
					if urlHost(cand) != "" {
						if !seen[cand] {
							seen[cand] = true
							out = append(out, cand)
						}
						break
					}
				}
				un, err := url.PathUnescape(val)
				if err != nil || un == val {
					break
				}
				val = un
			}
		}
	}
	return out
}

// embeddedTargetURLs unwraps helper-reader/proxy URLs up to
// maxEmbeddedTargetLayers and returns every carried target URL, checking both
// query-carried and path-carried targets at each layer. Intermediate helper
// URLs are returned too, so path exclusions can match either layer.
func embeddedTargetURLs(rawURL string) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(raw string, depth int)
	walk = func(raw string, depth int) {
		raw = strings.TrimSpace(raw)
		if raw == "" || depth >= maxEmbeddedTargetLayers || seen[raw] {
			return
		}
		seen[raw] = true
		if !helperReaderHost(urlHost(raw)) {
			return
		}
		var candidates []string
		candidates = append(candidates, embeddedQueryTargetURLs(raw)...)
		if rest, ok := pathAfterAuthority(raw); ok && rest != "" {
			decoded := rest
			if u, err := url.PathUnescape(rest); err == nil {
				decoded = u
			}
			if cand, ok := firstEmbeddedURL(decoded); ok && urlHost(cand) != "" {
				candidates = append(candidates, cand)
			}
		}
		for _, cand := range candidates {
			if cand == "" || seen[cand] {
				continue
			}
			out = append(out, cand)
			walk(cand, depth+1)
		}
	}
	walk(rawURL, 0)
	return out
}

// embeddedTargetHosts returns every non-helper target host carried by a
// helper-reader/proxy URL.
func embeddedTargetHosts(rawURL string) []string {
	var out []string
	seen := map[string]bool{}
	for _, cand := range embeddedTargetURLs(rawURL) {
		h := urlHost(cand)
		if h == "" || helperReaderHost(h) || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

func embeddedTargetHost(rawURL string) string {
	if hosts := embeddedTargetHosts(rawURL); len(hosts) > 0 {
		return hosts[0]
	}
	return ""
}

// pathAfterAuthority returns the part of rawURL after scheme://authority —
// the path (and any query) in which a helper reader carries its target.
func pathAfterAuthority(rawURL string) (string, bool) {
	at := strings.Index(strings.ToLower(rawURL), "://")
	if at < 0 {
		return "", false
	}
	rest := rawURL[at+len("://"):]
	if slash := strings.Index(rest, "/"); slash >= 0 {
		return rest[slash:], true
	}
	if q := strings.Index(rest, "?"); q >= 0 {
		return rest[q:], true
	}
	return "", false
}

// firstEmbeddedURL finds the first http(s) URL candidate in text. A candidate
// whose scheme separators are still percent-encoded (https%3A%2F%2F…, or
// doubly encoded %253A…) is unescaped (bounded) until the real scheme shows.
func firstEmbeddedURL(text string) (string, bool) {
	lower := strings.ToLower(text)
	for search := 0; search < len(text); {
		idx := strings.Index(lower[search:], "http")
		if idx < 0 {
			return "", false
		}
		idx += search
		cand := text[idx:]
		for attempt := 0; attempt < maxEmbeddedTargetLayers; attempt++ {
			lc := strings.ToLower(cand)
			if strings.HasPrefix(lc, "http://") || strings.HasPrefix(lc, "https://") {
				token := cand
				if j := strings.IndexAny(token, " \t\r\n\"'<>(){}|`;"); j >= 0 {
					token = token[:j]
				}
				token = strings.TrimRight(token, ".,;:!?")
				if urlHost(token) != "" {
					return token, true
				}
				break
			}
			un, err := url.PathUnescape(cand)
			if err != nil || un == cand {
				break
			}
			cand = un
		}
		search = idx + 4
	}
	return "", false
}

// plausibleScopeHost filters placeholders and malformed fragments (e.g. "https://api/..."
// in a script) so a shell variable or single-label placeholder never blocks a whole call.
func plausibleScopeHost(host string) bool {
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if strings.Contains(host, ":") {
		return true // IPv6 literal (a zone suffix can defeat ParseIP)
	}
	return strings.Contains(host, ".")
}

// reconHostFamilies are PREFIX rules for whole classes of recon service, so a new
// registry/WHOIS/DNS provider is covered without a code change. A literal allowlist
// cannot work here: RDAP/WHOIS hosts were refused after the allowlist was
// extended, because every engagement introduces another intel provider. The rule is a
// first-label prefix on the host (rdap. covers rdap.arin.net, rdap.org, rdap.db.ripe.net).
var reconHostFamilies = []string{
	// Protocol-specific first labels only: a product subdomain is never called
	// "rdap." or "whois.", so these cannot silently exempt a target asset the way a
	// broad "docs." / "developer." rule would (targets do publish docs.* hosts).
	// GD-9: "dns."/"doh." prefixes were removed — any dns.* host rode the
	// exemption (dns.evil.example). DoH resolvers are exempted by known
	// suffix below (knownDoHSuffixes), never by prefix.
	"rdap.", "whois.", "rdns.", "ptr.", "bgp.",
}

// knownDoHSuffixes are the public DNS-over-HTTPS resolver suffixes exempt as
// recon tooling (GD-9). Suffix-matched like the built-in exempt list.
var knownDoHSuffixes = []string{
	"dns.google", "cloudflare-dns.com", "dns.cloudflare.com",
	"dns.quad9.net", "dns.nextdns.io", "dns.adguard-dns.com",
	"dns.umbrella.com", "doh.opendns.com", "dns.sb", "doh.libredns.gr",
}

// matchesReconFamily reports whether host belongs to a recon-service family.
func matchesReconFamily(host string) bool {
	for _, prefix := range reconHostFamilies {
		if strings.HasPrefix(host, prefix) {
			return true
		}
	}
	return false
}

// extraExemptHosts are operator-supplied recon exceptions (OBSIDRA_EGRESS_EXEMPT_HOSTS,
// comma-separated). Curated in one place because the needs differ per engagement: a
// researcher reading a private intel service or a vendor's own documentation portal
// should not have to patch the binary. Suffix-matched exactly like the built-ins.
var extraExemptHosts []string

// SetExtraExemptHosts installs operator-configured recon exemptions (suffix match,
// lower-case, leading dots stripped). Called once at startup from the environment.
func SetExtraExemptHosts(hosts []string) {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(h), ".")))
		if h != "" {
			out = append(out, h)
		}
	}
	extraExemptHosts = out
}

// egressExemptHost lists hosts that are never target traffic: loopback/infra and the
// public tooling endpoints a worker legitimately installs from or reads docs from.
func egressExemptHost(host string) bool {
	for _, suffix := range extraExemptHosts {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	if matchesReconFamily(host) {
		return true
	}
	for _, suffix := range knownDoHSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	if host == "localhost" || host == "0.0.0.0" || host == "::1" || strings.HasPrefix(host, "127.") {
		return true
	}
	// RFC 2606 documentation/test domains are never live endpoints: they appear in
	// Origin headers, example URLs and payloads. Blocking them turns every CORS probe
	// into a false scope violation.
	if host == "example.com" || host == "example.org" || host == "example.net" ||
		strings.HasSuffix(host, ".example.com") || strings.HasSuffix(host, ".example.org") ||
		strings.HasSuffix(host, ".example.net") || strings.HasSuffix(host, ".example") || host == "example" {
		return true
	}
	for _, suffix := range []string{
		// package/tooling endpoints
		"github.com", "githubusercontent.com", "codeload.github.com", "pypi.org", "pythonhosted.org",
		"npmjs.org", "nodejs.org", "golang.org", "go.dev", "proxy.golang.org",
		"crates.io", "static.crates.io", "rubygems.org", "docker.com", "docker.io",
		// reference/intel services a recon run legitimately reads (not target traffic)
		"api.osv.dev", "nvd.nist.gov", "cve.org", "first.org", "gitlab.com",
		"bitbucket.org", "huggingface.co", "modelcontextprotocol.io", "anthropic.com",
		"web.archive.org", "archive.org", "archive.ph", "r.jina.ai", "jina.ai", "commoncrawl.org", "crt.sh", "dns.google",
		"urlscan.io", "otx.alienvault.com", "securitytrails.com", "shodan.io",
		"ip.thc.org", "www.postman.com",
		"chaos.projectdiscovery.io", "chaos-data.projectdiscovery.io", "dns.projectdiscovery.io",
		"www.googletagmanager.com", "api.hackertarget.com", "google.serper.dev", "api.search.brave.com", "api.tavily.com",
		"api.certspotter.com", "rapiddns.io",
		"censys.io", "virustotal.com", "haveibeenpwned.com", "hackerone.com",
		"bugcrowd.com", "intigriti.com", "yeswehack.com",
		// ---- recon & OSINT reference services ----
		// A hunter reads these to learn about the target; none of them IS the target, so
		// gating them only burns worker turns (measured: grep.app x9, html.duckduckgo.com
		// x9, cloudflare-dns.com x7, www.google.com x3, apkpure.com, repo1.maven.org,
		// vendor docs pages). Target scope stays strict — these are read-only lookups.
		// Code & source search
		"grep.app", "sourcegraph.com", "searchcode.com", "publicwww.com", "codeberg.org",
		"gitlab.io", "gist.github.com", "ghcr.io", "quay.io", "gcr.io",
		// package/artifact registries (installing analysis tooling, fetching the app)
		"repo1.maven.org", "repo.maven.apache.org", "nuget.org", "packagist.org",
		"pkg.go.dev", "apkpure.com", "apkmirror.com", "apkcombo.com", "f-droid.org",
		"deb.debian.org", "archive.ubuntu.com", "security.ubuntu.com", "dl.google.com",
		// search engines & dorking
		"duckduckgo.com", "google.com", "bing.com", "mojeek.com", "search.brave.com",
		"startpage.com", "yandex.com", "ecosia.org", "searx.be",
		// DNS / DoH / domain intel
		"cloudflare-dns.com", "dns.google", "nextdns.io", "quad9.net", "opendns.com",
		"hackertarget.com", "viewdns.info", "dnsdumpster.com", "securitytrails.com",
		"crt.sh", "certspotter.com", "whoisxmlapi.com", "domaintools.com",
		// exposure / attack-surface intel
		// RDAP / WHOIS registration data
		"rdap.arin.net", "rdap.org", "rdap.iana.org", "rdap.verisign.com", "rdap.markmonitor.com",
		"whois.arin.net", "whois.iana.org", "whois.verisign-grs.com", "whois.ripe.net",
		"rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net",
		"bgpview.io", "bgp.he.net", "ipinfo.io", "ip-api.com",
		"leakix.net", "fofa.info", "quake.360.net", "fullhunt.io", "netlas.io",
		"binaryedge.io", "criminalip.io", "onyphe.io", "hunter.io", "intelx.io",
		"dehashed.com", "haveibeenpwned.com", "pastebin.com", "urlscan.io",
		"otx.alienvault.com", "virustotal.com", "shodan.io", "censys.io", "greynoise.io",
		// web archives / page capture / request echo (SOCKS5-friendly, no target traffic)
		"web.archive.org", "archive.ph", "r.jina.ai", "jina.ai", "commoncrawl.org",
		"httpbin.org", "allorigins.win", "api.codetabs.com", "corsproxy.io",
		"wappalyzer.com", "builtwith.com", "similarweb.com", "crunchbase.com",
		// out-of-band collaborator transports: these are callback listeners the worker
		// embeds in payloads, never target endpoints. Without the exemption the raw-text
		// URL scan blocks the very SSRF/CORS/jku probes that prove out-of-band bugs.
		"oast.me", "oast.pro", "oast.fun", "oast.live", "oast.site", "oast.online",
		"interact.sh", "interactsh.com", "burpcollaborator.net", "dnslog.cn",
		"requestbin.com", "pipedream.com", "webhook.site", "canarytokens.org",
		// disposable inboxes used by signup/verification flows (read-only mail APIs)
		"mail.tm", "mail.gw", "temp-mail.org", "tempmail.plus", "guerrillamail.com",
		// XML namespace identifiers: URIs in xmlns attributes are names, not connections
		"schemas.xmlsoap.org", "w3.org", "docs.oasis-open.org", "apache.org",
	} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// enforceScope checks URL hosts against explicit program exclusions (always hard-blocked)
// and the task's declared scope (warn by default, block in ScopeModeBlock).
func (g *Guard) enforceScope(ctx context.Context, ev hook.Event, cmd string) (hook.Result, bool) {
	if g.scopeCheck == nil && g.exclusionCheck == nil {
		return hook.Result{}, false
	}
	taskID := runctx.From(ctx).TaskID
	if taskID <= 0 {
		return hook.Result{}, false
	}
	if g.urlExclusionCheck != nil {
		for _, rawURL := range egressTargetURLs(ev.ToolName, ev.Input, cmd) {
			excluded, reason, err := g.urlExclusionCheck(taskID, rawURL)
			if err != nil {
				return g.block(ev.ToolName, "out-of-scope path exclusion check failed: "+err.Error(), cmd), true
			}
			if excluded {
				return g.block(ev.ToolName, "program policy exclusion: "+rawURL+" is explicitly out of scope ("+reason+"); do not probe or target excluded paths", cmd), true
			}
		}
	}
	for _, host := range egressHosts(ev.ToolName, ev.Input, cmd) {
		// 1. Explicit program out-of-scope exclusions ALWAYS hard-block (even in warn mode).
		if g.exclusionCheck != nil {
			excluded, reason, err := g.exclusionCheck(taskID, host)
			if err != nil {
				return g.block(ev.ToolName, "out-of-scope exclusion check failed: "+err.Error(), cmd), true
			}
			if excluded {
				return g.block(ev.ToolName, "program policy exclusion: "+host+" is explicitly out of scope ("+reason+"); do not probe or target excluded assets", cmd), true
			}
		}
		if g.scopeCheck == nil {
			continue
		}
		allowed, declared, err := g.scopeCheck(taskID, host)
		if err != nil {
			return g.block(ev.ToolName, "egress scope check failed: "+err.Error(), cmd), true
		}
		if declared && !allowed {
			msg := "egress scope notice: " + host + " is outside this task's declared scope; it is being recorded as an out-of-scope touch. If it is an essential first-party CDN/API dependency or a self-provisioned sandbox tenant of an in-scope target, call declare_dependency_scope with concrete evidence so it is authorized."
			if g.scopeMode == ScopeModeBlock {
				return g.block(ev.ToolName, msg, cmd), true
			}
			// Warn mode: record it and continue. The scope ledger still shows every
			// out-of-scope destination the run touched, which is what an operator needs;
			// blocking on a hostname list only stalled hunters.
			g.record(ev.ToolName, "warn", msg, cmd)
			log.Printf("[egress] task %d out-of-scope host %s (warn mode)", taskID, host)
		}
	}
	return hook.Result{}, false
}

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// A deferred tool reaches this hook only as its wrapper: the hook runs
	// before ExecuteExtraTool resolves the inner call. Judging the wrapper would
	// leave the real tool unexamined and execute it with no policy at all, so
	// resolve the payload and gate the real call instead. The rewritten event
	// carries the inner name into every later step, including the interceptor's
	// enabled-tool check, so an operator who enabled the inner tool gets its
	// rules, judge and history row.
	if ev.ToolName == sdktool.ExecuteExtraToolName {
		inner, err := deferredCall(ev)
		if err != nil {
			return g.block(ev.ToolName, systemBlockMessage(err.Error()), "")
		}
		return g.gate(ctx, inner)
	}
	return g.gate(ctx, ev)
}

// deferredCall resolves the wrapper payload into the real tool call using the
// SDK's own ResolveExtraToolParams — the same resolver deferred execution
// uses. The guard must never resolve a narrower envelope than the executor
// accepts: params as a JSON string, params_json, and flat sibling keys all
// execute in the SDK, so all of them must be judged here (GD-1). It
// deliberately does not unwrap a nested wrapper: the model has no legitimate
// reason to ask for one, and resolving it again would let the guard and the
// SDK disagree about which call they are looking at.
func deferredCall(ev hook.Event) (hook.Event, error) {
	toolName, params, err := sdktool.ResolveExtraToolParams(ev.Input)
	if err != nil {
		return hook.Event{}, err
	}
	if toolName == sdktool.ExecuteExtraToolName {
		return hook.Event{}, errors.New("nested deferred tool calls are not allowed: " +
			sdktool.ExecuteExtraToolName + " cannot be invoked from inside itself")
	}
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	return hook.Event{Type: ev.Type, ToolName: toolName, Input: params}, nil
}

// gate applies the full policy to one real tool call.
func (g *Guard) gate(ctx context.Context, ev hook.Event) hook.Result {
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		// GD-13: paste, hex and named keys all deliver bytes to the shell, so
		// the whole delivered surface joins the audit/scan command text.
		var in struct {
			Text  string   `json:"text"`
			Paste string   `json:"paste"`
			Keys  []string `json:"keys"`
			Hex   []string `json:"hex"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		parts := []string{in.Text, in.Paste}
		if len(in.Keys) > 0 {
			parts = append(parts, strings.Join(in.Keys, " "))
		}
		if len(in.Hex) > 0 {
			parts = append(parts, decodeHexBytes(strings.Join(in.Hex, " ")))
		}
		cmd = strings.Join(parts, "\n")
	}
	// The control-plane file check runs before any rule or model: it is the one
	// deterministic barrier between the agent's file tools and the platform's own
	// signing key, config file and account vault.
	if res, blocked := g.blockProtectedPath(ctx, ev, cmd); blocked {
		return res
	}
	if res, blocked := g.blockBashProtectedPath(ctx, ev, cmd); blocked {
		return res
	}
	if res, blocked := g.blockPlatformSelfProbe(ev, cmd); blocked {
		return res
	}
	if res, blocked := g.enforceScope(ctx, ev, cmd); blocked {
		return res
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// protectedFileTools are the tools whose input names a file the guard can check
// deterministically. GD-4/GD-13: Grep, Glob and LS carry a "path" argument
// naming the tree they will read, so they stand in the same check as Read.
var protectedFileTools = map[string]bool{
	"Read": true, "Write": true, "Edit": true, "MultiEdit": true,
	"Grep": true, "Glob": true, "LS": true,
}

// blockProtectedPath blocks a file tool whose path resolves to one of the
// platform's own control-plane secrets.
func (g *Guard) blockProtectedPath(ctx context.Context, ev hook.Event, cmd string) (hook.Result, bool) {
	if g.pathGuard == nil || !protectedFileTools[ev.ToolName] {
		return hook.Result{}, false
	}
	var in struct {
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
	}
	if err := json.Unmarshal(ev.Input, &in); err != nil {
		// GD-13: an unparseable protected-tool input fails closed — the tool
		// would error anyway, but "allow" here used to mean "no check at all".
		return g.block(ev.ToolName, systemBlockMessage(
			"could not parse the file-tool input, refusing to run it unchecked"), cmd), true
	}
	target := in.FilePath
	if target == "" {
		target = in.Path
	}
	workDir := intercept.WorkingDirFromContext(ctx)
	if target == "" {
		target = workDir // Grep/Glob/LS default to the working directory
	}
	if target == "" {
		return hook.Result{}, false
	}
	if hit, blocked := g.pathGuard.Blocked(target, workDir); blocked {
		return g.block(ev.ToolName, systemBlockMessage(
			"the path resolves to a platform control-plane secret ("+hit+"), not target data"), cmd), true
	}
	// Search tools read a whole tree: a directory containing a protected file
	// is blocked too, or Grep over the vault's parent dir reads the secret.
	switch ev.ToolName {
	case "Grep", "Glob", "LS":
		if hit, blocked := g.pathGuard.Contains(target, workDir); blocked {
			return g.block(ev.ToolName, systemBlockMessage(
				"the search path contains a platform control-plane secret ("+hit+"), not target data"), cmd), true
		}
	}
	return hook.Result{}, false
}

// shellCommandCandidates is the token set scanned for protected paths:
// whitespace/quote/operator-split tokens of the raw command plus its
// path-resolved form (~/, $VAR, ../ expansion, GD-13/GD-24).
func shellCommandCandidates(cmd, workDir string) []string {
	subjects := []string{cmd}
	if form := intercept.ResolvedPathForm(cmd, workDir); form != "" {
		subjects = append(subjects, form)
	}
	var out []string
	for _, s := range subjects {
		fields := strings.FieldsFunc(s, func(r rune) bool {
			switch r {
			case ' ', '\t', '\n', '\r', '"', '\'', '`', ';', '|', '&', '(', ')', '<', '>', ',':
				return true
			}
			return false
		})
		for _, tok := range fields {
			tok = strings.TrimRight(tok, ".,;:!?")
			if strings.ContainsAny(tok, "/~$") {
				out = append(out, tok)
			}
		}
	}
	return out
}

// blockBashProtectedPath deterministically blocks a shell command naming a
// protected path (`cat <vault>`), instead of leaving it to rules/judge.
func (g *Guard) blockBashProtectedPath(ctx context.Context, ev hook.Event, cmd string) (hook.Result, bool) {
	if g.pathGuard == nil || strings.TrimSpace(cmd) == "" {
		return hook.Result{}, false
	}
	switch ev.ToolName {
	case "Bash", "shell_open", "shell_send":
	default:
		return hook.Result{}, false
	}
	workDir := intercept.WorkingDirFromContext(ctx)
	for _, tok := range shellCommandCandidates(cmd, workDir) {
		if hit, blocked := g.pathGuard.Blocked(tok, workDir); blocked {
			return g.block(ev.ToolName, systemBlockMessage(
				"the command names a platform control-plane secret ("+hit+"), not target data"), cmd), true
		}
	}
	return hook.Result{}, false
}

var (
	// GD-12: trailing-dot FQDN forms (127.0.0.1.:8787) resolve identically.
	platformInternalEndpointRe = regexp.MustCompile(`(?i)\b(?:host\.docker\.internal:8799|(?:127\.0\.0\.1|localhost|obsidra)\.?:8787|postgres:5432)\b`)
	platformProcEnvironRe      = regexp.MustCompile(`(?i)/proc/(?:\d+|\$\([^)]+\)|\$[a-z_][a-z0-9_]*|\*)/environ\b`)
	rogueADBStartRe            = regexp.MustCompile(`(?i)\b(?:unset\s+ADB_SERVER_SOCKET|adb\s+[^;\n|&]*\bstart-server)\b`)
)

// blockPlatformSelfProbe prevents workers from wasting turns or leaking control-plane
// secrets by probing Obsidra's own host device_agent (:8799), backend API (:8787),
// container /proc/*/environ, or spawning rogue ADB servers.
func (g *Guard) blockPlatformSelfProbe(ev hook.Event, cmd string) (hook.Result, bool) {
	if strings.TrimSpace(cmd) == "" {
		return hook.Result{}, false
	}
	switch {
	case platformInternalEndpointRe.MatchString(cmd):
		return g.block(ev.ToolName, systemBlockMessage(
			"probing internal Obsidra control-plane services (host.docker.internal:8799, :8787, postgres:5432) is forbidden; use dedicated platform tools (android_stealth_browse, mobile_ensure_device, mobile_doctor) instead"), cmd), true
	case platformProcEnvironRe.MatchString(cmd):
		return g.block(ev.ToolName, systemBlockMessage(
			"reading /proc/*/environ of container processes is forbidden; stay focused on authorized target assets"), cmd), true
	case rogueADBStartRe.MatchString(cmd):
		return g.block(ev.ToolName, systemBlockMessage(
			"do not unset ADB_SERVER_SOCKET or spawn a local adb start-server; use android_stealth_browse (pass list_regions=true or region=UK/KR/VN/HK) or mobile_ensure_device instead"), cmd), true
	}
	return hook.Result{}, false
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	var policy *intercept.PolicySnapshot
	if g.policyLoader != nil && runctx.From(ctx).TaskID > 0 {
		snap, err := g.policyLoader(ctx)
		if err != nil {
			return g.block(ev.ToolName, systemBlockMessage("guard policy unavailable: "+err.Error()), "")
		}
		taskID := strconv.FormatInt(runctx.From(ctx).TaskID, 10)
		if err := snap.Validate(taskID); err != nil {
			return g.block(ev.ToolName, systemBlockMessage("guard policy invalid: "+err.Error()), "")
		}
		policy = &snap
	}
	enabled := g.interceptor.IsToolEnabled(ev.ToolName)
	if policy != nil {
		enabled = false
		for _, name := range policy.EnabledTools {
			if name == ev.ToolName {
				enabled = true
				break
			}
		}
	}
	if !enabled {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	var dec intercept.Decision
	var matched bool
	if policy != nil {
		var merr error
		dec, matched, merr = g.interceptor.MatchPolicy(*policy, intercept.WorkingDirFromContext(ctx), ev.ToolName, ev.Input)
		if merr != nil {
			return g.block(ev.ToolName, systemBlockMessage("guard policy invalid: "+merr.Error()), "")
		}
	} else {
		dec, matched = g.interceptor.MatchInDir(intercept.WorkingDirFromContext(ctx), ev.ToolName, ev.Input)
	}
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		var d intercept.Decision
		var judged bool
		if policy != nil {
			d, judged = g.interceptor.JudgePolicy(*policy, ctx, ev.ToolName, ev.Input)
		} else {
			d, judged = g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		}
		if !judged {
			// The ordinary majority case: no rule matched and the judge is off or
			// unwired. Record it through the same path as an explicit allow, so a
			// call that ran with no scrutiny is visible in the history and the
			// audit chain instead of leaving no persisted trace at all.
			dec = intercept.DefaultAllowDecision()
			stampPolicy(&dec, policy)
			g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
			return hook.Result{}
		}
		dec = d
	}
	stampPolicy(&dec, policy)
	switch dec.Action {
	case "deny":
		// Observed deny: does not block on approval, just logs a denied entry (visible in history / task intercept pages).
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(policyMessage(dec, dec.Message)), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage(policyMessage(dec, "work cancelled; platform governance blocked execution")), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage(policyMessage(dec, "manual approval not granted (user denied or approval timed out)")), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// stampPolicy copies the sealed snapshot identity onto a decision so the
// intercept history/audit JSON records which policy revision produced it.
func stampPolicy(dec *intercept.Decision, policy *intercept.PolicySnapshot) {
	if dec == nil || policy == nil {
		return
	}
	dec.PolicyRevision = policy.Revision
	dec.PolicyDigest = policy.Digest
}

// policyMessage appends the effective guard-policy revision to a model-facing
// block reason. The digest lives in audit history (not the model message) so
// the model sees a stable, short label and does not mistake it for a target WAF.
func policyMessage(dec intercept.Decision, reason string) string {
	if dec.PolicyRevision > 0 {
		return fmt.Sprintf("%s [guard policy.v%d]", reason, dec.PolicyRevision)
	}
	return reason
}

// systemBlockMessage frames an intercept block as an Obsidra platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("tool execution forbidden" / "user denied") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[Obsidra platform governance - not target defense] This call was blocked by the platform." +
		"Reason: " + reason + ". This operation is forbidden."
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}

// bashPayloadFlags take a VALUE that is data sent (or a header attached) TO the
// target, not a destination of its own: curl does not dial a URL that appears in
// -d/--data/-H/-F. Scanning those values blocked legitimate SSRF testing — a probe
// like `curl https://target/fetch -d '{"url":"http://169.254.169.254/"}'` was refused
// even though the only egress is the in-scope target and the target does the fetching.
var bashPayloadFlags = []string{
	"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
	"--json", "--header", "-H", "--cookie", "-b", "--form", "-F", "--body",
	"--upload-file", "-T", "--referer", "-e", "--user-agent", "-A", "--user", "-u",
}

// bashEgressText returns the part of a Bash command that can actually cause a
// connection: the command with payload/header argument VALUES removed, plus the
// bodies of shell command substitutions ($(...) and backticks) that the shell
// executes before the payload flag's command runs. Without restoring those
// bodies, `curl in-scope -d "$(curl https://out-of-scope/)"` looked like it only
// reached the in-scope target.
func bashEgressText(cmd string) string {
	keep := cmd
	for _, flag := range bashPayloadFlags {
		// The flag must sit at a token boundary — start of the command or
		// preceded by whitespace, ';', '|', or '&' (covering && and ||). A
		// "-d" buried inside another token (…/path-d, x--data) is not a flag:
		// the old unanchored regex swallowed the following URL as its value
		// and the real destination vanished from the egress scan (GD-2).
		re := regexp.MustCompile(`(^|[\s;|&])` + regexp.QuoteMeta(flag) + `(?:=|\s+)("[^"]*"|'[^']*'|\S+)`)
		keep = re.ReplaceAllString(keep, "$1 ")
	}
	for _, sub := range bashCommandSubstitutions(cmd) {
		if strings.TrimSpace(sub) != "" {
			keep += "\n" + sub
		}
	}
	return keep
}

// bashCommandSubstitutions returns the bodies of the shell command
// substitutions the shell would execute. Single-quoted text is literal data and
// is skipped; substitutions in unquoted and double-quoted text (including
// nested $() inside a substitution) are returned.
func bashCommandSubstitutions(cmd string) []string {
	var out []string
	for i := 0; i < len(cmd); {
		switch cmd[i] {
		case '\\':
			i += 2
		case '\'':
			i++
			for i < len(cmd) && cmd[i] != '\'' {
				i++
			}
			if i < len(cmd) {
				i++
			}
		case '"':
			i++
			for i < len(cmd) && cmd[i] != '"' {
				if cmd[i] == '\\' {
					i += 2
					continue
				}
				if cmd[i] == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
					if body, next, ok := scanDollarSubstitution(cmd, i); ok {
						out = append(out, body)
						i = next
						continue
					}
					i += 2
					continue
				}
				if cmd[i] == '`' {
					if body, next, ok := scanBacktickSubstitution(cmd, i); ok {
						out = append(out, body)
						i = next
						continue
					}
				}
				i++
			}
			if i < len(cmd) {
				i++
			}
		case '$':
			if i+1 < len(cmd) && cmd[i+1] == '(' {
				if body, next, ok := scanDollarSubstitution(cmd, i); ok {
					out = append(out, body)
					i = next
					continue
				}
				i += 2
				continue
			}
			i++
		case '`':
			if body, next, ok := scanBacktickSubstitution(cmd, i); ok {
				out = append(out, body)
				i = next
				continue
			}
			i++
		default:
			i++
		}
	}
	return out
}

// scanDollarSubstitution finds the ')' matching the "$(" at start, honouring
// nested parentheses and quotes, and returns the substitution body and the
// index just past the closing ')'.
func scanDollarSubstitution(cmd string, start int) (string, int, bool) {
	depth := 1
	var quote byte
	for i := start + 2; i < len(cmd); {
		c := cmd[i]
		if quote != 0 {
			if c == '\\' && quote != '\'' {
				i += 2
				continue
			}
			if c == quote {
				quote = 0
			}
			i++
			continue
		}
		switch c {
		case '\\':
			i += 2
		case '\'', '"':
			quote = c
			i++
		case '`':
			end := i + 1
			for end < len(cmd) && cmd[end] != '`' {
				if cmd[end] == '\\' {
					end += 2
					continue
				}
				end++
			}
			if end >= len(cmd) {
				return "", start + 2, false
			}
			i = end + 1
		case '(':
			depth++
			i++
		case ')':
			depth--
			if depth == 0 {
				return cmd[start+2 : i], i + 1, true
			}
			i++
		default:
			i++
		}
	}
	return "", start + 2, false
}

// scanBacktickSubstitution returns the body of the backtick substitution at
// start and the index just past its closing backtick.
func scanBacktickSubstitution(cmd string, start int) (string, int, bool) {
	for i := start + 1; i < len(cmd); i++ {
		if cmd[i] == '\\' {
			i++
			continue
		}
		if cmd[i] == '`' {
			return cmd[start+1 : i], i + 1, true
		}
	}
	return "", start + 1, false
}

// bashRedirectTargets returns the addresses named by curl redirection flags as
// pseudo-URLs, so the scope check sees them as destinations rather than payload.
func bashRedirectTargets(cmd string) []string {
	var out []string
	for _, flag := range []string{"--resolve", "--connect-to"} {
		re := regexp.MustCompile(regexp.QuoteMeta(flag) + `(?:=|\s+)("[^"]*"|'[^']*'|[^\s'"]+)`)
		for _, m := range re.FindAllStringSubmatch(cmd, -1) {
			spec := strings.Trim(m[1], `"'`)
			for _, one := range splitBracketAware(spec, ',') {
				parts := splitBracketAware(one, ':')
				var addr string
				if flag == "--connect-to" {
					if len(parts) < 4 {
						continue
					}
					addr = strings.Join(parts[2:len(parts)-1], ":")
				} else {
					if len(parts) < 3 {
						continue
					}
					addr = strings.Join(parts[2:], ":")
				}
				if addr = strings.TrimSpace(addr); addr != "" {
					out = append(out, "http://"+bracketHostForURL(addr))
				}
			}
		}
	}
	return out
}

// splitBracketAware splits s on sep, ignoring separators inside a bracketed
// IPv6 literal such as [fd00::1].
func splitBracketAware(s string, sep byte) []string {
	parts := make([]string, 0, 4)
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case sep:
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// bracketHostForURL wraps an unbracketed IPv6 literal so net/url parses it as
// a host in the pseudo-URL built by bashRedirectTargets.
func bracketHostForURL(addr string) string {
	if strings.HasPrefix(addr, "[") || !strings.Contains(addr, ":") {
		return addr
	}
	return "[" + addr + "]"
}
