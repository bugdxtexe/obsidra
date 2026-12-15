package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"obsidra/db"
)

// MinDiscoveryWordlistEntries enforces a real wordlist run (at least 50 entries)
// so a trivial 1-entry run cannot satisfy criterion (a) of DiscoveryArtifact.
const MinDiscoveryWordlistEntries = 50

// DiscoveryWordlistRun captures criterion (a): at least one curated wordlist run.
// EntriesTested alone is a model-supplied integer, so check (a) also requires
// evidence refs backing the count: TrafficIDs (traffic/exchange IDs recorded
// for the run) or ToolOutputRefs (identifiers of the tool outputs that
// produced the count). AG-6: a bare self-attested number proves nothing.
type DiscoveryWordlistRun struct {
	Wordlist       string   `json:"wordlist"`
	EntriesTested  int      `json:"entries_tested"`
	Discovered     []string `json:"discovered,omitempty"`
	TrafficIDs     []string `json:"traffic_ids,omitempty"`
	ToolOutputRefs []string `json:"tool_output_refs,omitempty"`
}

// UnmarshalJSON tolerates a numeric count in wordlist_run.discovered. Live
// workers send {"discovered": 153} (a count) although the field is a list;
// plain []string decoding failed the whole record_coverage call with
// `json: cannot unmarshal number into Go struct field ... discovered`.
// Accept arrays (strings/numbers), a single string, or a numeric count.
func (r *DiscoveryWordlistRun) UnmarshalJSON(data []byte) error {
	var raw struct {
		Wordlist       string          `json:"wordlist"`
		EntriesTested  int             `json:"entries_tested"`
		Discovered     json.RawMessage `json:"discovered"`
		TrafficIDs     []string        `json:"traffic_ids"`
		ToolOutputRefs []string        `json:"tool_output_refs"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	out := DiscoveryWordlistRun{
		Wordlist: raw.Wordlist, EntriesTested: raw.EntriesTested,
		TrafficIDs: raw.TrafficIDs, ToolOutputRefs: raw.ToolOutputRefs,
	}
	if len(raw.Discovered) > 0 && string(raw.Discovered) != "null" {
		var arr []any
		if err := json.Unmarshal(raw.Discovered, &arr); err == nil {
			for _, v := range arr {
				switch x := v.(type) {
				case string:
					if strings.TrimSpace(x) != "" {
						out.Discovered = append(out.Discovered, x)
					}
				case float64:
					out.Discovered = append(out.Discovered, strconv.FormatFloat(x, 'f', -1, 64))
				default:
					out.Discovered = append(out.Discovered, fmt.Sprint(x))
				}
			}
		} else {
			var s string
			if err := json.Unmarshal(raw.Discovered, &s); err == nil {
				if strings.TrimSpace(s) != "" {
					out.Discovered = []string{s}
				}
			} else {
				var n float64
				if err := json.Unmarshal(raw.Discovered, &n); err != nil {
					return fmt.Errorf("wordlist_run.discovered must be an array of paths or a count, got %s", strings.TrimSpace(string(raw.Discovered)))
				}
				out.Discovered = []string{strconv.FormatFloat(n, 'f', -1, 64)}
			}
		}
	}
	*r = out
	return nil
}

// DiscoveryArtifact captures the 5 mandatory quality checks before a route space
// may be declared exhausted. A shallow 404 on N root nouns is never sufficient.
type DiscoveryArtifact struct {
	WordlistRun          DiscoveryWordlistRun `json:"wordlist_run"`
	NestedPaths          []string             `json:"nested_paths"`
	ParametersTested     []string             `json:"parameters_tested"`
	MethodMatrix         []string             `json:"method_matrix"`
	StaticDocsJSReviewed []string             `json:"static_docs_js_reviewed"`
}

func (a DiscoveryArtifact) MissingChecks() []string {
	var missing []string
	if strings.TrimSpace(a.WordlistRun.Wordlist) == "" || a.WordlistRun.EntriesTested < MinDiscoveryWordlistEntries {
		missing = append(missing, fmt.Sprintf("(a) wordlist_run with non-empty wordlist and entries_tested >= %d", MinDiscoveryWordlistEntries))
	}
	if len(nonEmptyTrimmed(a.WordlistRun.TrafficIDs)) == 0 && len(nonEmptyTrimmed(a.WordlistRun.ToolOutputRefs)) == 0 {
		// Live task 83 work#8 supplied entries_tested=165 + wordlist + discovered,
		// but no traffic_ids/tool_output_refs; the old combined (a) message hid
		// which piece was missing and the worker could not tell why 165 failed.
		missing = append(missing, "(a) wordlist_run evidence refs backing entries_tested: traffic_ids or tool_output_refs (note: top-level evidence is not enough)")
	}
	if len(nonEmptyTrimmed(a.NestedPaths)) == 0 {
		missing = append(missing, "(b) nested_paths under discovered routes")
	}
	if len(nonEmptyTrimmed(a.ParametersTested)) == 0 {
		missing = append(missing, "(c) parameters_tested (parameter discovery)")
	}
	if len(nonEmptyTrimmed(a.MethodMatrix)) == 0 {
		missing = append(missing, "(d) method_matrix (HTTP method matrix)")
	}
	if len(nonEmptyTrimmed(a.StaticDocsJSReviewed)) == 0 {
		missing = append(missing, "(e) static_docs_js_reviewed (static docs/JS review)")
	}
	return missing
}

func nonEmptyTrimmed(items []string) []string {
	out := make([]string, 0, len(items))
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (a DiscoveryArtifact) CompactSummary() string {
	refs := len(nonEmptyTrimmed(a.WordlistRun.TrafficIDs)) + len(nonEmptyTrimmed(a.WordlistRun.ToolOutputRefs))
	return fmt.Sprintf("wordlist=%s(%d,refs=%d) nested=%d params=%d methods=%s docs_js=%d",
		strings.TrimSpace(a.WordlistRun.Wordlist),
		a.WordlistRun.EntriesTested,
		refs,
		len(nonEmptyTrimmed(a.NestedPaths)),
		len(nonEmptyTrimmed(a.ParametersTested)),
		strings.Join(nonEmptyTrimmed(a.MethodMatrix), ","),
		len(nonEmptyTrimmed(a.StaticDocsJSReviewed)),
	)
}

var (
	routeExhaustionClaimRe = regexp.MustCompile(`(?i)\b(route(?:\s+space)?\s+exhaust(?:ed|ion)?|exhaust(?:ed|ion)\s+(?:all\s+)?routes|no\s+(?:more\s+)?(?:api\s+)?routes|endpoint(?:\s+space)?\s+exhaust(?:ed|ion)?|(?:all|404)\s+(?:on\s+)?\d+\s+root\s+nouns?|wordlist\s+exhaust(?:ed|ion)?|surface\s+exhaust(?:ed|ion)?)\b`)
	dottedHostTokenRe      = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)
	probeURLRe             = regexp.MustCompile(`(?i)https?://[^\s"'<>\]\)]+`)
)

func isRouteExhaustionClaim(text string) bool { return routeExhaustionClaimRe.MatchString(text) }

func isRouteDiscoveryRiskArea(riskArea string) bool {
	r := strings.ToLower(strings.TrimSpace(riskArea))
	switch r {
	case "route_discovery", "api_routes", "routes", "endpoints", "surface_discovery", "route_enumeration", "endpoint_enumeration":
		return true
	}
	return strings.Contains(r, "route_discovery") || strings.Contains(r, "endpoint_discovery") || strings.Contains(r, "surface_discovery")
}

func normalizeDiscoverySurfaceHost(surface string) string {
	s := strings.TrimSpace(strings.ToLower(surface))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if host, _, ok := strings.Cut(s, ":"); ok && !strings.Contains(host, "]") {
		s = host
	}
	return strings.TrimSuffix(s, ".")
}

func isLikelyNonHostFilename(tok string) bool {
	for _, ext := range []string{".txt", ".js", ".mjs", ".ts", ".json", ".yaml", ".yml", ".xml",
		".html", ".htm", ".css", ".png", ".jpg", ".svg", ".go", ".py", ".sh", ".md", ".csv", ".log", ".pdf"} {
		if strings.HasSuffix(tok, ext) {
			return true
		}
	}
	return false
}

func extractDiscoveryClaimHosts(text string) []string {
	seen := map[string]bool{}
	var hosts []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	for _, raw := range probeURLRe.FindAllString(text, 16) {
		if u, err := url.Parse(strings.TrimRight(raw, `.,;:'")`)); err == nil && u.Hostname() != "" {
			add(u.Hostname())
		}
	}
	for _, m := range dottedHostTokenRe.FindAllStringSubmatch(text, 16) {
		if len(m) == 2 {
			tok := strings.ToLower(m[1])
			if !isLikelyNonHostFilename(tok) {
				add(tok)
			}
		}
	}
	return hosts
}

type storedDiscoveryCoverage struct {
	surface string
	host    string
	art     DiscoveryArtifact
}

func decodeDiscoveryCoverageNode(n *db.Node) (storedDiscoveryCoverage, bool) {
	if n == nil || n.Kind != db.KindFact {
		return storedDiscoveryCoverage{}, false
	}
	var p struct {
		Subtype  string             `json:"subtype"`
		Surface  string             `json:"surface"`
		Host     string             `json:"host"`
		Artifact *DiscoveryArtifact `json:"artifact"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != db.FactSubtypeDiscoveryCoverage || p.Artifact == nil {
		return storedDiscoveryCoverage{}, false
	}
	host := strings.ToLower(strings.TrimSpace(p.Host))
	if host == "" {
		host = normalizeDiscoverySurfaceHost(p.Surface)
	}
	return storedDiscoveryCoverage{surface: strings.ToLower(strings.TrimSpace(p.Surface)), host: host, art: *p.Artifact}, true
}

// discoveryCoverageMatches reports whether complete artifacts cover every
// claimed host. Matching is exact host equality (AG-6): a hostless claim
// matches only a hostless artifact — never any host's artifact — and a
// claimed host never matches a hostless artifact or a different host.
func discoveryCoverageMatches(complete []storedDiscoveryCoverage, claimHosts []string) bool {
	if len(claimHosts) == 0 {
		for _, sc := range complete {
			if sc.host == "" {
				return true
			}
		}
		return false
	}
	for _, targetHost := range claimHosts {
		matched := false
		for _, sc := range complete {
			if sc.host != "" && sc.host == targetHost {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// completeDiscoveryCoverage paginates the fact ledger (newest first) collecting
// complete discovery artifacts, instead of the old fixed 500-row scan that
// lost artifacts on long tasks. The page budget bounds the worst case.
func completeDiscoveryCoverage(ts *db.ExplorationStore) []storedDiscoveryCoverage {
	const pageSize = 500
	const maxPages = 20 // 10k facts worst case
	var complete []storedDiscoveryCoverage
	var before int64
	for page := 0; page < maxPages; page++ {
		nodes, hasMore, err := ts.ListByKindPage(db.KindFact, before, pageSize)
		if err != nil {
			return complete
		}
		for _, n := range nodes {
			if sc, ok := decodeDiscoveryCoverageNode(n); ok && len(sc.art.MissingChecks()) == 0 {
				complete = append(complete, sc)
			}
			before = n.ID
		}
		if !hasMore || len(nodes) == 0 {
			break
		}
	}
	return complete
}

func hasCompleteDiscoveryCoverageForClaim(ts *db.ExplorationStore, claimText string) bool {
	if ts == nil {
		return false
	}
	claimHosts := extractDiscoveryClaimHosts(claimText)
	if len(claimHosts) == 0 {
		if desc, goal, rerr := ts.Root(); rerr == nil {
			claimHosts = extractDiscoveryClaimHosts(desc + " " + goal)
		}
	}
	complete := completeDiscoveryCoverage(ts)
	if len(complete) == 0 {
		return false
	}
	return discoveryCoverageMatches(complete, claimHosts)
}

func recordDiscoveryCoverageFact(ts *db.ExplorationStore, intentID int64, surface string, art DiscoveryArtifact) (int64, error) {
	if ts == nil {
		return 0, nil
	}
	payload := map[string]any{
		"subtype":    db.FactSubtypeDiscoveryCoverage,
		"surface":    surface,
		"host":       normalizeDiscoverySurfaceHost(surface),
		"artifact":   art,
		"summary":    fmt.Sprintf("Discovery quality coverage complete for %s (%s)", surface, art.CompactSummary()),
		"source":     "tool_output",
		"confidence": "observed",
		"evidence":   art.CompactSummary(),
	}
	id, err := ts.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil)
	if err != nil {
		return 0, err
	}
	if intentID > 0 {
		_ = ts.Link(intentID, db.RelYields, id)
	}
	return id, nil
}

func missingDiscoveryCoverageErrorForClaim(ts *db.ExplorationStore, claimText string) error {
	if hasCompleteDiscoveryCoverageForClaim(ts, claimText) {
		return nil
	}
	hosts := extractDiscoveryClaimHosts(claimText)
	scopeNote := ""
	if len(hosts) > 0 {
		scopeNote = fmt.Sprintf(" matching target host/surface %s", strings.Join(hosts, ", "))
	}
	return fmt.Errorf("route space cannot be declared exhausted without a complete record_coverage discovery_artifact%s covering all 5 checks: (a) wordlist_run (entries_tested >= %d with traffic_ids/tool_output_refs backing the count), (b) nested_paths under discovered routes, (c) parameters_tested, (d) method_matrix, (e) static_docs_js_reviewed; a shallow 404 on root nouns is not exhaustive", scopeNote, MinDiscoveryWordlistEntries)
}
