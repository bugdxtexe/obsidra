package agent

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"obsidra/db"
)

// A flaw rarely has a single copy: the same helper, filter or missing check is
// often behind the routes next to it. A variant sweep is the lead that says
// so, once per class of flaw and host. A weakness of the server's
// configuration is left out: it is already one finding for the whole host.
//
// Ported from ARTEX agent/variant_sweep.go onto Obsidra canonical routes and
// canonical inputs. Obsidra's db.CanonicalInput carries TestedClasses, so
// "already tested for this class" is read from the canonical surface; facts
// with an explicit observation_scope/outcome are honoured too.

const (
	variantSweepPrefix     = "variant_sweep_"
	variantSweepOtherClass = "other" // a class findingPowers does not know
	variantSweepPriority   = 40      // below every chain
	maxVariantSweeps       = 3
	maxVariantSiblings     = 5
)

// SweepRoute is a recorded endpoint in the form the sweep compares.
type SweepRoute struct {
	Host   string   `json:"host"`
	Route  string   `json:"route"`
	Method string   `json:"method"`
	Params []string `json:"params,omitempty"`
	// Path is its segments with nothing hidden, for a comparison only.
	Path []string `json:"-"`
	// RouteID links back to db.CanonicalRoute.ID when the route came from the
	// canonical surface.
	RouteID int64 `json:"route_id,omitempty"`
	// TestedClasses are the canonical classes the task has already tested on
	// any input of this route.
	TestedClasses []string `json:"tested_classes,omitempty"`
}

// IsVariantSweepRule reports whether rule is the rule of a sweep.
func IsVariantSweepRule(rule string) bool {
	class, ok := strings.CutPrefix(rule, variantSweepPrefix)
	if !ok {
		return false
	}
	if class == variantSweepOtherClass {
		return true
	}
	return slices.ContainsFunc(findingPowers, func(p FindingPower) bool { return p.Class == class && !p.Clue })
}

// canonicalSweepRoute normalises a path into Obsidra's canonical template form.
func canonicalSweepRoute(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if u, err := url.Parse(p); err == nil && u.Path != "" {
		p = u.Path
	} else if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		p = "/"
	}
	return db.TemplatePath(p)
}

// openSweepSegments splits a path for comparison only; nothing is hidden.
func openSweepSegments(path string) []string {
	if i := strings.IndexAny(path, "?#;"); i >= 0 {
		path = path[:i]
	}
	if plain, err := url.PathUnescape(path); err == nil {
		path = plain
	}
	p := strings.ToLower(strings.Trim(path, "/"))
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// SweepRoutesFromCanonical builds the sweep view from a task's canonical
// surface: routes give host, method and template; inputs give parameter names
// and the classes already tested on that route.
func SweepRoutesFromCanonical(routes []db.CanonicalRoute, inputs []db.CanonicalInput) []SweepRoute {
	byRoute := map[int64][]db.CanonicalInput{}
	for _, in := range inputs {
		if in.RouteID > 0 {
			byRoute[in.RouteID] = append(byRoute[in.RouteID], in)
		}
	}
	var out []SweepRoute
	for _, r := range routes {
		host := normalizeChainHost(r.Authority)
		route := canonicalSweepRoute(r.PathTemplate)
		if host == "" || route == "" || db.IsNoiseCanonicalPath(route) {
			continue
		}
		sr := SweepRoute{
			Host:    host,
			Route:   route,
			Method:  strings.ToUpper(strings.TrimSpace(r.Method)),
			Path:    openSweepSegments(route),
			RouteID: r.ID,
		}
		paramSeen, classSeen := map[string]bool{}, map[string]bool{}
		for _, in := range byRoute[r.ID] {
			if name := strings.ToLower(strings.TrimSpace(in.ParamName)); name != "" && !paramSeen[name] {
				paramSeen[name] = true
				sr.Params = append(sr.Params, name)
			}
			for _, tc := range in.TestedClasses {
				norm := db.NormalizeIntentClass(tc)
				if norm == "" || classSeen[norm] {
					continue
				}
				classSeen[norm] = true
				sr.TestedClasses = append(sr.TestedClasses, norm)
			}
		}
		sr.Params = dedupSortedStrings(sr.Params)
		sr.TestedClasses = dedupSortedStrings(sr.TestedClasses)
		out = append(out, sr)
	}
	return out
}

// SweptFinding is a confirmed finding whose flaw may have copies.
type SweptFinding struct {
	ID     int64    `json:"id"`
	Host   string   `json:"host"`
	Class  string   `json:"class"`
	Words  string   `json:"words,omitempty"` // the class it was filed under, for one the table does not know
	Routes []string `json:"routes,omitempty"`
	Params []string `json:"params,omitempty"`
}

func evidencePoC(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var ev struct {
		PoC string `json:"poc"`
	}
	if json.Unmarshal(raw, &ev) == nil {
		return ev.PoC
	}
	return ""
}

// SweptFindingOf reads a finding, or reports false when it has nothing to
// sweep: it was dismissed or not deliverable, names no host, or is a thing
// found lying around rather than a flaw.
func SweptFindingOf(n *db.Node) (SweptFinding, bool) {
	return SweptFindingOfWithStatus(n, "")
}

// SweptFindingOfWithStatus is SweptFindingOf with an explicit authoritative
// triage status (db.FindingStatusByNode). An empty status falls back to the
// payload status.
func SweptFindingOfWithStatus(n *db.Node, status string) (SweptFinding, bool) {
	if n == nil || isInactiveChainNode(n) {
		return SweptFinding{}, false
	}
	var raw map[string]any
	var p struct {
		VulnClass string          `json:"vulnclass"`
		Name      string          `json:"name"`
		Summary   string          `json:"summary"`
		Status    string          `json:"status"`
		Evidence  json.RawMessage `json:"evidence"`
	}
	if json.Unmarshal(n.Payload, &raw) != nil || json.Unmarshal(n.Payload, &p) != nil {
		return SweptFinding{}, false
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		status = strings.ToLower(strings.TrimSpace(p.Status))
	}
	if isDismissedFindingStatus(status) {
		return SweptFinding{}, false
	}
	// Empty status is treated as an unknown fixture (same convention as
	// SynthesizeChainOpportunities); a real pending/quarantined finding has not
	// been confirmed and must not seed a sweep.
	if status != "" && !db.DeliverableFindingStatus(status) {
		return SweptFinding{}, false
	}
	poc := evidencePoC(p.Evidence)
	text := p.Name + "\n" + p.Summary + "\n" + poc
	f := SweptFinding{ID: n.ID, Host: extractFindingHost(raw, text), Class: variantSweepOtherClass}
	if f.Host == "" {
		return SweptFinding{}, false
	}
	if power := FindingPowerOf(p.VulnClass, p.Summary); power != nil {
		if power.Clue {
			return SweptFinding{}, false
		}
		f.Class = power.Class
	}
	f.Words = clipRunes(classWordsReplacer.Replace(strings.ToLower(p.VulnClass)), 60)
	f.Routes, f.Params = sweptPlaces(text, f.Host)
	return f, true
}

// sweptPlaces returns the routes and the parameters a finding names on host.
func sweptPlaces(text, host string) (routes, params []string) {
	add := func(path, query string) {
		if r := canonicalSweepRoute(path); r != "" && r != "/" && !slices.Contains(routes, r) {
			routes = append(routes, r)
		}
		params = append(params, sortedQueryParamNames(query)...)
	}
	for _, raw := range fpURLRe.FindAllString(text, 20) {
		if u, err := url.Parse(strings.TrimRight(raw, ".,;:!?)")); err == nil && normalizeChainHost(u.Host) == normalizeChainHost(host) {
			add(u.Path, u.RawQuery)
		}
	}
	for _, m := range fpMethodPathRe.FindAllStringSubmatch(text, 20) {
		path, query, _ := strings.Cut(strings.TrimRight(m[1], ".,;:!?)"), "?")
		add(path, query)
	}
	for _, m := range fpParamRe.FindAllStringSubmatch(text, 20) {
		params = append(params, strings.ToLower(strings.TrimRight(m[1], ".-")))
	}
	return routes, dedupSortedStrings(params)
}

// Kinship says how close a route is to the ones of a finding: two for each
// parameter they share, one for each leading segment. 0 means not a sibling.
func (r SweepRoute) Kinship(routes, params []string) int {
	score := 0
	for _, p := range dedupSortedStrings(r.Params) {
		if slices.Contains(params, p) {
			score += 2
		}
	}
	best := 0
	own := strings.Split(strings.Trim(r.Route, "/"), "/")
	for _, route := range routes {
		n := 0
		for i, seg := range strings.Split(strings.Trim(route, "/"), "/") {
			if i >= len(own) || own[i] != seg || seg == "{id}" {
				break
			}
			n++
		}
		best = max(best, n)
	}
	return score + best
}

// isSweepClass reports whether text speaks of the class.
func isSweepClass(class, words, text string) bool {
	text = classWordsReplacer.Replace(strings.ToLower(text))
	if class == variantSweepOtherClass {
		return words != "" && strings.Contains(text, words)
	}
	if classifyVulnText(text) == class {
		return true
	}
	return slices.ContainsFunc(findingPowers, func(p FindingPower) bool {
		if p.Class != class {
			return false
		}
		if p.vc != nil && p.vc.MatchString(text) {
			return true
		}
		return p.text != nil && p.text.MatchString(text)
	})
}

// sweepTested returns the routes of host that a conclusive fact says were
// tested for the class, or whose canonical inputs already list the class as
// tested.
func sweepTested(routes []SweepRoute, facts []*db.Node, host, class, words string) map[string]bool {
	out := map[string]bool{}
	host = normalizeChainHost(host)
	for _, r := range routes {
		if r.Host != host {
			continue
		}
		for _, tc := range r.TestedClasses {
			if isSweepClass(class, words, tc) {
				out[r.Route] = true
				break
			}
		}
	}
	for _, n := range facts {
		if n == nil || isInactiveChainNode(n) {
			continue
		}
		var p struct {
			Summary       string `json:"summary"`
			TestDimension string `json:"test_dimension"`
			Outcome       string `json:"outcome"`
			Scope         *struct {
				Host string `json:"host"`
				Path string `json:"path"`
			} `json:"observation_scope"`
		}
		if json.Unmarshal(n.Payload, &p) != nil || p.Scope == nil {
			continue
		}
		outcome := strings.ToLower(strings.TrimSpace(p.Outcome))
		if outcome != "negative" && outcome != "verified" {
			continue
		}
		if normalizeChainHost(p.Scope.Host) != host {
			continue
		}
		if !isSweepClass(class, words, p.TestDimension+" "+p.Summary) {
			continue
		}
		if r := canonicalSweepRoute(p.Scope.Path); r != "" {
			out[r] = true
		}
	}
	return out
}

// SweptSince reports whether an intent took the sweep on after the newest
// finding it is about. What that intent found itself is not a reason to start
// again.
func (h ChainHistory) SweptSince(c UnlockedChain, open []*db.Node) bool {
	if slices.ContainsFunc(open, func(in *db.Node) bool { return !isInactiveChainNode(in) && IntentCarriesChain(in, c.ID) }) {
		return true
	}
	return slices.ContainsFunc(h.Intents, func(in *db.Node) bool {
		if in == nil || in.State != "done" && in.State != "exhausted" || !IntentCarriesChain(in, c.ID) {
			return false
		}
		since := in.ID
		if after, ok := steeredSince(in, c.ID); ok {
			since = after
		}
		return !slices.ContainsFunc(c.EvidenceNodeIDs, func(id int64) bool {
			return id > since && !slices.Contains(h.YieldsOf[in.ID], id)
		})
	})
}

// VariantSweepInput is the state the sweep generator reads.
type VariantSweepInput struct {
	Findings []*db.Node
	Facts    []*db.Node
	// FindingStatus overrides the triage status by finding node ID (from
	// db.FindingStatusByNode); nil falls back to the payload status.
	FindingStatus map[int64]string
	Routes        []SweepRoute
	OpenIntents   []*db.Node
	History       ChainHistory
	// Room is the number of leads the caller can accept; the generator still
	// emits at most maxVariantSweeps (3). 0 means 3.
	Room int
}

func chainNodeID(n *db.Node) int64 {
	if n == nil {
		return 0
	}
	return n.ID
}

// GenerateVariantSweeps returns the sweeps worth an intent, the newest finding
// first: once per class of flaw and host, at most three, only for confirmed
// (deliverable) non-clue findings on a host, skipping groups whose every known
// sibling was already tested and groups an intent already carried.
func GenerateVariantSweeps(in VariantSweepInput) []UnlockedChain {
	room := in.Room
	if room <= 0 {
		room = maxVariantSweeps
	}
	limit := min(room, maxVariantSweeps)
	open := activeChainIntents(in.OpenIntents)
	type key struct{ class, host string }
	groups := map[key][]SweptFinding{}
	var order []key
	for _, n := range slices.SortedFunc(slices.Values(in.Findings), func(a, b *db.Node) int {
		return cmp.Compare(chainNodeID(b), chainNodeID(a))
	}) {
		f, ok := SweptFindingOfWithStatus(n, in.FindingStatus[chainNodeID(n)])
		if !ok {
			continue
		}
		k := key{f.Class, f.Host}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], f)
	}
	var out []UnlockedChain
	for _, k := range order {
		if len(out) >= limit {
			break
		}
		group := groups[k]
		c := UnlockedChain{
			RuleID: variantSweepPrefix + k.class, Priority: variantSweepPriority, Host: k.host, Assumed: true,
			ID: variantSweepPrefix + k.class + "@" + k.host,
		}
		for _, f := range group {
			c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, f.ID)
		}
		if in.History.SweptSince(c, open) {
			continue
		}
		siblings, tested := SweepSiblings(in.Routes, in.Facts, group)
		if tested && len(siblings) == 0 {
			continue // every sibling the task knows was tested
		}
		c.EvidenceNodeIDs = c.EvidenceNodeIDs[:min(len(c.EvidenceNodeIDs), 3)]
		c.Preconditions = []string{fmt.Sprintf("vuln_confirmed(%s, %s)", k.class, k.host)}
		where := "the routes and handlers next to it, which this task has not recorded yet: list them first"
		if n := len(siblings); n > 0 {
			where = "its siblings: " + strings.Join(siblings[:min(n, maxVariantSiblings)], ", ")
			if n > maxVariantSiblings {
				where += fmt.Sprintf(" and %d more", n-maxVariantSiblings)
			}
		}
		c.NextAction = fmt.Sprintf("check whether the flaw of finding #%d (%s) repeats in %s. With the source at hand, start from the other callers of the code at fault. "+
			"Prove each variant as the first one was, report it as a finding of its own, and record the routes that hold as negative facts or coverage_ledger no_issue_found entries",
			group[0].ID, cmp.Or(group[0].Words, k.class), where)
		out = append(out, c)
	}
	return out
}

// SweepSiblings returns the recorded routes that are siblings of the ones the
// findings name and still untested for the class, the closest first. tested
// says that at least one other was.
func SweepSiblings(routes []SweepRoute, facts []*db.Node, group []SweptFinding) (names []string, tested bool) {
	if len(group) == 0 {
		return nil, false
	}
	var own, params []string
	done := map[string]bool{}
	for _, f := range group {
		own = append(own, f.Routes...)
		params = append(params, f.Params...)
		for route := range sweepTested(routes, facts, f.Host, f.Class, f.Words) {
			done[route] = true
		}
	}
	score := map[string]int{}
	methods := map[string]string{}
	host := normalizeChainHost(group[0].Host)
	for _, r := range routes {
		if r.Host != host || slices.Contains(own, r.Route) {
			continue
		}
		if n := r.Kinship(own, params); n > score[r.Route] {
			score[r.Route], methods[r.Route] = n, r.Method
		}
	}
	for route := range score {
		if done[route] {
			tested = true
		} else {
			names = append(names, route)
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(score[b], score[a]), cmp.Compare(a, b))
	})
	for i, route := range names {
		names[i] = strings.TrimSpace(methods[route] + " " + route)
	}
	return names, tested
}
