package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// CoverageWorkItem is one deterministic bug-bounty coverage gap: a (vuln
// class x canonical route/input) cell that is still untested, ranked by the
// same expected-value prior the intent frontier uses (payout x likelihood /
// cost, db.IntentValueOf).
//
// The model planner can propose creative directions; this worklist exists so
// coverage does not depend on the planner remembering every class on every
// route. It is generated from code: canonical inputs' tested_classes decide
// what is covered, and the class recommendation logic (skills signals, payout
// priors) decides what is missing.
type CoverageWorkItem struct {
	Kind            string  `json:"kind"` // class_gap | untested_object_id
	VulnClass       string  `json:"vuln_class"`
	YieldTier       string  `json:"yield_tier,omitempty"` // impact_bearing | low_yield
	EVScore         float64 `json:"ev_score"`
	RouteID         int64   `json:"route_id,omitempty"`
	InputID         int64   `json:"input_id,omitempty"`
	Method          string  `json:"method,omitempty"`
	URL             string  `json:"url,omitempty"`
	ParamName       string  `json:"param_name,omitempty"`
	Reason          string  `json:"reason"`
	SuggestedIntent string  `json:"suggested_intent,omitempty"`
}

// maxLowYieldWorklistItems bounds how many low-yield class gaps a worklist
// returns so cheap-but-low-payout classes cannot crowd out impact-bearing work.
const maxLowYieldWorklistItems = 1

// dispatchedClassesForWorklist mirrors graph_overview's class_coverage
// histogram: class named in the payload, or derived from the summary, plus
// the per-host dispatch map used to avoid suppressing recommendations for
// untouched hosts.
func dispatchedClassesForWorklist(intents []*db.Node) (map[string]int, map[string]map[string]int) {
	return dispatchedClassesForWorklistWithAssets(intents, nil)
}

// dispatchedClassesForWorklistWithAssets is dispatchedClassesForWorklist plus
// host attribution from the whole intent payload and from asset ids.
//
// Hosts are read from the summary AND the detail (planners put the target URL
// in detail, not in the summary) and, when assetHosts is non-nil, from the
// intent's asset_ids. Reading only the summary made the per-host credit miss
// every sweep whose summary named paths but not the authority host, so
// coverage_worklist kept recommending the same already-dispatched classes:
// A historical run kept returning file-upload / cache-poisoning / open-redirect
// for 67 minutes after intents with those vuln_class values had been
// dispatched and finished.
func dispatchedClassesForWorklistWithAssets(intents []*db.Node, assetHosts func([]int64) []string) (map[string]int, map[string]map[string]int) {
	byClass := map[string]int{}
	byHost := map[string]map[string]int{}
	addHost := func(cls, h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" {
			return
		}
		if byHost[cls] == nil {
			byHost[cls] = map[string]int{}
		}
		byHost[cls][h]++
	}
	for _, n := range intents {
		if n == nil {
			continue
		}
		var ip map[string]any
		if json.Unmarshal(n.Payload, &ip) != nil {
			continue
		}
		cls := ""
		for _, k := range []string{"vuln_class", "class"} {
			if v, ok := ip[k].(string); ok && strings.TrimSpace(v) != "" {
				cls = db.NormalizeIntentClass(v)
				break
			}
		}
		if cls == "" {
			if ev, ok := ip["ev"].(map[string]any); ok {
				if v, ok := ev["class"].(string); ok {
					cls = db.NormalizeIntentClass(v)
				}
			}
		}
		summary, _ := ip["summary"].(string)
		if cls == "" {
			cls = db.IntentClassFromSummary(summary)
		}
		if cls == "" {
			continue
		}
		byClass[cls]++
		detail, _ := ip["detail"].(string)
		for _, h := range extractDiscoveryClaimHosts(summary + " " + detail) {
			addHost(cls, h)
		}
		if assetHosts != nil {
			for _, h := range assetHosts(payloadInt64IDs(ip["asset_ids"])) {
				addHost(cls, h)
			}
		}
	}
	return byClass, byHost
}

// payloadInt64IDs reads an id array out of a decoded JSON payload (numbers
// decode to float64 through map[string]any).
func payloadInt64IDs(v any) []int64 {
	switch t := v.(type) {
	case []any:
		out := make([]int64, 0, len(t))
		for _, e := range t {
			if f, ok := e.(float64); ok && f > 0 {
				out = append(out, int64(f))
			}
		}
		return out
	case []int64:
		return t
	}
	return nil
}

// dispatchedClassesForWorklistDB is dispatchedClassesForWorklistWithAssets wired
// to the database: intent asset_ids resolve to their asset hosts.
func dispatchedClassesForWorklistDB(ctx context.Context, d *db.DB, intents []*db.Node) (map[string]int, map[string]map[string]int) {
	var assetHosts func([]int64) []string
	if d != nil {
		assetHosts = func(ids []int64) []string {
			if len(ids) == 0 {
				return nil
			}
			hosts, err := d.HuntHostsForAssets(ctx, ids)
			if err != nil {
				return nil
			}
			return hosts
		}
	}
	return dispatchedClassesForWorklistWithAssets(intents, assetHosts)
}

// BuildCoverageWorklist turns the canonical surface plus the intent
// dispatch history into a ranked, deterministic worklist:
//
//   - class_gap: a bug-bounty class the route/input signals recommend but no
//     intent has covered across every matching route/host (the existing
//     RecommendUntestedClassesForSurfaceDispatched logic), scored by the class
//     EV prior;
//   - untested_object_id: a canonical input flagged as an object identifier
//     that has never recorded a tested class; these are the cheapest
//     IDOR/BOLA cells and are scored with the grounded bump.
//
// The list is sorted by EV score and capped at limit (default 12).
func BuildCoverageWorklist(routes []db.CanonicalRoute, inputs []db.CanonicalInput, dispatched map[string]int, dispatchedByHost map[string]map[string]int, limit int) []CoverageWorkItem {
	if limit <= 0 {
		limit = 12
	}
	routeByID := make(map[int64]db.CanonicalRoute, len(routes))
	for _, r := range routes {
		routeByID[r.ID] = r
	}
	items := make([]CoverageWorkItem, 0, 8)

	// Class-level gaps: reuse the existing signal-driven recommendation so the
	// worklist never recommends a class the target shows no signal for.
	for _, rec := range RecommendUntestedClassesForSurfaceDispatched(routes, inputs, dispatched, dispatchedByHost) {
		class := db.NormalizeIntentClass(rec["class"])
		if class == "" {
			continue
		}
		why := strings.TrimSpace(rec["reason"])
		if why == "" {
			why = "observed route signals match this class and it is not covered across every matching host"
		}
		val := db.IntentValueOf(db.IntentValueInput{Class: class})
		tier := db.IntentClassYieldTier(class)
		if tier == "low_yield" {
			// Low-yield standalone classes stay available, but rank behind
			// impact-bearing work at the same surface unless they are chained.
			val.Score = val.Score * 0.5
		}
		items = append(items, CoverageWorkItem{
			Kind:            "class_gap",
			VulnClass:       class,
			YieldTier:       tier,
			EVScore:         val.Score,
			Reason:          why,
			SuggestedIntent: clipCoverageRunes("Systematic "+class+" sweep: "+why, 280),
		})
	}

	// Input-level gaps: an object-ID input with no tested_classes is a concrete
	// cell a worker can exercise today, not a class-level suggestion.
	for _, in := range inputs {
		if !in.IsObjectID || len(in.TestedClasses) > 0 || in.RouteID <= 0 {
			continue
		}
		r, ok := routeByID[in.RouteID]
		if !ok {
			continue
		}
		val := db.IntentValueOf(db.IntentValueInput{Class: "idor", Grounded: true})
		routeLabel := db.CanonicalMethodLabel(r.Method) + " " + r.Authority + r.PathTemplate
		items = append(items, CoverageWorkItem{
			Kind:      "untested_object_id",
			VulnClass: "idor",
			YieldTier: db.IntentClassYieldTier("idor"),
			EVScore:   val.Score,
			RouteID:   r.ID,
			InputID:   in.ID,
			Method:    db.CanonicalMethodLabel(r.Method),
			URL:       r.Authority + r.PathTemplate,
			ParamName: in.ParamName,
			Reason:    "canonical object-ID input has no tested_classes yet",
			SuggestedIntent: clipCoverageRunes("IDOR/BOLA sweep on "+routeLabel+" ("+in.ParamName+
				"): replay the owner's request as another account and anonymously; confirm the missing object-level "+
				"check with the owner baseline and a refused control.", 280),
		})
	}

	sort.SliceStable(items, func(i, j int) bool {
		if items[i].EVScore != items[j].EVScore {
			return items[i].EVScore > items[j].EVScore
		}
		if items[i].Kind != items[j].Kind {
			return items[i].Kind == "untested_object_id"
		}
		if items[i].VulnClass != items[j].VulnClass {
			return items[i].VulnClass < items[j].VulnClass
		}
		if items[i].RouteID != items[j].RouteID {
			return items[i].RouteID < items[j].RouteID
		}
		return items[i].InputID < items[j].InputID
	})
	filtered := make([]CoverageWorkItem, 0, limit)
	lowYield := 0
	for _, it := range items {
		if it.Kind == "class_gap" && it.YieldTier == "low_yield" {
			if lowYield >= maxLowYieldWorklistItems {
				continue
			}
			lowYield++
		}
		filtered = append(filtered, it)
		if len(filtered) >= limit {
			break
		}
	}
	return filtered
}

// coverageWorklist is the planner/worker read that exposes the deterministic
// backlog. It reads the canonical surface, derives dispatched classes from the
// task's intents exactly like graph_overview, and returns the ranked items.
func (t *ToolSet) coverageWorklist() actool.CoreTool {
	return t.readExpTool(
		"coverage_worklist",
		"Return the deterministic, payout-weighted bug-bounty coverage worklist: untested "+
			"(vuln class x canonical route/input) cells the target's signals match but no intent has covered, "+
			"including IDOR/BOLA object-ID inputs with no tested_classes. Dispatch its top items in order when "+
			"the frontier is empty or to decide what to dispatch next; do not tunnel on one theme while items remain.",
		obj(map[string]any{"limit": intp("maximum work items to return (default 12, max 50)")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 12
			}
			if limit > 50 {
				limit = 50
			}
			items, routesTotal, inputsTotal, surfaceTruncated, err := t.coverageWorklistItems(ctx, limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{
				"items":        items,
				"items_shown":  len(items),
				"routes_total": routesTotal,
				"inputs_total": inputsTotal,
				"note": "Ranked uncovered cells. Dispatch top items as intents; authz_sweep_plan holds the " +
					"principal x route x method x object cells for a mandatory authorization sweep. An empty " +
					"list with routes_total==0 means run API-first bootstrap discovery first.",
			}
			out["surface_truncated"] = surfaceTruncated
			if surfaceTruncated {
				out["surface_note"] = "canonical route read was incomplete; this worklist does not cover every route"
			}
			return jsonResult(out)
		},
	)
}

// coverageWorklistItems is the shared deterministic backlog read used by the
// coverage_worklist tool, coverage_matrix's compact pending-cell summary, and
// the saturation gate. A non-empty list means real route/input work remains,
// regardless of what the class-level coverage matrix says.
func (t *ToolSet) coverageWorklistItems(ctx context.Context, limit int) (items []CoverageWorkItem, routesTotal, inputsTotal int, surfaceTruncated bool, err error) {
	if limit <= 0 {
		limit = 12
	}
	if limit > 50 {
		limit = 50
	}
	if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return nil, 0, 0, false, fmt.Errorf("coverage_worklist needs a task-bound exploration store and task id")
	}
	routes, inputs, examined, err := t.ts.DB().ListTaskCanonicalSurfaceAll(ctx, t.taskID)
	if err != nil {
		return nil, 0, 0, true, fmt.Errorf("coverage_worklist surface read failed: %w", err)
	}
	var rawTotal int
	if cerr := t.ts.DB().QueryRowContext(ctx, `SELECT count(*) FROM canonical_routes WHERE task_id=$1`, t.taskID).Scan(&rawTotal); cerr != nil || rawTotal > examined {
		surfaceTruncated = true
	}
	intents := t.allIntentNodes()
	dispatched, byHost := dispatchedClassesForWorklistDB(ctx, t.ts.DB(), intents)
	return BuildCoverageWorklist(routes, inputs, dispatched, byHost, limit), len(routes), len(inputs), surfaceTruncated, nil
}

// recClassToCoverageClass maps the route-signal recommendation vocabulary onto
// the canonical coverage matrix vocabulary. Recommendations without a
// canonical row are intentionally skipped rather than inventing a cell.
var recClassToCoverageClass = map[string]string{
	"idor":              "idor",
	"payment-bypass":    "entitlement",
	"ssrf":              "ssrf",
	"oauth-oidc":        "oauth",
	"saml":              "oauth",
	"race-condition":    "race",
	"graphql":           "graphql-authz",
	"mass-assignment":   "massassign",
	"sqli":              "injection",
	"cache-poisoning":   "cache",
	"file-upload":       "upload",
	"open-redirect":     "redirect",
	"request-smuggling": "header-inj",
}

func routeCoverageSurface(r db.CanonicalRoute) string {
	return db.CanonicalMethodLabel(r.Method) + " " + r.Authority + r.PathTemplate
}

// eligibleCoverageCells builds the precomputed denominator: canonical routes x
// the endpoint-scoped classes their signals make applicable, plus object-ID
// input cells and the target-scoped canonical classes.
func eligibleCoverageCells(routes []db.CanonicalRoute, inputs []db.CanonicalInput) []db.CoverageCell {
	seen := map[string]bool{}
	var out []db.CoverageCell
	add := func(surface, class string) {
		if surface == "" || class == "" {
			return
		}
		key := strings.ToLower(surface) + "\x00" + class
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, db.CoverageCell{Surface: surface, Class: class})
	}
	matched := matchedRoutesByClass(routes)
	for recClass, rs := range matched {
		class := recClassToCoverageClass[recClass]
		if class == "" {
			continue
		}
		for _, r := range rs {
			add(routeCoverageSurface(r), class)
		}
	}
	routeByID := make(map[int64]db.CanonicalRoute, len(routes))
	for _, r := range routes {
		routeByID[r.ID] = r
	}
	for _, in := range inputs {
		if !in.IsObjectID || in.RouteID <= 0 {
			continue
		}
		if r, ok := routeByID[in.RouteID]; ok {
			add(routeCoverageSurface(r), "idor")
		}
	}
	for _, c := range db.CanonicalCoverageClasses {
		if c.Scope == "target" {
			add("target", c.Key)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Surface != out[j].Surface {
			return out[i].Surface < out[j].Surface
		}
		return out[i].Class < out[j].Class
	})
	return out
}
