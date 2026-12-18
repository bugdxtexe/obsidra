package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/ingest"
	"obsidra/jsroute"
)

// SurfaceFetch fetches one URL through the engine egress path (capture proxy + CA).
// The server wires it; without it map_surface is not usable (and says so).
var SurfaceFetch func(ctx context.Context, rawURL string) (status int, contentType string, body []byte, err error)

// surfaceRouteGroup is the routes one target host contributed.
type surfaceRouteGroup struct {
	Host   string
	Routes []string
	Specs  []jsroute.RouteSpec
}

// SurfaceSummary is what map_surface returns to the agent.
type SurfaceSummary struct {
	Page             string   `json:"page"`
	ScriptsScanned   int      `json:"scripts_scanned"`
	BundlesFetched   int      `json:"bundles_fetched"`
	RoutesFound      int      `json:"routes_found"`
	AssetsRegistered int      `json:"assets_registered"`
	Skipped          []string `json:"skipped,omitempty"`
}

// surfaceAllow reports whether a host may be fetched: task scope plus learned
// dependencies, exactly like the egress gate.
type surfaceAllow func(host string) bool

// canonicalDropAggregate counts IngestCanonicalEndpointWithAuthResult drops
// (DB-11) so map_surface surfaces ONE aggregate Skipped note per reason
// instead of silence (the old (0,nil)-discarding calls) or one line per route.
type canonicalDropAggregate struct {
	counts map[db.IngestDropReason]int
	errs   int
}

func (a *canonicalDropAggregate) note(reason db.IngestDropReason, err error) {
	if err != nil {
		a.errs++
		return
	}
	if reason == db.IngestDropNone {
		return
	}
	if a.counts == nil {
		a.counts = map[db.IngestDropReason]int{}
	}
	a.counts[reason]++
}

// notes renders deterministic aggregate Skipped entries (reasons sorted,
// error count last).
func (a *canonicalDropAggregate) notes() []string {
	if len(a.counts) == 0 && a.errs == 0 {
		return nil
	}
	reasons := make([]string, 0, len(a.counts))
	for r := range a.counts {
		reasons = append(reasons, string(r))
	}
	sort.Strings(reasons)
	out := make([]string, 0, len(reasons)+1)
	for _, r := range reasons {
		out = append(out, fmt.Sprintf("canonical ingest dropped %dx (%s)", a.counts[db.IngestDropReason(r)], r))
	}
	if a.errs > 0 {
		out = append(out, fmt.Sprintf("canonical ingest errored %dx", a.errs))
	}
	return out
}

// mineSurface fetches one page, follows its script tags (including dependency-host
// bundles), and mines routes from each bundle. Pure of DB writes so it is testable.
func mineSurface(ctx context.Context, pageURL string, maxBundles int,
	fetch func(context.Context, string) (int, string, []byte, error), allow surfaceAllow) (*SurfaceSummary, []surfaceRouteGroup, error) {
	base, err := url.Parse(pageURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, nil, fmt.Errorf("url must be an absolute http(s) URL")
	}
	if allow != nil && !allow(base.Hostname()) {
		return nil, nil, fmt.Errorf("host %s is outside this task's authorized scope", base.Hostname())
	}
	if maxBundles <= 0 || maxBundles > 40 {
		maxBundles = 12
	}
	status, ct, body, err := fetch(ctx, pageURL)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch page: %w", err)
	}
	if status < 200 || status >= 300 || len(body) == 0 {
		return nil, nil, fmt.Errorf("page returned status %d with %d bytes", status, len(body))
	}
	summary := &SurfaceSummary{Page: pageURL}
	if !strings.Contains(strings.ToLower(ct), "html") {
		return summary, nil, fmt.Errorf("page content-type %q is not HTML", ct)
	}
	scripts := jsroute.ExtractScriptURLs(body, pageURL)
	summary.ScriptsScanned = len(scripts)
	groups := map[string][]string{}
	specGroups := map[string][]jsroute.RouteSpec{}

	type queueItem struct {
		url   string
		depth int
	}
	queue := make([]queueItem, 0, len(scripts))
	queued := map[string]bool{}
	enqueue := func(raw string, depth int) {
		raw = strings.TrimSpace(raw)
		if raw == "" || queued[raw] {
			return
		}
		queued[raw] = true
		queue = append(queue, queueItem{url: raw, depth: depth})
	}
	for _, s := range scripts {
		enqueue(s, 0)
	}

	for len(queue) > 0 && summary.BundlesFetched < maxBundles {
		item := queue[0]
		queue = queue[1:]
		script := item.url
		u, perr := url.Parse(script)
		if perr != nil || u.Host == "" {
			continue
		}
		host := u.Hostname()
		if allow != nil && !allow(host) {
			summary.Skipped = append(summary.Skipped, host+" (out of scope)")
			continue
		}
		st, sct, sbody, ferr := fetch(ctx, script)
		if ferr != nil || st < 200 || st >= 300 || len(sbody) == 0 {
			summary.Skipped = append(summary.Skipped, script+" (fetch failed)")
			continue
		}
		lowCT := strings.ToLower(sct)
		lowPath := strings.ToLower(u.Path)
		isMap := strings.HasSuffix(lowPath, ".map")
		isJSON := strings.Contains(lowCT, "json") || strings.HasSuffix(lowPath, ".json")
		isJS := strings.Contains(lowCT, "javascript") || strings.HasSuffix(lowPath, ".js") || strings.HasSuffix(lowPath, ".mjs")
		if !isJS && !isJSON && !isMap {
			summary.Skipped = append(summary.Skipped, script+" (not javascript)")
			continue
		}
		summary.BundlesFetched++

		var specs []jsroute.RouteSpec
		if isMap {
			specs = jsroute.ExtractSourceMapContentRoutes(sbody, host, u.Path)
		} else if isJSON {
			specs = jsroute.ExtractOpenAPIRouteSpecs(sbody, host)
			if len(specs) == 0 {
				specs = jsroute.ExtractGraphQLIntrospectionRoutes(sbody, script)
			}
			if len(specs) == 0 {
				specs = jsroute.ExtractRouteSpecs(sbody, host, u.Path)
			}
		} else {
			specs = jsroute.ExtractRouteSpecs(sbody, host, u.Path)
			// Recurse 1 hop into lazy webpack/Vite/Next.js chunks and sourceMappingURLs.
			if item.depth < 1 {
				for _, child := range jsroute.ExtractLazyChunkAndMapURLs(sbody, script) {
					enqueue(child, item.depth+1)
				}
			}
		}
		if len(specs) == 0 {
			summary.Skipped = append(summary.Skipped, script+" (no routes)")
			continue
		}
		keptAny := false
		for _, sp := range specs {
			if allow != nil && !allow(sp.Host) {
				summary.Skipped = append(summary.Skipped, sp.Host+" (out of scope route target)")
				continue
			}
			groups[sp.Host] = append(groups[sp.Host], sp.Path)
			specGroups[sp.Host] = append(specGroups[sp.Host], sp)
			keptAny = true
		}
		if !keptAny {
			summary.Skipped = append(summary.Skipped, script+" (no in-scope routes)")
		}
	}
	out := make([]surfaceRouteGroup, 0, len(groups))
	for host, routes := range groups {
		out = append(out, surfaceRouteGroup{Host: host, Routes: routes, Specs: specGroups[host]})
		summary.RoutesFound += len(routes)
	}
	return summary, out, nil
}

// mapSurface is the worker tool: it turns an in-scope page into routes in the asset
// graph so the planner can hunt surfaces the client code references, without the
// worker having to guess them.
func (t *ToolSet) mapSurface() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "map_surface",
		Description: "Bootstraps surface discovery from one in-scope page: fetch the page, follow its " +
			"script tags (including bundles served by dependency hosts), mine endpoint routes out of the " +
			"JavaScript and register them as endpoint assets for the planner. Idempotent. Returns counts " +
			"and the hosts/routes that could not be used.\n" +
			"Use it when a surface is only reachable through a SPA/SDK bundle instead of guessing routes.",
		Schema: obj(map[string]any{
			"url":         str("Absolute http(s) page URL in scope (the SPA/landing page)."),
			"max_bundles": intp("Maximum script bundles to fetch (default 12, max 40)."),
		}, "url"),
		ReadOnly: func(json.RawMessage) bool { return false },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			surfaceFetch := CurrentSurfaceFetch()
			if surfaceFetch == nil {
				return actool.Errorf("map_surface is not available: no egress fetcher is configured"), nil
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("map_surface is not available outside a task run"), nil
			}
			var args struct {
				URL        string `json:"url"`
				MaxBundles int    `json:"max_bundles"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			allow := func(host string) bool {
				ok, err := t.as.TaskAllowsHostAuthorized(t.taskID, host)
				return err == nil && ok
			}
			summary, groups, err := mineSurface(ctx, args.URL, args.MaxBundles, surfaceFetch, allow)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			var drops canonicalDropAggregate // DB-11: aggregate drop reasons, surfaced once below
			for _, g := range groups {
				var n int
				var ierr error
				if len(g.Specs) > 0 {
					for _, sp := range g.Specs {
						rawURL := "https://" + g.Host + sp.Path
						method := strings.TrimSpace(sp.Method)
						if method == "" {
							// Unevidenced method: never invent GET (AG-15).
							// Register canonical-only with the method left
							// empty and skip the endpoint-asset write (which
							// requires a method); the summary says so. The
							// canonical layer preserves the empty method and
							// labels it UNKNOWN for planning (AF-03/AF-15).
							if t.ts != nil && t.ts.DB() != nil {
								_, reason, cerr := t.ts.DB().IngestCanonicalEndpointWithAuthResult(ctx, t.taskID, nil, rawURL, "", "js_bundle", sp.Params, "unknown")
								drops.note(reason, cerr)
							}
							summary.Skipped = append(summary.Skipped, rawURL+" (method unevidenced; canonical-only, no endpoint asset)")
							continue
						}
						// Promote through the shared asset gate (global ∪ task block
						// rules and task allowlist, fail-closed on rule load), exactly
						// like insert_assets. NoAutoScope keeps observed JS routes from
						// widening the task scope; a rejected item must not create an
						// endpoint asset or a canonical route.
						outcome, insertErr := ingest.Insert(ingest.Request{
							Store:       t.as,
							TaskID:      t.taskID,
							OwnerNode:   t.ownerNode,
							Worker:      "agent",
							NoAutoScope: true,
							Anchor: func(assetID int64) error {
								t.anchorOwner(assetID)
								return nil
							},
						}, []ingest.Item{{Type: "endpoint", URL: rawURL, Method: method, Params: sp.Params}})
						if insertErr != nil {
							ierr = insertErr
							break
						}
						if msg, rejected := outcome.Errors["0"]; rejected {
							if strings.Contains(msg, "insertion is forbidden") {
								summary.Skipped = append(summary.Skipped, rawURL+" ("+msg+")")
								continue
							}
							ierr = fmt.Errorf("ingest endpoint %s: %s", rawURL, msg)
							break
						}
						if len(outcome.Results) != 1 || outcome.Results[0].ID <= 0 {
							ierr = fmt.Errorf("ingest endpoint %s: no asset id returned", rawURL)
							break
						}
						aid := outcome.Results[0].ID
						if t.ts != nil && t.ts.DB() != nil {
							_, reason, cerr := t.ts.DB().IngestCanonicalEndpointWithAuthResult(ctx, t.taskID, &aid, rawURL, method, "js_bundle", sp.Params, "unknown")
							drops.note(reason, cerr)
						}
						n++
					}
				} else {
					// mineSurface always fills Specs alongside Routes; never fall
					// back to the old ungated GET promotion if that invariant breaks.
					ierr = fmt.Errorf("surface group %s has no method-bearing route specs", g.Host)
				}
				if ierr != nil {
					return actool.Errorf(fmt.Sprintf("ingest routes from %s: %v", g.Host, ierr)), nil
				}
				summary.AssetsRegistered += n
			}
			summary.Skipped = append(summary.Skipped, drops.notes()...)
			out, _ := json.Marshal(summary)
			return actool.Text(string(out)), nil
		},
	})
}
