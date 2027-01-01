package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/ingest"
)

// =====================================================================
// Unified asset insertion tools
// =====================================================================

// SetAssetStore wires the asset store and company store onto this ToolSet
// so the insert_assets, add_company_scope, and list_assets tools are active.
func (t *ToolSet) SetAssetStore(as *db.AssetStore, cs *db.CompanyStore) {
	t.as = as
	t.cs = cs
}

// insertAssets is the unified insert_assets agent tool.
func (t *ToolSet) insertAssets() actool.CoreTool {
	return writeTool(
		"insert_assets",
		"Batch-register newly discovered assets; one call may mix several types (see the type enum).\n"+
			"Required fields per type: root_domain→domain; ip→ip (must be IPv4/IPv6, not a host name); subdomain→domain; app→app_name; service(HTTP)→url; service(non-HTTP)→service_name+port (ip/domain: at least one); endpoint→url+method. Other fields: see their own descriptions.\n"+
			"auth/technologies/params are appended (append merge), not overwritten.\n"+
			"Returns: {results:[{index,id,type}], errors:[{index,error}]}",
		obj(map[string]any{
			// task_id is not exposed to the model: which task a worker belongs to is authoritatively assigned by the program through SetTaskID (see the handler).
			"assets": map[string]any{
				"type":        "array",
				"description": "Asset array, each element one asset record",
				"items": obj(map[string]any{
					"type": map[string]any{
						"type":        "string",
						"enum":        []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"},
						"description": "Asset type",
					},
					// root_domain / subdomain
					"domain":      str("Root domain or subdomain (required for root_domain/subdomain)"),
					"icp":         str("ICP filing number (optional)"),
					"record_type": str("DNS record type: A/AAAA/CNAME/MX etc. (optional for subdomain)"),
					"record_value": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "List of DNS record values (optional for subdomain, e.g. [\"1.2.3.4\",\"2.3.4.5\"])",
					},
					// ip
					"ip": str("IP address, must be an IPv4/IPv6 address, not a host name (for host names use the domain field with type=subdomain); required for type ip; optional for service/endpoint to associate the IP"),
					"bound_domains": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "List of domains bound to this IP (optional for type ip)",
					},
					"open_ports": map[string]any{
						"type":        "array",
						"description": "List of open ports (optional for type ip)",
						"items": obj(map[string]any{
							"port":    intp("Port number"),
							"service": str("Service name, e.g. http/ssh/mysql (optional)"),
						}, "port"),
					},
					// app
					"app_name":    str("Application name (required for type app)"),
					"bundle_id":   str("Bundle ID (optional for type app)"),
					"category":    str("Application category (optional)"),
					"description": str("Application description (optional)"),
					"app_icp":     str("Application ICP filing (optional)"),
					"company_id":  intp("Owning company id (optional for type app; an app cannot be attributed from scope automatically, so it must be given explicitly. The id is returned by add_company_scope)"),
					// service (http)
					"url":         str("Full URL including scheme and port (required for HTTP services; service_type is set to http automatically)"),
					"status_code": intp("HTTP response status code, e.g. 200/301/403/404 (optional)"),
					"content_length": map[string]any{
						"type":        "integer",
						"description": "HTTP response body size in bytes (optional)",
					},
					"page_title":   str("Page <title> content (optional)"),
					"favicon_mmh3": str("favicon MMH3 hash (optional)"),
					"technologies": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Fingerprint/technology stack list, e.g. [\"Nginx\",\"Vue\",\"Bootstrap\"] (optional)",
					},
					"auth": map[string]any{
						"type":        "array",
						"description": "List of discovered authentication entries, each with type/username/password etc. (optional, appended not overwritten)",
						"items":       map[string]any{"type": "object"},
					},
					// service (other, non-HTTP)
					"service_name": str("Service name, e.g. ssh/mysql/redis (required when service is non-HTTP)"),
					"port":         intp("Port number (required when service is non-HTTP)"),
					// endpoint
					"method": str("HTTP method: GET/POST/PUT/PATCH/DELETE etc. (required for endpoint)"),
					"params": map[string]any{
						"type":        "array",
						"description": "List of request parameters, each with location(query/body/header/path)/name/value/type (optional, appended not overwritten)",
						"items":       map[string]any{"type": "object"},
					},
				}, "type"),
			},
		}, "assets"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("insert_assets not enabled: AssetStore is not initialized"), nil
			}
			var a struct {
				Assets []ingest.Item `json:"assets"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			// task_id is authoritatively assigned by the program (worker: SetTaskID) and not accepted from the model - this avoids
			// a missing/wrong value leaving assets unattached or attached to the wrong task. Callers without task context (auto/pentest/chat) have t.taskID=0.
			// The lineage anchor is handed to the shared path as its Anchor callback, so ingest invokes it once per
			// successfully inserted asset; only the worker write counter stays here.
			outcome, err := ingest.Insert(ingest.Request{
				Store:     t.as,
				TaskID:    t.taskID,
				OwnerNode: t.ownerNode,
				Worker:    "agent",
				Anchor: func(assetID int64) error {
					t.anchorOwner(assetID)
					return nil
				},
			}, a.Assets)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			type result struct {
				Index int    `json:"index"`
				ID    int64  `json:"id"`
				Type  string `json:"type"`
			}
			type errEntry struct {
				Index int    `json:"index"`
				Error string `json:"error"`
			}

			var results []result
			var errs []errEntry

			// Rebuild the original item indices: ingest reports failures keyed by index and keeps
			// successful results in item order, so the k-th non-failed item maps to the k-th result.
			// The lineage anchor already ran through the shared path's Anchor callback; the worker
			// write counter stays here as this run's bookkeeping.
			next := 0
			for i := range a.Assets {
				if msg, ok := outcome.Errors[strconv.Itoa(i)]; ok {
					errs = append(errs, errEntry{Index: i, Error: msg})
					continue
				}
				r := outcome.Results[next]
				next++
				results = append(results, result{Index: i, ID: r.ID, Type: r.Type})
				t.writes.Assets++
			}

			return jsonResult(map[string]any{
				"results": results,
				"errors":  errs,
			})
		},
	)
}

// addCompanyScope writes to company_scope table and triggers asset attribution.
func (t *ToolSet) addCompanyScope() actool.CoreTool {
	return writeTool(
		"add_company_scope",
		"Add domains/IPs/CIDRs/ICP filings/company keywords to a company's [asset scope] - domains, networks, and ICP filings claim matching assets automatically; keywords are only given to the Agent as a scope hint.\n"+
			"Company names are unique: if company does not exist it is created, if it exists it is reused (the scope is merely merged in).\n"+
			"scope is one entry per line and auto-detected by the system: root domain / URL / single IP / CIDR range / ICP filing / company keyword.\n"+
			"Always give reason explaining the basis for attribution (whois/certificate/ASN etc.).\n"+
			"Guardrails: bare TLDs and overly wide ranges are rejected (IPv4 prefix must be /16-/32, IPv6 prefix must be /32-/128); invalid lines are skipped and returned in errors.",
		obj(map[string]any{
			"company": str("Company name (created if absent, reused if present; names are unique)"),
			"scope":   str("Asset scope, one entry per line: domain / URL / IP / CIDR / ICP filing / company keyword"),
			"reason":  str("Basis for attribution (evidence/source); always fill this in"),
			"logo":    str("Company logo URL (optional; only takes effect when creating a company)"),
		}, "company", "scope"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("add_company_scope not enabled: CompanyStore is not initialized"), nil
			}
			var a struct {
				Company string `json:"company"`
				Scope   string `json:"scope"`
				Reason  string `json:"reason"`
				Logo    string `json:"logo"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Company) == "" {
				return actool.Errorf("company cannot be empty"), nil
			}
			companyID, _, err := t.cs.UpsertCompany(a.Company, a.Logo)
			if err != nil {
				return actool.Errorf("failed to create/get company: " + err.Error()), nil
			}
			lines := splitLines(a.Scope)
			added, skipped, invalid, errMsgs := t.cs.AddScope(companyID, lines, a.Reason)
			out := map[string]any{
				"company_id": companyID,
				"added":      added,
				"skipped":    skipped,
				"invalid":    invalid,
			}
			if len(errMsgs) > 0 {
				out["errors"] = errMsgs
			}
			return jsonResult(out)
		},
	)
}

// addTaskScope lets the plan agent add test scope to THE CURRENT TASK — the coverage
// denominator and the task's authorization edge. Worker discoveries are auto-scoped
// (precise host) by insertAssets; this tool is for DELIBERATELY WIDENING: pull a whole
// root domain or whole company into scope, or add a specific subdomain / ip.
func (t *ToolSet) addTaskScope() actool.CoreTool {
	return writeTool(
		"add_task_scope",
		"Add test scope to [this task] - this is the task's authorization boundary and the denominator of asset test coverage.\n"+
			"Supported kinds: company (all assets under a company) / root_domain (the whole root domain, including all subdomains) / subdomain (one exact subdomain) / ip / cidr / icp / keyword.\n"+
			"Note: hosts a worker runs into one by one are [automatically] added to the scope (exact subdomain); this tool is for [actively widening] it - bringing in a whole root domain/company, or adding a specific subdomain/IP.\n"+
			"value: for company pass the company name or id (the company must already exist); for root_domain/subdomain pass a domain; for ip/cidr pass an IP or range; for icp/keyword pass a filing number or company keyword.\n"+
			"Always give reason explaining the basis (auditable). Use the entries array for multiple items.",
		obj(map[string]any{
			"entries": map[string]any{"type": "array", "description": "Batch: [{kind, value}]. kind∈company/root_domain/subdomain/ip/cidr/icp/keyword.", "items": map[string]any{"type": "object"}},
			"kind":    str("[single entry] company / root_domain / subdomain / ip / cidr / icp / keyword"),
			"value":   str("[single entry] company name or id / domain / IP / CIDR / ICP / keyword"),
			"reason":  str("Basis for adding it (for audit); always fill this in"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("add_task_scope not enabled: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("add_task_scope needs task context (there is no current task)"), nil
			}
			type scopeEntry struct {
				Kind  string `json:"kind"`
				Value string `json:"value"`
			}
			var a struct {
				Entries    []scopeEntry `json:"entries"`
				scopeEntry              // single-entry mode
				Reason     string       `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			items := a.Entries
			if len(items) == 0 {
				items = []scopeEntry{a.scopeEntry}
			}
			var added []map[string]any
			errs := map[string]string{}
			for i, e := range items {
				ts, err := t.as.AddAgentScope(t.taskID, strings.TrimSpace(e.Kind), e.Value, a.Reason, "agent")
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				added = append(added, map[string]any{"kind": ts.Kind, "domain": ts.Domain, "net": ts.Net, "value": ts.Value, "company_id": ts.CompanyID})
			}
			out := map[string]any{"added": added}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		},
	)
}

// listUntestedAssets lets the plan agent pull the current + directly inherited
// scope's not-yet-tested assets on demand (filter by type, paginated).
func (t *ToolSet) listUntestedAssets() actool.CoreTool {
	return readTool(
		"list_untested_assets",
		"Query assets in [this task and directly linked tasks] that are not yet covered by fact anchors (the linked scope is read-only; use it to decide whether to test more, it does not decide for you).\n"+
			"Optionally filter by asset type: root_domain/subdomain/service/app/endpoint/ip.\n"+
			"Paging: page starts at 1, page_size defaults to 10. Returns {assets:[{id,type,label}], total, page, page_size}. Only usable with task context.",
		obj(map[string]any{
			"type":      str("Asset type filter (optional): root_domain/subdomain/service/app/endpoint/ip"),
			"page":      intp("Page number, starting at 1 (default 1)"),
			"page_size": intp("Items per page (default 10)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_untested_assets not enabled: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 || t.ts == nil {
				return actool.Errorf("list_untested_assets needs task context"), nil
			}
			var a struct {
				Type     string `json:"type"`
				Page     int    `json:"page"`
				PageSize int    `json:"page_size"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Page <= 0 {
				a.Page = 1
			}
			if a.PageSize <= 0 {
				a.PageSize = 10
			}
			offset := (a.Page - 1) * a.PageSize
			assets, total, err := t.as.ListUntestedAssetsWithSources(t.taskID, strings.TrimSpace(a.Type), a.PageSize, offset)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"assets": assets, "total": total, "page": a.Page, "page_size": a.PageSize,
			})
		},
	)
}

// listAssets lets an agent query the asset table.
func (t *ToolSet) listAssets() actool.CoreTool {
	return readTool(
		"list_assets",
		"Query the asset store: DSL expression search, or direct fetch by id/ids; paging supported. Returns only assets within [this task and directly linked tasks]' test scope.\n"+
			"DSL: field=value fuzzy (ILIKE) | field==value exact | field!=value exclude | numeric fields support > >= < <= | bare words = full-text fuzzy; combine with AND/OR (AND binds tighter), group with parentheses. Asset type goes in the separate type parameter, not in the DSL.\n"+
			"When id/ids are not passed, dsl must be non-empty (unconditional full-table queries are not allowed).\n"+
			"Available fields: domain (root/sub/service domain), root_domain, ip, url, page_title, icp, service_name, app_name, method (e.g. GET/POST), service_type (http|other), record_type (e.g. A/CNAME), technology (array, =fuzzy ==exact), port/status_code/company_id (integers).\n"+
			"Example: status_code>=400 AND technology=shiro ; (port==80 OR port==443) AND technology=nginx",
		obj(map[string]any{
			"dsl":    str(`DSL query expression (see the tool description for syntax/fields). Must be non-empty when id/ids are not passed.`),
			"type":   str("Asset type filter: root_domain|ip|subdomain|app|service|endpoint (separate field, combinable with dsl; type alone is not enough to query, dsl is still required)"),
			"id":     intp("Fetch directly by a single asset id (optional, mutually exclusive with dsl/type)"),
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Fetch directly by several asset ids (optional, mutually exclusive with dsl/type)"},
			"limit":  intp("Return limit, default 10 (optional)"),
			"offset": intp("Paging offset, default 0 (optional)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_assets not enabled: AssetStore is not initialized"), nil
			}
			var a struct {
				DSL    string  `json:"dsl"`
				Type   string  `json:"type"`
				ID     int64   `json:"id"`
				IDs    []int64 `json:"ids"`
				Limit  int     `json:"limit"`
				Offset int     `json:"offset"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 10
			}

			var assets []*db.Asset
			var err error
			switch {
			case a.ID > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, []int64{a.ID})
			case len(a.IDs) > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, a.IDs)
			case a.DSL != "":
				assets, err = t.as.QueryDSLInScope(a.DSL, a.Type, t.taskID, a.Limit, a.Offset)
			default:
				return actool.Errorf("dsl cannot be empty when id/ids are not passed: querying all assets unconditionally is not allowed, please provide query conditions"), nil
			}
			if err != nil {
				return actool.Errorf("DSL error: " + err.Error()), nil
			}
			res := map[string]any{
				"count":  len(assets),
				"assets": assets,
			}
			// Empty is not "nothing to do": assets are discovery output. If the task has
			// authorized scope but no assets yet, say so instead of returning a bare zero
			// (the planner otherwise re-asks the same query with different filters).
			if len(assets) == 0 && t.as != nil {
				if scope, err := t.as.ListTaskScope(t.taskID); err == nil && len(scope) > 0 {
					res["task_scope_total"] = len(scope)
					res["note"] = fmt.Sprintf("No matching assets yet. This task has %d authorized scope entries; assets are created by discovery/testing, so query target hosts from the scope or insert discovered assets instead of re-querying.", len(scope))
				}
			}
			return jsonResult(res)
		},
	)
}

// listCompanies lets an agent enumerate companies with their scope + asset count.
func (t *ToolSet) listCompanies() actool.CoreTool {
	return readTool(
		"list_companies",
		"List the [companies] in the asset store with their asset scope and the number of attributed assets. Use it to see which companies exist and"+
			"to get company_id (used by insert_assets when linking an app, and by list_assets when filtering by company_id)."+
			"Optional search filters fuzzily by company name (case-insensitive); leave it empty to return all.",
		obj(map[string]any{
			"search": str("Fuzzy filter by company name (optional, case-insensitive); empty returns all"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("list_companies not enabled: CompanyStore is not initialized"), nil
			}
			var a struct {
				Search string `json:"search"`
			}
			_ = json.Unmarshal(in, &a)
			cos, err := t.cs.ListCompanies()
			if err != nil {
				return actool.Errorf("failed to query companies: " + err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Search))
			type companyOut struct {
				ID         int64    `json:"id"`
				Name       string   `json:"name"`
				AssetCount int      `json:"asset_count"`
				Scope      []string `json:"scope"`
			}
			out := make([]companyOut, 0, len(cos))
			for _, c := range cos {
				if q != "" && !strings.Contains(strings.ToLower(c.Name), q) {
					continue
				}
				scope := make([]string, 0, len(c.Scope))
				for _, r := range c.Scope {
					scope = append(scope, r.Raw)
				}
				out = append(out, companyOut{ID: c.ID, Name: c.Name, AssetCount: c.AssetCount, Scope: scope})
			}
			return jsonResult(map[string]any{"count": len(out), "companies": out})
		},
	)
}

// splitLines splits a multi-line string into non-empty trimmed lines.
func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// WorkerTools returns the tool set for a work agent.
func (t *ToolSet) WorkerTools() []actool.CoreTool {
	tools := []actool.CoreTool{
		// list_findings is kept: check this task's confirmed vulnerabilities before reporting, to avoid reporting the same one twice.
		t.listFindings(),
		t.addFinding(), t.recordFact(), t.recordBlindspot(), t.addHint(),
		// asset management (handlers guard nil store internally).
		// add_company_scope is not given to worker: defining company asset scope is the job of planning/main-control/Auto; the worker only executes exploration.
		t.insertAssets(), t.listAssets(),
		// scanner artifact ingest: structured parsers write assets/facts directly.
		t.ingestNmapXML(), t.ingestNucleiJSONL(), t.ingestSARIF(), t.ingestLockfiles(), t.ingestFFUFJSON(), t.ingestSubfinderText(),
		// bbot output by path: in-scope assets via insert_assets, the rest as
		// third_party_intel facts (never auto-scoped). Worker only, as in ARTEX.
		t.ingestBbot(),
		// server-side source surface extraction (routes/sinks/params/missing-guard leads).
		t.ingestSourceSurface(),
		// search_all_worker_traces: no need to know intent_id first; pull matching steps globally by keyword;
		// get_worker_trace: after locking onto one work, list its steps / search in place / fetch full content.
		t.searchAllWorkerTraces(), t.getWorkerTrace(),
		// protected test accounts + verification mail: workers lease/verify their own accounts.
		t.obsidraTestAccount(),
		// honeypot_check: is this quiet host a decoy before spending the round on it.
		t.honeypotCheck(),
		// node_detail: once a worker has an intent_id/node id it can fetch that node's full detail (works with the lookback above).
		t.nodeDetail(),
		// map_surface: turn an in-scope SPA page into mined routes in the asset graph.
		t.mapSurface(),
		// probe_gateway: record whether a gateway/dependency surface is gated or absent.
		t.probeGateway(),
		// canonical surface, hypothesis, capability & chain-checkpoint ledgers: workers
		// record reusable primitives/tokens/gates and mid-chain handovers directly.
		t.canonicalSurfaceMatrix(), t.proposeHypothesis(), t.recordCapability(), t.recordChainCheckpoint(),
		// deterministic bug-bounty backlog reads: uncovered class/input cells and the
		// untested principal x route x method x object authorization cells.
		t.coverageWorklist(), t.authzSweepPlan(),
		t.coverageMatrixTool(), t.coverageAuditTool(),
		t.FrontierStatusTool(), t.RecordFrontierOutcomeTool(),
		// unified research thread index (read model over existing ledgers).
		t.threadIndex(), t.threadDetail(),
		// program/app-family memory carried across runs (never hostname-keyed).
		t.appMemory(),
		// threat-model + assumption ledgers: workers see them in graph_overview and
		// update the row/claim their intent proved or refuted.
		t.threatModelLedger(), t.recordThreatModel(), t.assumptionLedger(), t.recordAssumption(),
		// surface -> threat model -> finding graph: addressable entries, STRIDE
		// threats, mandatory coverage notes and links.
		t.upsertSurfaceEntryTool(), t.listSurfaceTool(), t.getSurfaceEntryTool(), t.setCoverageTool(),
		t.linkSurfaceEntryTool(), t.upsertThreatTool(), t.listThreatsTool(), t.setThreatStatusTool(),
		t.reviewerFeedbackTool(),
		t.knowledgeLookup(),
		// ghidra_*: optional static binary analysis sidecar (OBSIDRA_GHIDRA_URL).
		// Kept in this list for DB catalog seeding; the worker composition drops
		// them at runtime when the sidecar is not configured
		// (DropUnconfiguredGhidraTools, mirroring DropCoverageTools).
		t.ghidraStatus(), t.ghidraAnalyze(), t.ghidraJob(),
		t.ghidraFunctions(), t.ghidraDecompile(), t.ghidraStrings(), t.ghidraAttackSurface(),
	}
	if t.visionAnalyze != nil {
		// analyze_image: read a screenshot this run captured, via the separate vision lane.
		tools = append(tools, t.analyzeImage())
	}
	if !t.coverageDisabled {
		tools = append(tools, t.recordCoverage(), t.markClassesInapplicable())
	}
	// OOB collaboration, cross-task memory, and evidence-gated expiring learnings are appended only when wired.
	tools = append(tools, t.huntMemoryTools()...)
	tools = append(tools, t.kbTools()...)
	tools = append(tools, t.legislationTools()...)
	tools = append(tools, t.targetLearningTools()...)
	// deterministic injection probes + exploratory AuthMatrix (runtime installed by server).
	tools = append(tools, t.ProbeTools()...)
	return append(tools, t.oobTools()...)
}

// MainAgentTools returns the human-interface tool set.
func (t *ToolSet) MainAgentTools() []actool.CoreTool {
	tools := []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.expandDigest(), // cold-digest §6.1
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.addHint(), t.addIntent(),
		// steer_work: the human can inject a course correction into a running intent (work) in real time (no interruption, no lost progress).
		t.steerWorkTool(),
		// set_goals: the human can add a new final goal to this task at runtime (the Planner re-judges whether it is met).
		t.setGoals(),
		// set_constraints: the human can add/change operation constraints (allow/deny) for this task at runtime, bounding planner/worker exploration.
		t.setConstraints(),
		// asset management (handlers guard nil store internally)
		t.insertAssets(), t.addCompanyScope(), t.listAssets(),
		t.ingestNmapXML(), t.ingestNucleiJSONL(), t.ingestSARIF(), t.ingestLockfiles(), t.ingestFFUFJSON(), t.ingestSubfinderText(),
		t.addFinding(), t.recordFact(), t.recordBlindspot(),
		t.addTaskScope(),
		// list_untested_assets: look up untested assets in this task's scope on demand (type + paging) and decide whether to test more.
		t.listUntestedAssets(),
		// protected test accounts + verification mail for human-guided auth testing.
		t.obsidraTestAccount(),
	}
	if t.visionAnalyze != nil {
		tools = append(tools, t.analyzeImage())
	}
	// Owner-facing main agent: legislation list/preview/apply (F-L06). Planner
	// and worker bundles receive list/preview only from legislationTools().
	out := append(append(tools, t.huntMemoryTools()...), t.legislationTools()...)
	out = append(out, t.oobTools()...)
	return out
}

// AllDomainTools returns the union of all domain tools across all agent types,
// deduped by name (mainagent order wins). Used by the server to build a registry
// for injecting domain tools into agents (Auto, custom) that don't own a per-task
// ToolSet. The caller provides real stores; tools are callable at taskID=0 scope.
func (t *ToolSet) AllDomainTools() []actool.CoreTool {
	seen := map[string]bool{}
	var out []actool.CoreTool
	all := append(append(t.MainAgentTools(), t.PlannerTools()...), t.WorkerTools()...)
	all = append(all, t.obsidraTestAccount())
	for _, tool := range all {
		if !seen[tool.Name()] {
			seen[tool.Name()] = true
			out = append(out, tool)
		}
	}
	return out
}
