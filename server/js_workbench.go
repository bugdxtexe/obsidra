package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	pgdb "obsidra/db"
	"obsidra/jsanalysis"
)

const (
	jsInventoryToolName    = "js_inventory"
	jsReadToolName         = "js_read"
	jsSearchToolName       = "js_search"
	jsDeepAnalyzeToolName  = "js_deep_analyze"
	jsDepConfCheckToolName = "js_depconf_check"
)

// toolJSInventory lists all captured JS bundles, inline scripts, and unpacked
// source-map/webpack modules for the current task, ranked first-party first.
func (s *Server) toolJSInventory() actool.CoreTool {
	return wrTool(jsInventoryToolName,
		"List all captured JavaScript bundles, inline <script>/__NEXT_DATA__ blocks, and unpacked source-map/webpack modules for the current task. Ranked with first-party application code first (hides vendor libraries and WAF/bot-defense scripts by default). Returns file_id, classification, library fingerprints, endpoint/sink/dataflow/dependency-confusion and JS-contract counts, top ranked contract hypotheses (endpoint/parameter/auth-flag bindings with required negative controls; leads, never findings), unpacked module names, and whether a deep reverse-engineering dossier is ready. Use file_id with js_read or js_deep_analyze.",
		objSchema(map[string]any{
			"include_vendor": map[string]any{"type": "boolean", "default": false, "description": "include third-party vendor libraries and WAF/bot-defense scripts"},
			"limit":          map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "default": 50, "description": "maximum files to return"},
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				IncludeVendor bool `json:"include_vendor"`
				Limit         int  `json:"limit"`
			}
			if len(input) > 0 {
				_ = json.Unmarshal(input, &args)
			}
			if args.Limit <= 0 || args.Limit > 200 {
				args.Limit = 50
			}
			if s == nil || s.m == nil || s.m.PG() == nil {
				return actool.Errorf("js_inventory storage is unavailable"), nil
			}
			runInfo := agent.RunInfoFrom(ctx)
			if runInfo.TaskID <= 0 {
				return actool.Errorf("js_inventory requires a task context"), nil
			}

			rows, err := s.m.PG().QueryContext(ctx, `
SELECT f.id, f.url, f.sha256, f.bytes,
       COALESCE(r.id, 0), COALESCE(r.status, 'unanalyzed'),
       COALESCE(r.counts::text, '{}'), COALESCE(r.metadata::text, '{}'),
       COALESCE(r.chunks::text, '[]')
FROM js_files f
LEFT JOIN LATERAL (
  SELECT id, status, counts, metadata, chunks
  FROM js_analysis_records
  WHERE file_id = f.id
  ORDER BY updated_at DESC, id DESC
  LIMIT 1
) r ON true
WHERE f.task_id = $1
ORDER BY f.id DESC`, runInfo.TaskID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("js_inventory query failed: %v", err)), nil
			}
			defer rows.Close()

			type invItem struct {
				FileID         int64                           `json:"file_id"`
				RecordID       int64                           `json:"record_id,omitempty"`
				URL            string                          `json:"url"`
				Bytes          int64                           `json:"bytes"`
				Status         string                          `json:"status"`
				Classification string                          `json:"classification"`
				VendorName     string                          `json:"vendor_name,omitempty"`
				Libraries      []jsanalysis.LibraryFingerprint `json:"libraries,omitempty"`
				Counts         map[string]any                  `json:"counts"`
				ChunksCount    int                             `json:"chunks_count"`
				Modules        []string                        `json:"modules,omitempty"`
				DepLeads       []jsanalysis.DependencyLead     `json:"dependency_leads,omitempty"`
				TopDataflows   []jsanalysis.DataflowLead       `json:"top_dataflows,omitempty"`
				TopHypotheses  []jsanalysis.ContractHypothesis `json:"top_hypotheses,omitempty"`
				HasDeepRE      bool                            `json:"has_deep_re"`
				DeepRESummary  string                          `json:"deep_re_summary,omitempty"`
				priorityScore  int
			}

			var items []invItem
			skippedNoise := 0
			for rows.Next() {
				var it invItem
				var sha, countsRaw, metaRaw, chunksRaw string
				if rows.Scan(&it.FileID, &it.URL, &sha, &it.Bytes, &it.RecordID, &it.Status, &countsRaw, &metaRaw, &chunksRaw) != nil {
					continue
				}
				counts := map[string]any{}
				meta := map[string]any{}
				var chunks []string
				_ = json.Unmarshal([]byte(countsRaw), &counts)
				_ = json.Unmarshal([]byte(metaRaw), &meta)
				_ = json.Unmarshal([]byte(chunksRaw), &chunks)
				it.Counts = counts
				it.ChunksCount = len(chunks)

				classKind := jsanalysis.BundleFirstParty
				if cRaw, ok := meta["classification"]; ok {
					if cb, merr := json.Marshal(cRaw); merr == nil {
						var bc jsanalysis.BundleClassification
						if json.Unmarshal(cb, &bc) == nil && bc.Kind != "" {
							classKind = bc.Kind
							it.VendorName = bc.VendorName
							it.Libraries = bc.Libraries
						}
					}
				}
				it.Classification = classKind
				if !args.IncludeVendor && (classKind == jsanalysis.BundleVendor || classKind == jsanalysis.BundleWAFBot) {
					skippedNoise++
					continue
				}
				if mRaw, ok := meta["modules"]; ok {
					if mb, merr := json.Marshal(mRaw); merr == nil {
						var mods []jsanalysis.ModuleSummary
						if json.Unmarshal(mb, &mods) == nil {
							for _, m := range mods {
								if !m.Vendor && len(it.Modules) < 20 {
									it.Modules = append(it.Modules, m.Name)
								}
							}
						}
					}
				}
				if dRaw, ok := meta["dependency_confusion"]; ok {
					if dbBytes, merr := json.Marshal(dRaw); merr == nil {
						var leads []jsanalysis.DependencyLead
						if json.Unmarshal(dbBytes, &leads) == nil {
							if len(leads) > 10 {
								leads = leads[:10]
							}
							it.DepLeads = leads
						}
					}
				}
				if dfRaw, ok := meta["dataflow_leads"]; ok {
					if dfb, merr := json.Marshal(dfRaw); merr == nil {
						var flows []jsanalysis.DataflowLead
						if json.Unmarshal(dfb, &flows) == nil {
							if len(flows) > 8 {
								flows = flows[:8]
							}
							it.TopDataflows = flows
						}
					}
				}
				if cRaw, ok := meta["contracts"]; ok {
					if cb, merr := json.Marshal(cRaw); merr == nil {
						var contracts jsanalysis.ContractReport
						if json.Unmarshal(cb, &contracts) == nil && len(contracts.Hypotheses) > 0 {
							n := min(len(contracts.Hypotheses), 5)
							it.TopHypotheses = append(it.TopHypotheses, contracts.Hypotheses[:n]...)
						}
					}
				}
				if drRaw, ok := meta["deep_re"]; ok {
					if drb, merr := json.Marshal(drRaw); merr == nil {
						var dr JSDeepREDossier
						if json.Unmarshal(drb, &dr) == nil && dr.SlicesAnalyzed > 0 {
							it.HasDeepRE = true
							it.DeepRESummary = dr.Summary
						}
					}
				}
				// Score by first-party signal density so most interesting bundles surface first.
				score := jsCountField(counts, "dataflow_leads")*5 +
					jsCountField(counts, "dep_leads")*4 +
					jsCountField(counts, "secrets")*4 +
					jsCountField(counts, "privileged_secrets")*8 +
					jsCountField(counts, "auth_endpoints")*4 +
					jsCountField(counts, "hypotheses")*3 +
					jsCountField(counts, "sinks")*2 +
					jsCountField(counts, "candidates")
				if classKind == jsanalysis.BundleFirstParty || classKind == jsanalysis.BundleSourceMap {
					score += 20
				}
				if it.HasDeepRE {
					score += 5
				}
				it.priorityScore = score
				items = append(items, it)
			}

			sort.SliceStable(items, func(i, j int) bool {
				if items[i].priorityScore != items[j].priorityScore {
					return items[i].priorityScore > items[j].priorityScore
				}
				return items[i].FileID > items[j].FileID
			})
			if len(items) > args.Limit {
				items = items[:args.Limit]
			}
			return jsonResult(map[string]any{
				"task_id":             runInfo.TaskID,
				"returned":            len(items),
				"filtered_vendor_waf": skippedNoise,
				"files":               items,
			})
		})
}

// toolJSRead reads a beautified JS bundle or a specific unpacked source-map /
// webpack module by line range or symbol name, with automatic secret redaction.
func (s *Server) toolJSRead() actool.CoreTool {
	return wrTool(jsReadToolName,
		"Read beautified JavaScript source (or an unpacked source-map / webpack module) from protected storage by file_id. Supports line-range pagination (start_line, limit) or jumping directly to a symbol/function/route name via symbol. Every returned line is secret-redacted so credentials never leak.",
		objSchema(map[string]any{
			"file_id":    map[string]any{"type": "integer", "description": "js_files id from js_inventory or js_pipeline"},
			"module":     map[string]any{"type": "string", "description": "optional unpacked module name (from js_inventory modules list)"},
			"symbol":     map[string]any{"type": "string", "description": "optional function/variable/route substring to jump to"},
			"start_line": map[string]any{"type": "integer", "minimum": 1, "default": 1, "description": "1-based start line in the beautified code"},
			"limit":      map[string]any{"type": "integer", "minimum": 10, "maximum": 350, "default": 150, "description": "number of lines to return"},
		}, "file_id"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				FileID    int64  `json:"file_id"`
				Module    string `json:"module"`
				Symbol    string `json:"symbol"`
				StartLine int    `json:"start_line"`
				Limit     int    `json:"limit"`
			}
			if err := json.Unmarshal(input, &args); err != nil || args.FileID <= 0 {
				return actool.Errorf("js_read requires a positive file_id"), nil
			}
			if args.Limit <= 0 {
				args.Limit = 150
			}
			if args.Limit > 350 {
				args.Limit = 350
			}
			if args.StartLine <= 0 {
				args.StartLine = 1
			}
			runInfo := agent.RunInfoFrom(ctx)
			if runInfo.TaskID <= 0 || s == nil || s.m == nil || s.m.PG() == nil {
				return actool.Errorf("js_read requires a task context"), nil
			}
			file, ok := s.taskJSFileByID(runInfo.TaskID, args.FileID)
			if !ok {
				return actool.Errorf(fmt.Sprintf("JavaScript file %d is not registered for this task", args.FileID)), nil
			}
			body, err := s.readProtectedJSBody(runInfo.TaskID, file.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			mods := jsanalysis.UnpackModules(body, nil)
			sourceText := ""
			selectedModule := "beautified"
			if strings.TrimSpace(args.Module) != "" {
				want := strings.TrimSpace(args.Module)
				for _, m := range mods {
					if m.Name == want || strings.Contains(strings.ToLower(m.Name), strings.ToLower(want)) {
						sourceText = m.Code
						selectedModule = m.Name
						break
					}
				}
				if sourceText == "" {
					return actool.Errorf(fmt.Sprintf("module %q was not found in file %d", want, args.FileID)), nil
				}
			} else {
				class := jsanalysis.ClassifyBundle(file.URL, body)
				if len(mods) > 0 && (class.Kind == jsanalysis.BundleSourceMap || mods[0].Kind == "sourcemap") {
					for _, m := range mods {
						if m.Vendor {
							continue
						}
						sourceText = m.Code
						selectedModule = m.Name
						break
					}
					if sourceText == "" {
						sourceText = mods[0].Code
						selectedModule = mods[0].Name
					}
				} else {
					sourceText = string(jsanalysis.BeautifyJS(body))
				}
			}

			startLine := args.StartLine
			matchedSymbolLine := 0
			if sym := strings.TrimSpace(args.Symbol); sym != "" {
				lines := strings.Split(sourceText, "\n")
				lowSym := strings.ToLower(sym)
				for i, l := range lines {
					if strings.Contains(strings.ToLower(l), lowSym) {
						matchedSymbolLine = i + 1
						startLine = max(1, matchedSymbolLine-10)
						break
					}
				}
			}

			window, totalLines := jsanalysis.ExtractCodeWindow(sourceText, startLine, args.Limit)
			redacted, redactedCount := jsanalysis.RedactText(window)

			modNames := make([]string, 0, min(len(mods), 25))
			for _, m := range mods {
				if !m.Vendor && len(modNames) < 25 {
					modNames = append(modNames, m.Name)
				}
			}
			return jsonResult(map[string]any{
				"file_id":             file.ID,
				"url":                 file.URL,
				"module":              selectedModule,
				"available_modules":   modNames,
				"start_line":          startLine,
				"matched_symbol_line": matchedSymbolLine,
				"total_lines":         totalLines,
				"redacted_secrets":    redactedCount,
				"code":                redacted,
			})
		})
}

// toolJSSearch searches across all beautified first-party JS files and unpacked
// modules of the current task using regex or literal matching.
func (s *Server) toolJSSearch() actool.CoreTool {
	return wrTool(jsSearchToolName,
		"Search across all beautified first-party JavaScript bundles and unpacked source-map modules for the current task. Returns matching file_id, url, line number, and secret-redacted 3-line context snippets. Use this to trace endpoints, auth checks, headers, postMessage handlers, redirect validators, or symbol references across the whole frontend.",
		objSchema(map[string]any{
			"query":          map[string]any{"type": "string", "description": "regex or case-insensitive substring to search for"},
			"regex":          map[string]any{"type": "boolean", "default": false, "description": "treat query as a regular expression"},
			"include_vendor": map[string]any{"type": "boolean", "default": false, "description": "also search vendor/WAF bundles"},
			"max_matches":    map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 40},
		}, "query"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				Query         string `json:"query"`
				Regex         bool   `json:"regex"`
				IncludeVendor bool   `json:"include_vendor"`
				MaxMatches    int    `json:"max_matches"`
			}
			if err := json.Unmarshal(input, &args); err != nil || strings.TrimSpace(args.Query) == "" {
				return actool.Errorf("js_search requires a non-empty query"), nil
			}
			if args.MaxMatches <= 0 || args.MaxMatches > 100 {
				args.MaxMatches = 40
			}
			var re *regexp.Regexp
			var err error
			if args.Regex {
				re, err = regexp.Compile("(?i)" + args.Query)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("invalid js_search regex: %v", err)), nil
				}
			}
			lowQuery := strings.ToLower(args.Query)

			runInfo := agent.RunInfoFrom(ctx)
			if runInfo.TaskID <= 0 || s == nil || s.m == nil || s.m.PG() == nil {
				return actool.Errorf("js_search requires a task context"), nil
			}
			files, ferr := s.m.PG().JavaScript().Files(&runInfo.TaskID)
			if ferr != nil {
				return actool.Errorf(fmt.Sprintf("js_search failed to list task JS files: %v", ferr)), nil
			}

			type hit struct {
				FileID  int64  `json:"file_id"`
				URL     string `json:"url"`
				Module  string `json:"module,omitempty"`
				Line    int    `json:"line"`
				Context string `json:"context"`
			}
			var hits []hit
			searched := 0
			for _, f := range files {
				if len(hits) >= args.MaxMatches || ctx.Err() != nil {
					break
				}
				body, rerr := s.readProtectedJSBody(runInfo.TaskID, f.Path)
				if rerr != nil {
					continue
				}
				class := jsanalysis.ClassifyBundle(f.URL, body)
				if !args.IncludeVendor {
					if !class.IsDeepReadWorthy() {
						continue
					}
				}
				searched++
				searchTargets := []struct {
					name string
					text string
				}{}
				if class.Kind == jsanalysis.BundleSourceMap ||
					bytes.Contains(body, []byte("sourceMappingURL=")) ||
					bytes.Contains(body, []byte("webpackChunk")) ||
					bytes.Contains(body, []byte("__webpack_require__")) ||
					bytes.Contains(body, []byte("__webpack_modules__")) {
					if mods := jsanalysis.UnpackModules(body, nil); len(mods) > 0 {
						for _, m := range mods {
							if m.Vendor && !args.IncludeVendor {
								continue
							}
							if strings.TrimSpace(m.Code) == "" {
								continue
							}
							searchTargets = append(searchTargets, struct{ name, text string }{m.Name, m.Code})
						}
					}
				}
				if len(searchTargets) == 0 {
					searchTargets = append(searchTargets, struct{ name, text string }{"", string(jsanalysis.BeautifyJS(body))})
				}
				perFile := 0
				for _, target := range searchTargets {
					if len(hits) >= args.MaxMatches || perFile >= 12 {
						break
					}
					lines := strings.Split(target.text, "\n")
					for i, l := range lines {
						if len(hits) >= args.MaxMatches || perFile >= 12 {
							break
						}
						matched := false
						if re != nil {
							matched = re.MatchString(l)
						} else {
							matched = strings.Contains(strings.ToLower(l), lowQuery)
						}
						if !matched {
							continue
						}
						perFile++
						win, _ := jsanalysis.ExtractCodeWindow(target.text, max(1, i), 3)
						redacted, _ := jsanalysis.RedactText(win)
						hits = append(hits, hit{
							FileID:  f.ID,
							URL:     f.URL,
							Module:  target.name,
							Line:    i + 1,
							Context: strings.TrimSpace(redacted),
						})
					}
				}
			}
			return jsonResult(map[string]any{
				"query":          args.Query,
				"files_searched": searched,
				"matches":        len(hits),
				"results":        hits,
			})
		})
}

// toolJSDeepAnalyze runs (or returns cached) structured LLM reverse-engineering
// dossier for one first-party JS file so workers get full auth/API/sink/crypto/logic intel.
func (s *Server) toolJSDeepAnalyze() actool.CoreTool {
	return wrTool(jsDeepAnalyzeToolName,
		"Run or retrieve a deep reverse-engineering dossier for a captured JavaScript bundle (file_id from js_inventory). Unpacks source-map/webpack modules, beautifies and redacts secrets, and extracts exact API contracts, client-side auth/redirect/business-logic guards, DOM/postMessage/CSPT sinks, client crypto/signing routines, supply-chain/config leads, and concrete test hypotheses.",
		objSchema(map[string]any{
			"file_id": map[string]any{"type": "integer", "description": "js_files id to deep-analyze"},
			"force":   map[string]any{"type": "boolean", "default": false, "description": "re-run even if a cached dossier already exists"},
		}, "file_id"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				FileID int64 `json:"file_id"`
				Force  bool  `json:"force"`
			}
			if err := json.Unmarshal(input, &args); err != nil || args.FileID <= 0 {
				return actool.Errorf("js_deep_analyze requires a positive file_id"), nil
			}
			runInfo := agent.RunInfoFrom(ctx)
			if runInfo.TaskID <= 0 || s == nil || s.m == nil || s.m.PG() == nil {
				return actool.Errorf("js_deep_analyze requires a task context"), nil
			}
			file, ok := s.taskJSFileByID(runInfo.TaskID, args.FileID)
			if !ok {
				return actool.Errorf(fmt.Sprintf("JavaScript file %d is not registered for this task", args.FileID)), nil
			}
			var recordID int64
			if err := s.m.PG().QueryRowContext(ctx, `SELECT id FROM js_analysis_records WHERE file_id=$1 ORDER BY updated_at DESC, id DESC LIMIT 1`, file.ID).Scan(&recordID); err != nil && !errors.Is(err, sql.ErrNoRows) {
				log.Printf("[js-workbench] latest analysis record for file %d failed: %v", file.ID, err)
			}

			dossier, err := s.deepAnalyzeJSFile(ctx, runInfo.TaskID, runInfo.ExplorationID, file, recordID, args.Force)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("js_deep_analyze failed: %v", err)), nil
			}
			return jsonResult(map[string]any{
				"file_id":   file.ID,
				"url":       file.URL,
				"record_id": recordID,
				"dossier":   dossier,
			})
		})
}

// toolJSDepConfCheck passively checks candidate internal npm package names
// mined from this task's JS bundles (or explicitly passed) against the public
// npm registry (read-only HTTP GET) to identify unclaimed dependency-confusion candidates.
func (s *Server) toolJSDepConfCheck() actool.CoreTool {
	return wrTool(jsDepConfCheckToolName,
		"Passively verify whether internal-looking npm package names extracted from this task's JavaScript bundles exist on the public npm registry (read-only GET to registry.npmjs.org). Reports HTTP 404 (unclaimed dependency-confusion candidate) vs HTTP 200 (publicly registered). Never publishes or mutates anything.",
		objSchema(map[string]any{
			"packages": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional explicit npm package names to check (omit to check all dependency_confusion leads mined from this task's JS bundles)"},
			"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 25, "default": 15},
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				Packages []string `json:"packages"`
				Limit    int      `json:"limit"`
			}
			if len(input) > 0 {
				_ = json.Unmarshal(input, &args)
			}
			if args.Limit <= 0 || args.Limit > 25 {
				args.Limit = 15
			}
			runInfo := agent.RunInfoFrom(ctx)
			if runInfo.TaskID <= 0 || s == nil || s.m == nil || s.m.PG() == nil {
				return actool.Errorf("js_depconf_check requires a task context"), nil
			}

			pkgs := make([]string, 0, args.Limit)
			seen := map[string]bool{}
			addPkg := func(p string) {
				p = strings.ToLower(strings.TrimSpace(p))
				if p == "" || strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") || seen[p] {
					return
				}
				seen[p] = true
				pkgs = append(pkgs, p)
			}
			for _, p := range args.Packages {
				addPkg(p)
			}
			if len(pkgs) == 0 {
				rows, err := s.m.PG().QueryContext(ctx, `
SELECT r.metadata->'dependency_confusion'
FROM js_files f
JOIN js_analysis_records r ON r.file_id = f.id
WHERE f.task_id = $1 AND r.metadata ? 'dependency_confusion'`, runInfo.TaskID)
				if err == nil {
					for rows.Next() {
						var raw []byte
						if rows.Scan(&raw) == nil {
							var leads []jsanalysis.DependencyLead
							if json.Unmarshal(raw, &leads) == nil {
								for _, l := range leads {
									if l.Kind != "private_registry" {
										addPkg(l.Package)
									}
								}
							}
						}
					}
					rows.Close()
				}
			}
			if len(pkgs) > args.Limit {
				pkgs = pkgs[:args.Limit]
			}
			if len(pkgs) == 0 {
				return jsonResult(map[string]any{
					"task_id": runInfo.TaskID,
					"checked": 0,
					"results": []any{},
					"note":    "No candidate internal npm package names found in this task's JS analysis records yet.",
				})
			}

			client := &http.Client{Timeout: 6 * time.Second}
			type checkResult struct {
				Package    string `json:"package"`
				Registry   string `json:"registry"`
				HTTPStatus int    `json:"http_status"`
				State      string `json:"state"` // unclaimed_404 | exists_public | error
				Detail     string `json:"detail"`
			}
			results := make([]checkResult, 0, len(pkgs))
			unclaimed := 0
			for _, pkg := range pkgs {
				if ctx.Err() != nil {
					break
				}
				escaped := url.PathEscape(pkg)
				// Scoped packages on registry.npmjs.org use `@scope%2Fname`.
				checkURL := "https://registry.npmjs.org/" + escaped
				req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, checkURL, nil)
				if rerr != nil {
					continue
				}
				req.Header.Set("Accept", "application/vnd.npm.install-v1+json")
				resp, derr := client.Do(req)
				if derr != nil {
					results = append(results, checkResult{
						Package: pkg, Registry: "npm", State: "error", Detail: derr.Error(),
					})
					continue
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				resp.Body.Close()
				switch resp.StatusCode {
				case http.StatusNotFound:
					unclaimed++
					results = append(results, checkResult{
						Package:    pkg,
						Registry:   "npm",
						HTTPStatus: 404,
						State:      "unclaimed_404",
						Detail:     "Package is NOT registered on public registry.npmjs.org (404) — potential dependency confusion candidate; verify internal usage and program policy before reporting.",
					})
				case http.StatusOK:
					results = append(results, checkResult{
						Package:    pkg,
						Registry:   "npm",
						HTTPStatus: 200,
						State:      "exists_public",
						Detail:     "Package exists on public registry.npmjs.org (200).",
					})
				default:
					results = append(results, checkResult{
						Package:    pkg,
						Registry:   "npm",
						HTTPStatus: resp.StatusCode,
						State:      "error",
						Detail:     fmt.Sprintf("Unexpected registry status %d.", resp.StatusCode),
					})
				}
			}

			if unclaimed > 0 && runInfo.ExplorationID > 0 {
				var names []string
				for _, r := range results {
					if r.State == "unclaimed_404" {
						names = append(names, r.Package)
					}
				}
				dedup := "jsdepconf|" + strings.Join(names, ",")
				var existing int
				if err := s.m.PG().QueryRowContext(ctx, `SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, runInfo.ExplorationID, dedup).Scan(&existing); err != nil {
					log.Printf("[js-depconf] dedup count exp %d failed: %v", runInfo.ExplorationID, err)
				}
				if existing == 0 {
					_, _ = s.m.PG().Exploration(runInfo.ExplorationID).AddNode("hint", map[string]any{
						"text":      fmt.Sprintf("Passive npm registry check found %d unclaimed internal-looking package name(s) (HTTP 404 on registry.npmjs.org): %s", unclaimed, strings.Join(names, ", ")),
						"dedup_key": dedup,
					}, 0, "active", "discovery", nil)
				}
			}

			return jsonResult(map[string]any{
				"task_id":   runInfo.TaskID,
				"checked":   len(results),
				"unclaimed": unclaimed,
				"results":   results,
			})
		})
}

func (s *Server) taskJSFileByID(taskID, fileID int64) (pgdb.JSFile, bool) {
	files, err := s.m.PG().JavaScript().Files(&taskID)
	if err != nil {
		return pgdb.JSFile{}, false
	}
	for _, f := range files {
		if f.ID == fileID {
			return f, true
		}
	}
	return pgdb.JSFile{}, false
}
