package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
	"unicode/utf8"
)

func clipCoverageRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 3 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:maxRunes-3])) + "..."
}

// recordCoverage writes one coverage-ledger entry (db/coverage_ledger.go). It is
// built with writeExpTool on purpose: that marks it exploration-only, so the
// taskless server-level registry (buildDomainReg) does not offer it to agents that
// have no task — a call there could only fail with "requires a task context"
// (observed once in live traffic before this was wired).
func (t *ToolSet) recordCoverage() actool.CoreTool {
	return t.writeExpTool("record_coverage",
		"Record what you examined on a surface for one risk class (use the goal's vulnclass as risk_area when it applies), including negative results, so an absent finding is never read as a clean target. "+
			"outcome=no_issue_found needs evidence; ruled_out/not_applicable need reason. keep surface short (host + path, under 500 chars). "+
			"Declaring a route space exhausted requires a complete discovery_artifact with all 5 checks (wordlist_run entries_tested>=50 backed by traffic_ids or tool_output_refs from the run, nested_paths, parameters_tested, method_matrix, static_docs_js_reviewed); a shallow 404 on root nouns is not exhaustive.",
		obj(map[string]any{
			"surface":   str("what was examined: a URL, endpoint, parameter, host or feature (short: host + path)"),
			"risk_area": str("risk class, e.g. sqli, xss, idor"),
			"outcome":   map[string]any{"type": "string", "enum": []string{db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp}, "description": "result for this surface and risk class"},
			"evidence":  str("required for no_issue_found: a fact id, intent id or traffic id that shows the test"),
			"reason":    str("required for ruled_out and not_applicable: why"),
			"discovery_artifact": map[string]any{
				"type":        "object",
				"description": "required when declaring a route space exhausted. Put ALL fields inside this object; the nested wordlist_run object is mandatory: {wordlist_run:{wordlist:string, entries_tested:integer>=50, discovered:[paths] (or a count), traffic_ids:[real exchange IDs proving the run], tool_output_refs:[ids of tool outputs behind the count]}, nested_paths:[...], parameters_tested:[...], method_matrix:[...], static_docs_js_reviewed:[...]}",
				"properties": map[string]any{
					"wordlist_run": map[string]any{
						"type":        "object",
						"description": "The wordlist/fuzz run that backs this exhaustion claim. entries_tested and wordlist are required here (not at artifact top level).",
						"properties": map[string]any{
							"wordlist":         str("non-empty wordlist name/path"),
							"entries_tested":   map[string]any{"type": "integer", "minimum": 50, "description": "entries tested (>= 50)"},
							"discovered":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "paths discovered by the run (an integer count is tolerated)"},
							"traffic_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "real traffic/exchange IDs proving the run"},
							"tool_output_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "IDs of tool outputs behind the count"},
						},
						"required": []string{"wordlist", "entries_tested"},
					},
					"nested_paths":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"parameters_tested":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"method_matrix":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"static_docs_js_reviewed": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
				"required": []string{"wordlist_run", "nested_paths", "parameters_tested", "method_matrix", "static_docs_js_reviewed"},
			},
		}, "surface", "risk_area", "outcome"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("record_coverage is disabled: the coverage feature is off for this task"), nil
			}
			// Derive the task context from the bound exploration store when the caller
			// did not set it explicitly: the planner's ToolSet is built per run and a
			// nil taskID turned every call into "requires a task context".
			if t.taskID <= 0 {
				if id, terr := t.ts.TaskID(); terr == nil && id > 0 {
					t.taskID = id
				}
			}
			if t.as == nil && t.ts != nil && t.ts.DB() != nil {
				t.as = t.ts.DB().Assets()
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("record_coverage requires a task context"), nil
			}
			var raw struct {
				db.CoverageEntry
				DiscoveryArtifact *DiscoveryArtifact `json:"discovery_artifact"`
			}
			if err := json.Unmarshal(in, &raw); err != nil {
				return actool.Errorf("record_coverage invalid arguments: " + err.Error() + "; discovery_artifact must contain wordlist_run (with wordlist, entries_tested, evidence refs) plus nested_paths, parameters_tested, method_matrix, static_docs_js_reviewed"), nil
			}
			e := raw.CoverageEntry
			e.Outcome = strings.ToLower(strings.TrimSpace(e.Outcome))
			e.Reason = clipCoverageRunes(e.Reason, 500)
			e.Evidence = clipCoverageRunes(e.Evidence, 500)
			e.Worker, e.IntentID = t.worker, t.ownerNode
			exhaustClaim := isRouteDiscoveryRiskArea(e.RiskArea) && (e.Outcome == db.OutcomeNoIssueFound || e.Outcome == db.OutcomeRuledOut)
			if raw.DiscoveryArtifact != nil || exhaustClaim {
				if raw.DiscoveryArtifact == nil {
					return actool.Errorf(missingDiscoveryCoverageErrorForClaim(t.ts, e.Surface).Error()), nil
				}
				if missing := raw.DiscoveryArtifact.MissingChecks(); len(missing) > 0 {
					return actool.Errorf("discovery_artifact incomplete; missing: " + strings.Join(missing, "; ")), nil
				}
				// Cited traffic IDs must exist when a verifier is wired: a
				// self-attested run cannot cite invented exchanges (AG-6).
				if t.exchangeVerifier != nil {
					for _, ref := range nonEmptyTrimmed(raw.DiscoveryArtifact.WordlistRun.TrafficIDs) {
						if !t.exchangeVerifier(ctx, ref) {
							return actool.Errorf(fmt.Sprintf("discovery_artifact traffic_id %q does not exist; cite real traffic/exchange IDs from the wordlist run or tool_output_refs instead", ref)), nil
						}
					}
				}
				if strings.TrimSpace(e.Evidence) == "" {
					e.Evidence = raw.DiscoveryArtifact.CompactSummary()
				}
				if _, ferr := recordDiscoveryCoverageFact(t.ts, t.ownerNode, e.Surface, *raw.DiscoveryArtifact); ferr != nil {
					return actool.Errorf(ferr.Error()), nil
				}
			}
			if err := t.as.RecordCoverage(t.taskID, e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			gaps := db.BuildCoverageLedger([]db.CoverageEntry{e}, nil, db.CoverageCompleteness{}).Gaps
			if len(gaps) > 0 {
				return actool.Text("recorded, but counted as a gap: " + gaps[0].Kind), nil
			}
			return actool.Text("recorded"), nil
		})
}

// markClassesInapplicable retires several canonical coverage classes that cannot
// apply to this target in one call (outcome=not_applicable per class). One call
// keeps coverage_matrix.pending as real work: coverage-first counts every
// pending class, so leaving impossible target-scope classes (dns-takeover for a
// single host, cloud-storage with no cloud refs, cswsh with no WebSocket
// endpoint, auth-aware-infra with no admin surface) pending kept steering the
// planner onto them instead of real pending work.
func (t *ToolSet) markClassesInapplicable() actool.CoreTool {
	return t.writeExpTool("mark_classes_inapplicable",
		"Retire canonical coverage classes that cannot apply to this target in ONE call: records outcome=not_applicable for each class (surface = class label, reason = your justification). Use it right after the opening scope triage for target-scope classes that do not exist here (e.g. dns-takeover on a single-host web target, cloud-storage with no cloud references, cswsh with no WebSocket endpoint, auth-aware-infra with no admin/debug surface). Only classes you can justify as inapplicable — never for classes you merely did not test. coverage_matrix.pending then lists real work only.",
		obj(map[string]any{
			"classes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "canonical coverage class keys or labels to mark not_applicable, e.g. [\"dns-takeover\",\"cloud-storage\",\"cswsh\",\"auth-aware-infra\"]"},
			"reason":  str("why these classes cannot apply to this target (shared by every class in the call)"),
			"surface": str("optional surface label; default = \"class: <label>\""),
		}, "classes", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("coverage is disabled: the coverage feature is off for this task"), nil
			}
			if t.taskID <= 0 && t.ts != nil {
				if id, terr := t.ts.TaskID(); terr == nil && id > 0 {
					t.taskID = id
				}
			}
			if t.as == nil && t.ts != nil && t.ts.DB() != nil {
				t.as = t.ts.DB().Assets()
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("mark_classes_inapplicable requires a task context"), nil
			}
			var a struct {
				Classes []string `json:"classes"`
				Reason  string   `json:"reason"`
				Surface string   `json:"surface"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			reason := strings.TrimSpace(a.Reason)
			if len(a.Classes) == 0 || reason == "" {
				return actool.Errorf("classes (non-empty) and reason are required"), nil
			}
			var done, unknown, failed []string
			seen := map[string]bool{}
			for _, raw := range a.Classes {
				raw = strings.TrimSpace(raw)
				if raw == "" {
					continue
				}
				key, ok := db.CanonicalCoverageClass(raw)
				if !ok {
					unknown = append(unknown, raw)
					continue
				}
				if seen[key] {
					continue
				}
				seen[key] = true
				label := key
				for _, c := range db.CanonicalCoverageClasses {
					if c.Key == key {
						label = c.Label
						break
					}
				}
				surface := strings.TrimSpace(a.Surface)
				if surface == "" {
					surface = "class: " + label
				}
				if err := t.as.RecordCoverage(t.taskID, db.CoverageEntry{
					Surface: surface, RiskArea: key, Outcome: db.OutcomeNotApplicable,
					Reason: reason, Worker: t.worker, IntentID: t.ownerNode,
				}); err != nil {
					failed = append(failed, key+": "+err.Error())
					continue
				}
				done = append(done, key)
			}
			msg := fmt.Sprintf("marked %d class(es) not_applicable: %s", len(done), strings.Join(done, ", "))
			if len(unknown) > 0 {
				msg += " | unknown classes ignored: " + strings.Join(unknown, ", ")
			}
			if len(failed) > 0 {
				msg += " | failed: " + strings.Join(failed, "; ")
			}
			if len(done) == 0 {
				return actool.Errorf(msg), nil
			}
			return actool.Text(msg), nil
		})
}

// coverageLedgerBlock is the planner's compact ledger line: counters plus the top
// gaps, absent when the feature is off or nothing was recorded yet.
func (t *ToolSet) coverageLedgerBlock() string {
	if t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return ""
	}
	if n, err := t.as.CoverageEntryCount(t.taskID); err != nil || n == 0 {
		return ""
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil || l == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("coverage_ledger: entries=" + itoa(len(l.Entries)))
	if len(l.Unexamined) > 0 {
		b.WriteString(" unexamined=" + strings.Join(l.Unexamined, ","))
	}
	const topGaps = 3
	for i, g := range l.Gaps {
		if i >= topGaps {
			break
		}
		b.WriteString("\n- " + g.String())
	}
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// coverageMatrixForTask builds the canonical class matrix from this task's
// coverage ledger. Nil when the coverage feature is off or the store is absent.
func (t *ToolSet) coverageMatrixForTask() *db.CoverageMatrix {
	if t == nil || t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return nil
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil || l == nil {
		return nil
	}
	if t.ts == nil || t.ts.DB() == nil {
		return nil
	}
	m := db.BuildCoverageMatrix(l.Entries)
	routes, inputs, examined, err := t.ts.DB().ListTaskCanonicalSurfaceAll(context.Background(), t.taskID)
	if err == nil {
		m.ApplyEligibleCells(eligibleCoverageCells(routes, inputs))
	}
	var totalRoutes int
	countErr := t.ts.DB().QueryRowContext(context.Background(), `SELECT count(*) FROM canonical_routes WHERE task_id=$1`, t.taskID).Scan(&totalRoutes)
	if err != nil {
		countErr = err
	}
	m.ApplyCanonicalSurfaceCompleteness(totalRoutes, examined, countErr)
	discoveryComplete := false
	for _, e := range l.Entries {
		if isRouteDiscoveryRiskArea(e.RiskArea) && (e.Outcome == db.OutcomeNoIssueFound || e.Outcome == db.OutcomeRuledOut) && strings.TrimSpace(e.Evidence) != "" {
			discoveryComplete = true
			break
		}
	}
	m.ApplyDiscoveryCompleteness(discoveryComplete)
	return m
}

// coverageMatrixTool reads the canonical risk-class coverage matrix.
func (t *ToolSet) coverageMatrixTool() actool.CoreTool {
	return t.readExpTool("coverage_matrix",
		"Read the compact canonical coverage matrix for this task: pending / follow_up / covered class counts and keys, recorded surface-cell counts (cells_total, cells_covered, cells_follow_up, cells_claimed), and the top pending canonical cells. "+
			"Work the pending classes across eligible surfaces first and record each verdict with record_coverage (no_issue_found needs evidence; ruled_out / not_applicable need a reason; a dead verdict with controlled evidence counts as coverage). "+
			"For a class that cannot apply to this target, record not_applicable on the target surface with the reason. Coverage first: finish the matrix before the chain/escalation pass. Pass include_details=true only when you need the full class rows and surface cells.",
		obj(map[string]any{
			"include_details": map[string]any{"type": "boolean", "description": "include the full class rows and recorded surface cells (default false: compact summary)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("the coverage feature is off for this task"), nil
			}
			var a struct {
				IncludeDetails bool `json:"include_details"`
			}
			_ = json.Unmarshal(in, &a)
			m := t.coverageMatrixForTask()
			if m == nil {
				return actool.Errorf("no coverage ledger is available for this task"), nil
			}
			out := map[string]any{
				"classes_total":               len(m.Classes),
				"covered":                     len(m.Covered),
				"pending":                     m.Pending,
				"follow_up":                   m.FollowUp,
				"unmapped_risk_areas":         m.Unmapped,
				"cells_total":                 m.CellsTotal,
				"cells_covered":               m.CellsCovered,
				"cells_follow_up":             m.CellsFollowUp,
				"cells_claimed":               m.CellsClaimed,
				"eligible_total":              m.EligibleTotal,
				"eligible_covered":            m.EligibleCovered,
				"eligible_pending":            m.EligiblePending,
				"discovery_complete":          m.DiscoveryComplete,
				"unknown_surface_pending":     m.UnknownSurfacePending,
				"canonical_routes_total":      m.CanonicalRoutesTotal,
				"canonical_routes_returned":   m.CanonicalRoutesReturned,
				"canonical_surface_truncated": m.CanonicalSurfaceTruncated,
				"note":                        "Compact summary. pending_cells are ranked untested canonical cells; pass include_details=true or use coverage_audit for full class rows and recorded surface cells.",
			}
			if items, _, _, _, err := t.coverageWorklistItems(ctx, 5); err == nil {
				out["pending_cells"] = items
			}
			if a.IncludeDetails {
				out["classes"] = m.Classes
				out["cells"] = m.Cells
				out["eligible_pending_cells"] = m.EligiblePendingCells
			}
			raw, _ := json.Marshal(out)
			return actool.Text(string(raw)), nil
		})
}

// coverageAuditTool is the closeout read: the matrix plus ledger gaps and the
// run's completeness state, so the planner can write down what was not reached.
func (t *ToolSet) coverageAuditTool() actool.CoreTool {
	return t.readExpTool("coverage_audit",
		"Closeout audit of the sweep: the canonical class matrix (pending / follow_up / covered), ledger gaps (needs_follow_up, missing evidence, missing reason, unexamined goal classes), findings by class and the run's completeness state. "+
			"Call it before wrapping up: record what was not reached as needs_follow_up entries and write the audit as a fact so the next run does not re-test covered ground or mistake unexamined classes for clean ones.",
		obj(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("the coverage feature is off for this task"), nil
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("no coverage ledger is available for this task"), nil
			}
			l, err := t.as.CoverageLedger(t.taskID)
			if err != nil {
				return actool.Errorf("reading the coverage ledger: " + err.Error()), nil
			}
			if l == nil {
				return actool.Errorf("no coverage ledger is available for this task"), nil
			}
			m := t.coverageMatrixForTask()
			if m == nil {
				return actool.Errorf("no coverage matrix is available for this task"), nil
			}
			gaps := make([]string, 0, len(l.Gaps))
			for _, g := range l.Gaps {
				gaps = append(gaps, g.String())
			}
			out := map[string]any{
				"classes_total":               len(m.Classes),
				"covered":                     len(m.Covered),
				"pending":                     m.Pending,
				"follow_up":                   m.FollowUp,
				"unmapped_risk_areas":         m.Unmapped,
				"cells_total":                 m.CellsTotal,
				"cells_covered":               m.CellsCovered,
				"cells_follow_up":             m.CellsFollowUp,
				"cells_claimed":               m.CellsClaimed,
				"eligible_total":              m.EligibleTotal,
				"eligible_covered":            m.EligibleCovered,
				"eligible_pending":            m.EligiblePending,
				"discovery_complete":          m.DiscoveryComplete,
				"unknown_surface_pending":     m.UnknownSurfacePending,
				"canonical_routes_total":      m.CanonicalRoutesTotal,
				"canonical_routes_returned":   m.CanonicalRoutesReturned,
				"canonical_surface_truncated": m.CanonicalSurfaceTruncated,
				"ledger_gaps":                 gaps,
				"unexamined_goal_classes":     l.Unexamined,
				"findings_by_class":           l.FindingsByClass,
				"completeness":                l.Completeness,
				"entries":                     len(l.Entries),
				"note":                        "Closeout: pending classes and claimed cells were not verified and are not clean. Record what was not reached as needs_follow_up, then write this audit as a fact before wrapping up.",
			}
			claimed := make([]db.CoverageCellStatus, 0, 10)
			for _, c := range m.Cells {
				if c.Status == "claimed" || c.Status == "follow_up" {
					claimed = append(claimed, c)
					if len(claimed) == 10 {
						break
					}
				}
			}
			out["claimed_or_follow_up_cells"] = claimed
			pendingEligible := m.EligiblePendingCells
			if len(pendingEligible) > 10 {
				pendingEligible = pendingEligible[:10]
			}
			out["eligible_pending_cells"] = pendingEligible
			raw, _ := json.Marshal(out)
			return actool.Text(string(raw)), nil
		})
}
