package agent

import (
	"fmt"
	"sort"
	"strings"

	"obsidra/db"
)

// blindspotSignals is the deterministic Tier-0 audit result: rendered text
// for the planner, the fired trigger names, a compact evidence pack for the
// optional Tier-1 LLM synthesis, and the evidence IDs the pack cites (the
// LLM validator only accepts directives citing one of these).
type blindspotSignals struct {
	text     string
	triggers []string
	evidence string
	ids      map[int64]bool
}

func BuildPlannerBlindspotAudit(overview map[string]any, roundCount int) string {
	return computeBlindspot(overview, roundCount).text
}

// BuildPlannerBlindspotAuditEx is BuildPlannerBlindspotAudit plus the fired
// trigger names, so the planner can log the firing and gate Tier-1 LLM
// synthesis on real triggers (periodic-only fires stay deterministic-only).
func BuildPlannerBlindspotAuditEx(overview map[string]any, roundCount int) (string, []string) {
	s := computeBlindspot(overview, roundCount)
	return s.text, s.triggers
}

// BuildPlannerBlindspotAudit inspects graph_overview deterministically and emits
// a read-only metacognitive Blindspot & Divergence audit block whenever:
//   - class monoculture is detected (top 2 classes >= 65% of >= 8 intents while
//     target-matched classes remain untested), OR
//   - a zero-finding plateau occurs (>= 6 completed intents / facts with 0 findings), OR
//   - the triage pile is stuck (quarantined/needs-evidence findings, esp. high
//     severity), workers are stall-blocked, or one tool concentrates failures, OR
//   - every 8th planner round.
//
// Tier 0 is zero-LLM: forces the planner to audit unvalidated assumptions and
// diverge onto orthogonal surfaces/classes instead of repeating local probes.
// Tier 1 (blindspot_llm.go) may add evidence-cited directives on real triggers.
func computeBlindspot(overview map[string]any, roundCount int) blindspotSignals {
	if len(overview) == 0 {
		return blindspotSignals{}
	}

	findingsTotal := intFromAny(overview["findings_total"])
	factsTotal := intFromAny(overview["facts"])

	// Extract class_coverage stats.
	var totalDispatched int
	type clsCount struct {
		cls string
		n   int
	}
	var counts []clsCount
	var starved []string

	if cc, ok := overview["class_coverage"].(map[string]any); ok {
		if byCls, ok := cc["dispatched_by_class"].(map[string]int); ok {
			for k, v := range byCls {
				totalDispatched += v
				counts = append(counts, clsCount{cls: k, n: v})
			}
		} else if byClsAny, ok := cc["dispatched_by_class"].(map[string]any); ok {
			for k, v := range byClsAny {
				n := intFromAny(v)
				totalDispatched += n
				counts = append(counts, clsCount{cls: k, n: n})
			}
		}
		if recs, ok := cc["recommended_untested_classes"].([]map[string]string); ok {
			for _, r := range recs {
				if c := strings.TrimSpace(r["class"]); c != "" {
					starved = append(starved, c)
				}
			}
		} else if recsAny, ok := cc["recommended_untested_classes"].([]any); ok {
			for _, raw := range recsAny {
				if m, ok := raw.(map[string]any); ok {
					if c, _ := m["class"].(string); strings.TrimSpace(c) != "" {
						starved = append(starved, strings.TrimSpace(c))
					}
				}
			}
		}
	}

	sort.Slice(counts, func(i, j int) bool {
		if counts[i].n != counts[j].n {
			return counts[i].n > counts[j].n
		}
		return counts[i].cls < counts[j].cls
	})

	monoculture := false
	top2Ratio := 0
	var topLabels []string
	if totalDispatched >= 8 && len(counts) > 0 {
		topSum := counts[0].n
		topLabels = append(topLabels, fmt.Sprintf("%s(%d)", counts[0].cls, counts[0].n))
		if len(counts) > 1 {
			topSum += counts[1].n
			topLabels = append(topLabels, fmt.Sprintf("%s(%d)", counts[1].cls, counts[1].n))
		}
		top2Ratio = (topSum * 100) / totalDispatched
		if top2Ratio >= 65 && len(starved) > 0 {
			monoculture = true
		}
	}

	plateau := findingsTotal == 0 && (totalDispatched >= 6 || factsTotal >= 6)
	periodic := roundCount > 0 && roundCount%8 == 0

	// Wide-scope portfolio diagnostics: catch flagship fixation, brochureware/trap
	// burn, and missing scout-funnel usage before budget drains away.
	hostFixation := false
	trapBurn := false
	scoutUnderuse := false
	topSpendHost := ""
	topSpendShare := 0
	totalHostSpend := 0
	trapSpend := 0
	unprobedHosts := 0
	scoutDispatched := 0
	var scoutSuggestions []string
	var saturatedNames []string

	if wsp, ok := overview["wide_scope_portfolio"].(map[string]any); ok {
		topSpendHost = strings.TrimSpace(fmt.Sprint(wsp["top_host_by_spend"]))
		if topSpendHost == "<nil>" {
			topSpendHost = ""
		}
		topSpendShare = intFromAny(wsp["top_host_spend_share_pct"])
		totalHostSpend = intFromAny(wsp["total_host_intents_spent"])
		trapSpend = intFromAny(wsp["trap_intents_spent"])
		unprobedHosts = intFromAny(wsp["unprobed_hosts"])
		scoutDispatched = intFromAny(wsp["scout_intents_dispatched"])

		if topSpendShare >= 45 && totalHostSpend >= 10 && unprobedHosts >= 3 {
			hostFixation = true
		}
		if trapSpend >= 3 && (unprobedHosts >= 2 || totalHostSpend >= 6) {
			trapBurn = true
		}
		if unprobedHosts >= 5 && scoutDispatched == 0 && totalDispatched >= 4 {
			scoutUnderuse = true
		}
		if rawCands, ok := wsp["unprobed_scout_candidates"]; ok {
			scoutSuggestions = extractAuthoritiesFromAny(rawCands, 5)
		}
		if rawSat, ok := wsp["saturated_hosts"]; ok {
			saturatedNames = extractAuthoritiesFromAny(rawSat, 4)
		}
	}

	// Triage-pile and worker-failure diagnostics (finding_health /
	// activity_health overview blocks): the promotion gate keeps confirmed
	// findings clean, but quarantined/needs-evidence findings otherwise rot
	// unaggregated, and stall-blocked workers / concentrated tool failures
	// were invisible to planning. Thresholds are per-exploration counts.
	fh, hasFH := parseFindingHealth(overview["finding_health"])
	unresolved := fh.Counts[db.FindingQuarantined] + fh.Counts[db.FindingNeedsEvidence]
	quarantinePile := hasFH && (unresolved >= 5 || len(fh.StuckHigh) >= 2)
	stallBlocks, topTools, stallByWorker := parseActivityHealth(overview["activity_health"])
	stallStorm := stallBlocks >= 10
	toolFailure := len(topTools) > 0 && topTools[0].Errors >= 25

	if !monoculture && !plateau && !periodic && !hostFixation && !trapBurn && !scoutUnderuse && !quarantinePile && !stallStorm && !toolFailure {
		return blindspotSignals{}
	}
	var triggers []string
	if monoculture {
		triggers = append(triggers, "monoculture")
	}
	if plateau {
		triggers = append(triggers, "plateau")
	}
	if hostFixation {
		triggers = append(triggers, "host_fixation")
	}
	if trapBurn {
		triggers = append(triggers, "trap_burn")
	}
	if scoutUnderuse {
		triggers = append(triggers, "scout_underuse")
	}
	if quarantinePile {
		triggers = append(triggers, "quarantine_pile")
	}
	if stallStorm {
		triggers = append(triggers, "stall_storm")
	}
	if toolFailure {
		triggers = append(triggers, "tool_failure")
	}
	if periodic {
		triggers = append(triggers, "periodic")
	}

	// Collect blocked hypotheses (candidates for reopening when blockers clear).
	var blockedHyps []string
	var blockedIDs []int64
	if ch, ok := overview["closed_hypotheses"].([]map[string]any); ok {
		for _, h := range ch {
			if fmt.Sprint(h["state"]) == "blocked" {
				blockedHyps = append(blockedHyps, fmt.Sprintf("#%v (%v: %s)", h["id"], h["vuln_class"], clipChainStr(fmt.Sprint(h["close_reason"]), 90)))
				blockedIDs = append(blockedIDs, int64(intFromAny(h["id"])))
			}
		}
	}

	// Collect sites without endpoints (unprofiled hosts needing a 4m scout).
	var unprofiled []string
	switch v := overview["sites_without_endpoints"].(type) {
	case []string:
		unprofiled = append(unprofiled, v...)
	case []any:
		for _, s := range v {
			if str := strings.TrimSpace(fmt.Sprint(s)); str != "" {
				unprofiled = append(unprofiled, str)
			}
		}
	}

	var b strings.Builder
	b.WriteString("\n\n### Blindspot & Divergence Audit (pause and check assumptions before calling add_intent)\n")
	if monoculture {
		b.WriteString(fmt.Sprintf("- **Class monoculture detected**: %s account for %d%% of %d dispatched intents. Starved target-matched classes: %s.\n",
			strings.Join(topLabels, " + "), top2Ratio, totalDispatched, strings.Join(starved, ", ")))
	}
	if plateau {
		b.WriteString(fmt.Sprintf("- **Zero-finding plateau**: %d findings after %d dispatched intents / %d facts. Stop repeating incremental variations of the same probe.\n",
			findingsTotal, totalDispatched, factsTotal))
	}
	if hostFixation {
		b.WriteString(fmt.Sprintf("- **Wide-scope host fixation**: %s consumed %d%% of host spend (%d total) while %d in-scope hosts remain unprobed. Park saturated hosts and rotate to high-EV non-prod/API/acquired-root targets.\n",
			topSpendHost, topSpendShare, totalHostSpend, unprobedHosts))
	}
	if trapBurn {
		b.WriteString(fmt.Sprintf("- **Low-EV trap burn**: %d intents spent on brochureware/careers/telemetry hosts (`low_ev_traps`). Stop testing marketing/SaaS traps and reallocate to `commit_targets` or `unprobed_scout_candidates`.\n", trapSpend))
	}
	if scoutUnderuse {
		extra := ""
		if len(scoutSuggestions) > 0 {
			extra = " Top unprobed candidates: " + strings.Join(scoutSuggestions, ", ") + "."
		}
		b.WriteString(fmt.Sprintf("- **Scout funnel unused**: %d unprobed hosts remain with 0 `tier=\"scout\"` intents dispatched. Run `wide_scope_triage` or dispatch cheap 4-minute `tier=\"scout\"` intents before spending heavy `standard` workers.%s\n", unprobedHosts, extra))
	}
	if quarantinePile {
		var stuck []string
		for _, sf := range fh.StuckHigh {
			stuck = append(stuck, fmt.Sprintf("finding #%d (node #%d, %s, %s, %dd old)", sf.FindingID, sf.NodeID, sf.Severity, sf.Status, sf.AgeDays))
		}
		b.WriteString(fmt.Sprintf("- **Triage pile stuck**: %d unresolved findings (%d quarantined, %d needs-evidence%s). High/critical parked: %s. Revive stuck highs with a deepen intent (new evidence or account) or record why each stays parked — quarantined findings otherwise never resurface.\n",
			unresolved, fh.Counts[db.FindingQuarantined], fh.Counts[db.FindingNeedsEvidence], oldestSuffix(fh.OldestUnresolvedDays), strings.Join(stuck, "; ")))
	}
	if stallStorm {
		byWorker := ""
		if len(stallByWorker) > 0 {
			var parts []string
			for _, ws := range stallByWorker {
				parts = append(parts, fmt.Sprintf("%s=%d", ws.Worker, ws.Count))
			}
			byWorker = " By worker: " + strings.Join(parts, ", ") + "."
		}
		b.WriteString(fmt.Sprintf("- **Worker stall blocks (%d)**: workers executed many probes without persisting a fact/capability/hypothesis and were hook-blocked.%s Direct workers on affected routes to bank observations with record_fact first, then probe — repeated probing without banking is burned turns, not coverage.\n", stallBlocks, byWorker))
	}
	if toolFailure {
		t := topTools[0]
		b.WriteString(fmt.Sprintf("- **Tool failure concentration**: %s failed %d times in this exploration (latest activity #%d: %s). Fix the route/tool (or steer workers around it) before dispatching more work that depends on it.\n",
			t.Tool, t.Errors, t.SampleID, clipChainStr(t.Sample, 140)))
	}
	if len(saturatedNames) > 0 {
		b.WriteString("- **Saturated hosts (do NOT add more intents without a brand-new credential/foothold)**: " + strings.Join(saturatedNames, ", ") + ".\n")
	}
	if len(blockedHyps) > 0 {
		if len(blockedHyps) > 4 {
			blockedHyps = blockedHyps[:4]
		}
		b.WriteString("- **Blocked hypotheses (parked on operational blockers, NOT disproven)**: " + strings.Join(blockedHyps, "; ") + ". If newer intel/creds/WAF bypasses clear a blocker, reopen with new_evidence + reopen_reason.\n")
	}
	if len(unprofiled) > 0 {
		if len(unprofiled) > 5 {
			unprofiled = unprofiled[:5]
		}
		b.WriteString("- **Unprofiled hosts without endpoints**: " + strings.Join(unprofiled, ", ") + ". Dispatch cheap 4-minute `tier=\"scout\"` intents before committing deep workers.\n")
	}
	b.WriteString("- **Accountability**: act on at least one directive above this round (dispatch), or record_fact with summary \"blindspot-waiver: <reason>\" stating why divergence does not apply. A waiver repeated without new evidence is itself a blindspot — change approach (alt_vendor second opinion, different class/host, or revive a stuck finding).\n")
	b.WriteString("- **Required divergence check**: Question 3 assumptions before dispatching: (1) did a 403/404 come from edge/CDN normalization rather than backend auth? (2) did you test alternate HTTP verbs/content-types (PUT/PATCH/JSON/GraphQL/multipart) and cross-tenant/multi-role state transitions? (3) for any single doubtful negative on a high-value route, dispatch one `tier=\"alt_vendor\"` second-opinion intent instead of repeating the same phrasing.\n")

	sig := blindspotSignals{text: b.String(), triggers: triggers, ids: map[int64]bool{}}
	for _, id := range blockedIDs {
		if id > 0 {
			sig.ids[id] = true
		}
	}
	for _, sf := range fh.StuckHigh {
		if sf.FindingID > 0 {
			sig.ids[sf.FindingID] = true
		}
		if sf.NodeID > 0 {
			sig.ids[sf.NodeID] = true
		}
	}
	for _, t := range topTools {
		if t.SampleID > 0 {
			sig.ids[t.SampleID] = true
		}
	}
	sig.evidence = blindspotEvidencePack(sig, overview, fh, stallBlocks, stallByWorker, topTools, topLabels, starved, totalDispatched, saturatedNames, unprobedHosts, blockedHyps, unprofiled)
	return sig
}

func oldestSuffix(days int) string {
	if days <= 0 {
		return ""
	}
	return fmt.Sprintf(", oldest %dd", days)
}

// blindspotEvidencePack renders the compact, citation-ready fact set handed
// to Tier-1 LLM synthesis. Every numeric ID in it is registered in sig.ids
// except blocked-hypothesis/activity IDs already added by the caller paths.
func blindspotEvidencePack(sig blindspotSignals, overview map[string]any, fh db.FindingHealth, stallBlocks int, stallByWorker []db.WorkerStall, topTools []db.ToolErrorCount, topLabels, starved []string, totalDispatched int, saturatedNames []string, unprobedHosts int, blockedHyps, unprofiled []string) string {
	var b strings.Builder
	b.WriteString("triggers: " + strings.Join(sig.triggers, ",") + "\n")
	if len(topLabels) > 0 {
		b.WriteString(fmt.Sprintf("top_classes: %s of %d dispatched intents\n", strings.Join(topLabels, " + "), totalDispatched))
	}
	if len(starved) > 0 {
		b.WriteString("starved_classes: " + strings.Join(starved, ", ") + "\n")
	}
	if len(saturatedNames) > 0 {
		b.WriteString("saturated_hosts: " + strings.Join(saturatedNames, ", ") + "\n")
	}
	if unprobedHosts > 0 {
		b.WriteString(fmt.Sprintf("unprobed_hosts: %d\n", unprobedHosts))
	}
	if len(blockedHyps) > 0 {
		b.WriteString("blocked_hypotheses: " + strings.Join(blockedHyps, "; ") + "\n")
	}
	if len(unprofiled) > 0 {
		if len(unprofiled) > 5 {
			unprofiled = unprofiled[:5]
		}
		b.WriteString("unprofiled_hosts: " + strings.Join(unprofiled, ", ") + "\n")
	}
	if len(fh.Counts) > 0 {
		b.WriteString(fmt.Sprintf("finding_counts: quarantined=%d needs_evidence=%d confirmed=%d duplicate=%d oldest_unresolved_days=%d\n",
			fh.Counts[db.FindingQuarantined], fh.Counts[db.FindingNeedsEvidence], fh.Counts[db.FindingConfirmed], fh.Counts[db.FindingDuplicate], fh.OldestUnresolvedDays))
	}
	for _, sf := range fh.StuckHigh {
		b.WriteString(fmt.Sprintf("stuck_finding #%d node #%d %s %s age=%dd\n", sf.FindingID, sf.NodeID, sf.Severity, sf.Status, sf.AgeDays))
	}
	if stallBlocks > 0 {
		b.WriteString(fmt.Sprintf("stall_blocks: %d\n", stallBlocks))
	}
	for _, ws := range stallByWorker {
		b.WriteString(fmt.Sprintf("stall_by_worker: %s=%d\n", ws.Worker, ws.Count))
	}
	for _, t := range topTools {
		b.WriteString(fmt.Sprintf("tool_errors: %s=%d latest_activity #%d\n", t.Tool, t.Errors, t.SampleID))
	}
	return b.String()
}

// parseFindingHealth accepts the in-process db.FindingHealth value placed by
// graphOverviewData, plus the plain map shape used in tests.
func parseFindingHealth(v any) (db.FindingHealth, bool) {
	switch fh := v.(type) {
	case db.FindingHealth:
		return fh, true
	case *db.FindingHealth:
		if fh != nil {
			return *fh, true
		}
	case map[string]any:
		out := db.FindingHealth{Counts: map[string]int{}}
		switch c := fh["counts"].(type) {
		case map[string]int:
			out.Counts = c
		case map[string]any:
			for k, cv := range c {
				out.Counts[k] = intFromAny(cv)
			}
		}
		out.OldestUnresolvedDays = intFromAny(fh["oldest_unresolved_days"])
		switch stuck := fh["stuck_high"].(type) {
		case []db.StuckFinding:
			out.StuckHigh = stuck
		case []any:
			for _, raw := range stuck {
				if m, ok := raw.(map[string]any); ok {
					out.StuckHigh = append(out.StuckHigh, db.StuckFinding{
						FindingID: int64(intFromAny(m["finding_id"])),
						NodeID:    int64(intFromAny(m["node_id"])),
						Status:    fmt.Sprint(m["status"]),
						Severity:  fmt.Sprint(m["severity"]),
						AgeDays:   intFromAny(m["age_days"]),
					})
				}
			}
		}
		return out, true
	}
	return db.FindingHealth{}, false
}

// parseActivityHealth extracts stall_blocks, the per-worker stall breakdown
// and top tool errors from the activity_health overview block (in-process Go
// values or test map shapes).
func parseActivityHealth(v any) (int, []db.ToolErrorCount, []db.WorkerStall) {
	m, ok := v.(map[string]any)
	if !ok {
		return 0, nil, nil
	}
	stall := intFromAny(m["stall_blocks"])
	var byWorker []db.WorkerStall
	switch list := m["stall_by_worker"].(type) {
	case []db.WorkerStall:
		byWorker = list
	case []any:
		for _, raw := range list {
			if mm, ok := raw.(map[string]any); ok {
				ws := db.WorkerStall{Worker: fmt.Sprint(mm["worker"]), Count: intFromAny(mm["count"])}
				if ws.Worker == "" || ws.Worker == "<nil>" {
					ws.Worker = "(unknown)"
				}
				byWorker = append(byWorker, ws)
			}
		}
	}
	var tools []db.ToolErrorCount
	switch list := m["top_tool_errors"].(type) {
	case []db.ToolErrorCount:
		tools = list
	case []any:
		for _, raw := range list {
			if mm, ok := raw.(map[string]any); ok {
				tools = append(tools, db.ToolErrorCount{
					Tool:     fmt.Sprint(mm["tool"]),
					Errors:   intFromAny(mm["errors"]),
					Sample:   fmt.Sprint(mm["sample"]),
					SampleID: int64(intFromAny(mm["sample_id"])),
				})
			}
		}
	}
	return stall, tools, byWorker
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}

func extractAuthoritiesFromAny(raw any, limit int) []string {
	var out []string
	switch list := raw.(type) {
	case []db.WildcardHostScore:
		for _, item := range list {
			if auth := strings.TrimSpace(item.Authority); auth != "" {
				out = append(out, auth)
				if len(out) >= limit {
					break
				}
			}
		}
	case []map[string]any:
		for _, item := range list {
			if auth, _ := item["authority"].(string); strings.TrimSpace(auth) != "" {
				out = append(out, strings.TrimSpace(auth))
				if len(out) >= limit {
					break
				}
			}
		}
	case []any:
		for _, elem := range list {
			if m, ok := elem.(map[string]any); ok {
				if auth, _ := m["authority"].(string); strings.TrimSpace(auth) != "" {
					out = append(out, strings.TrimSpace(auth))
					if len(out) >= limit {
						break
					}
				}
			}
		}
	}
	return out
}
