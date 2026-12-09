package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"obsidra-sdk/transcript"
	pgdb "obsidra/db"
	"obsidra/llmrec"
)

// Tier-2 blindspot: the independent post-hunt "what did we miss?" review
// (skill: skills/what-did-imiss). A reviewer LLM — never the hunting agents —
// reads a compact evidence pack built from the task's own records (triage
// health, stall/tool-error digest, intent states + class histogram, findings
// window, scoped-vs-anchored assets) and returns a short report plus
// structured P1/P2 follow-ups. Actions are validated against the pack's
// evidence IDs, de-duped against open intents/hints, and written back as
// hint nodes the planner reads next round. The report is stored as a
// reviewer activity on the task. Deterministic blindspot (agent package)
// remains the mid-hunt layer; this is the end-of-hunt second opinion.

const missedReviewSystemPrompt = `You are an independent post-hunt reviewer for an authorized security-testing engagement. You did not run this hunt. Your only job: answer "what did we miss?"

Review the evidence pack (computed facts with numeric IDs). Identify:
- discovered assets/endpoints/parameters that were never investigated,
- vulnerability classes skipped or insufficiently tested for this target,
- incomplete investigations, tool failures, ignored evidence, premature conclusions,
- assumptions the hunt treated as settled that the evidence does not support.

Rules:
- Every claim must cite evidence IDs from the pack in the form #123. Never invent findings, hosts, counts, or IDs. Never exceed the authorized scope implied by the pack.
- Do not repeat work the pack shows was adequately completed. Do not emit generic vulnerability checklists.
- If nothing meaningful was missed, say so explicitly and return no actions.
- Prioritize by evidence × impact ÷ effort.

Output exactly:
1) A concise markdown report with sections: ## Missed Opportunities, ## Untested Areas, ## Suspicious Evidence, ## Recommended Actions (P1/P2/P3 lines), ## Final Verdict (coverage good|incomplete, meaningful gaps yes|no, follow-up count).
2) A final fenced code block tagged json containing exactly: {"verdict":"good|incomplete","actions":[{"priority":"P1","summary":"one concrete follow-up task","evidence_ids":[123]}]}
Include ONLY P1/P2 actions you would actually create as follow-up tasks, each with the evidence IDs that justify it. No other text after the JSON block.`

type missedAction struct {
	Priority    string  `json:"priority"`
	Summary     string  `json:"summary"`
	EvidenceIDs []int64 `json:"evidence_ids"`
	HintID      int64   `json:"hint_id,omitempty"`
}

type missedSkipped struct {
	Summary string `json:"summary"`
	Reason  string `json:"reason"`
}

type missedReviewPack struct {
	text     string
	ids      map[int64]bool
	existing []string // normalized summaries of open intents + hints, for dedupe
}

func missedClip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

func missedPayloadStr(n *pgdb.Node, keys ...string) string {
	var m map[string]any
	if json.Unmarshal(n.Payload, &m) != nil {
		return ""
	}
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// buildMissedReviewPack assembles the evidence pack for one task. Errors in
// individual sections degrade to an absent line rather than failing the
// review; only a missing store is fatal (handled by the caller).
func (s *Server) buildMissedReviewPack(t *Task, taskID int64) missedReviewPack {
	pack := missedReviewPack{ids: map[int64]bool{}}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("task #%s %q status=%s goal=%s\n", t.ID, missedClip(t.Name, 80), t.Status, missedClip(t.Goal, 200)))

	store := t.Store
	if fh, err := store.FindingHealthDigest(); err == nil && len(fh.Counts) > 0 {
		b.WriteString(fmt.Sprintf("finding_counts: quarantined=%d needs_evidence=%d confirmed=%d duplicate=%d fixed=%d pending=%d oldest_unresolved_days=%d\n",
			fh.Counts[pgdb.FindingQuarantined], fh.Counts[pgdb.FindingNeedsEvidence], fh.Counts[pgdb.FindingConfirmed],
			fh.Counts[pgdb.FindingDuplicate], fh.Counts[pgdb.FindingFixed], fh.Counts[pgdb.FindingPending], fh.OldestUnresolvedDays))
		for _, sf := range fh.StuckHigh {
			pack.ids[sf.FindingID] = true
			pack.ids[sf.NodeID] = true
			b.WriteString(fmt.Sprintf("stuck_finding #%d node #%d %s %s age=%dd\n", sf.FindingID, sf.NodeID, sf.Severity, sf.Status, sf.AgeDays))
		}
	}
	if stall, topTools, err := store.ActivityDigest(); err == nil {
		if stall > 0 {
			b.WriteString(fmt.Sprintf("stall_blocks: %d (workers probed without persisting facts until hook-blocked)\n", stall))
		}
		for _, tc := range topTools {
			pack.ids[tc.SampleID] = true
			b.WriteString(fmt.Sprintf("tool_errors: %s=%d latest_activity #%d sample=%s\n", tc.Tool, tc.Errors, tc.SampleID, missedClip(tc.Sample, 140)))
		}
	}

	intents, _ := store.ListByKind(pgdb.KindIntent, 400)
	states := map[string]int{}
	classCounts := map[string]int{}
	var openIntents []*pgdb.Node
	for _, n := range intents {
		states[n.State]++
		if cls := missedPayloadStr(n, "vuln_class", "class", "vulnclass"); cls != "" {
			classCounts[cls]++
		}
		if n.State == "open" {
			openIntents = append(openIntents, n)
			pack.existing = append(pack.existing, normalizeMissedSummary(missedPayloadStr(n, "summary")))
		}
	}
	if len(intents) > 0 {
		b.WriteString(fmt.Sprintf("intents: total=%d done=%d exhausted=%d open=%d stopped=%d paused=%d\n",
			len(intents), states["done"], states["exhausted"], states["open"], states["stopped"], states["paused"]))
		type cc struct {
			cls string
			n   int
		}
		var hist []cc
		for cls, c := range classCounts {
			hist = append(hist, cc{cls, c})
		}
		sort.Slice(hist, func(i, j int) bool { return hist[i].n > hist[j].n })
		var parts []string
		for i, h := range hist {
			if i >= 10 {
				break
			}
			parts = append(parts, fmt.Sprintf("%s(%d)", h.cls, h.n))
		}
		if len(parts) > 0 {
			b.WriteString("intent_classes_top10: " + strings.Join(parts, " ") + fmt.Sprintf(" distinct=%d\n", len(classCounts)))
		}
	}
	if len(openIntents) > 0 {
		sort.Slice(openIntents, func(i, j int) bool { return openIntents[i].CreatedAt.Before(openIntents[j].CreatedAt) })
		b.WriteString("open_intents (oldest first):\n")
		for i, n := range openIntents {
			if i >= 15 {
				break
			}
			pack.ids[n.ID] = true
			age := int(time.Since(n.CreatedAt).Hours() / 24)
			b.WriteString(fmt.Sprintf("- intent #%d age=%dd blocked=%q summary=%s\n", n.ID, age, missedClip(n.BlockedReason, 80), missedClip(missedPayloadStr(n, "summary"), 160)))
		}
	}

	findings, _ := store.ListByKind(pgdb.KindFinding, 60)
	if len(findings) > 0 {
		b.WriteString("findings_window (newest first):\n")
		for i, n := range findings {
			if i >= 25 {
				break
			}
			pack.ids[n.ID] = true
			if n.FindingID > 0 {
				pack.ids[n.FindingID] = true
			}
			b.WriteString(fmt.Sprintf("- node #%d finding #%d %s %s %s\n", n.ID, n.FindingID,
				missedPayloadStr(n, "severity"), missedPayloadStr(n, "vulnclass", "vuln_class"),
				missedClip(missedPayloadStr(n, "summary", "name"), 140)))
		}
	}

	if hints, err := store.ListByKind(pgdb.KindHint, 50); err == nil {
		for _, h := range hints {
			pack.existing = append(pack.existing, normalizeMissedSummary(missedPayloadStr(h, "text")))
		}
		if len(hints) > 0 {
			b.WriteString(fmt.Sprintf("existing_hints: %d\n", len(hints)))
		}
	}

	scoped := 0
	if as := s.m.Assets(); as != nil {
		if scopes, err := as.ListTaskScope(taskID); err == nil {
			scoped = len(scopes)
		}
	}
	anchored := 0
	if s.m.pg != nil {
		_ = s.m.pg.QueryRow(`SELECT count(DISTINCT ea.asset_id) FROM exploration_anchors ea
JOIN exploration_nodes n ON n.id = ea.node_id WHERE n.exploration_id = $1`, t.ExpID).Scan(&anchored)
	}
	if scoped > 0 {
		b.WriteString(fmt.Sprintf("assets: scoped=%d anchored_ever=%d\n", scoped, anchored))
	}

	// Register blocked-hypothesis IDs already present in overview-style data
	// is unnecessary here: pack IDs come from the lines above only.
	pack.text = b.String()
	return pack
}

func normalizeMissedSummary(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// missedDuplicate reports whether summary duplicates an existing intent/hint
// summary (exact or containment, both directions, minimum length guarded so
// short generic texts do not over-block).
func missedDuplicate(summary string, existing []string) bool {
	norm := normalizeMissedSummary(summary)
	if len([]rune(norm)) < 20 {
		return false
	}
	for _, e := range existing {
		if e == "" {
			continue
		}
		if norm == e || strings.Contains(norm, e) || strings.Contains(e, norm) {
			return true
		}
	}
	return false
}

var missedJSONBlockRe = regexp.MustCompile("(?s)```json\\s*(\\{.*?\\})\\s*```")

type missedReviewJSON struct {
	Verdict string         `json:"verdict"`
	Actions []missedAction `json:"actions"`
}

// parseMissedReview splits the model reply into report text (JSON block
// removed), verdict, and structured actions.
func parseMissedReview(text string) (report, verdict string, actions []missedAction, ok bool) {
	var raw string
	if m := missedJSONBlockRe.FindAllStringSubmatch(text, -1); len(m) > 0 {
		raw = m[len(m)-1][1]
		report = strings.TrimSpace(missedJSONBlockRe.ReplaceAllString(text, ""))
	} else if start := strings.LastIndex(text, "{"); start >= 0 {
		raw = strings.TrimSpace(text[start:])
		report = strings.TrimSpace(text[:start])
	}
	if raw == "" {
		return "", "", nil, false
	}
	var parsed missedReviewJSON
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return "", "", nil, false
	}
	verdict = strings.ToLower(strings.TrimSpace(parsed.Verdict))
	if verdict != "good" && verdict != "incomplete" {
		if strings.Contains(strings.ToLower(report), "coverage: good") || strings.Contains(strings.ToLower(report), "coverage good") {
			verdict = "good"
		} else {
			verdict = "incomplete"
		}
	}
	return report, verdict, parsed.Actions, true
}

// validateMissedActions filters model-proposed actions to writable ones:
// P1/P2 only, sane summary length, every evidence ID present in the pack,
// and not a duplicate of an existing open intent/hint.
func validateMissedActions(actions []missedAction, ids map[int64]bool, existing []string) (create []missedAction, skipped []missedSkipped) {
	for _, a := range actions {
		summary := strings.TrimSpace(a.Summary)
		skip := func(reason string) {
			skipped = append(skipped, missedSkipped{Summary: missedClip(summary, 160), Reason: reason})
		}
		p := strings.ToUpper(strings.TrimSpace(a.Priority))
		if p != "P1" && p != "P2" {
			skip("unsupported_priority")
			continue
		}
		if n := len([]rune(summary)); n < 10 || n > 400 {
			skip("summary_length")
			continue
		}
		if len(a.EvidenceIDs) == 0 {
			skip("no_evidence")
			continue
		}
		valid := true
		for _, id := range a.EvidenceIDs {
			if !ids[id] {
				valid = false
				break
			}
		}
		if !valid {
			skip("unknown_evidence_id")
			continue
		}
		if missedDuplicate(summary, existing) {
			skip("duplicate")
			continue
		}
		a.Priority = p
		a.Summary = summary
		create = append(create, a)
		existing = append(existing, normalizeMissedSummary(summary))
	}
	return create, skipped
}

// missedReview runs the Tier-2 reviewer for one task and writes validated
// P1/P2 follow-ups back as hint nodes.
func (s *Server) missedReview(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	prov, _, ok := s.globalProvider()
	if !ok {
		writeErr(w, 503, "no LLM provider configured")
		return
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		writeErr(w, 500, "task id: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 240*time.Second)
	defer cancel()
	ctx = transcript.WithSessionID(ctx, "missed-review-"+transcript.NewSessionID())
	ctx = llmrec.WithWorker(ctx, "reviewer")

	pack := s.buildMissedReviewPack(t, taskID)
	text := completeJSON(ctx, prov, missedReviewSystemPrompt, "Evidence pack:\n"+pack.text)
	if strings.TrimSpace(text) == "" {
		writeErr(w, 502, "the reviewer model returned no review")
		return
	}
	report, verdict, actions, parsed := parseMissedReview(text)
	if !parsed {
		writeErr(w, 502, "the reviewer model returned an unparseable review")
		return
	}
	create, skipped := validateMissedActions(actions, pack.ids, pack.existing)
	created := make([]missedAction, 0, len(create))
	for _, a := range create {
		var cites []string
		for _, id := range a.EvidenceIDs {
			cites = append(cites, fmt.Sprintf("#%d", id))
		}
		hintText := fmt.Sprintf("[missed-review %s] %s (evidence: %s)", a.Priority, a.Summary, strings.Join(cites, ", "))
		hintID, err := t.Store.AddNode(pgdb.KindHint, map[string]any{"text": hintText, "source": "missed-review"}, 0, "active", "human", nil)
		if err != nil {
			skipped = append(skipped, missedSkipped{Summary: missedClip(a.Summary, 160), Reason: "write_failed"})
			continue
		}
		a.HintID = hintID
		created = append(created, a)
	}
	detail := report
	if len([]rune(detail)) > 8000 {
		detail = string([]rune(detail)[:8000])
	}
	_, _ = t.Store.AppendActivity(pgdb.Activity{
		Worker:  "reviewer",
		Kind:    "text",
		Summary: "Missed-opportunities review: " + verdict,
		Detail:  detail,
	})
	writeJSON(w, 200, map[string]any{
		"verdict":         verdict,
		"report":          report,
		"actions_created": created,
		"actions_skipped": skipped,
	})
}
