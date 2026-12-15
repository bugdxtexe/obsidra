package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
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

Review the evidence pack (computed facts with numeric IDs). Judge every dimension the pack supports:
1. Coverage: discovered assets/endpoints/parameters never investigated; open intents abandoned; exhausted-intent churn.
2. Vulnerability classes skipped or insufficiently tested FOR THIS TARGET (observed routes/params/auth flows), not generic checklists.
3. Identity coverage: roles/accounts/endpoints likely tested under only one identity when the pack shows multi-role surfaces.
4. Evidence quality: confirmed findings are gated, but check the unresolved pile, unbound traffic, and premature closures (blocked hypotheses treated as disproven, single doubtful negatives settled).
5. Tooling & cost: stall-block storms, concentrated tool failures, trap-host burn — name the tool/route and the workaround or fix needed.
6. Triage quality: quarantined highs, duplicate clusters suggesting class confusion, needs-evidence aging.
7. Goal/deadline risk: scoped-vs-anchored coverage vs the task goal; a wide scope barely touched is a coverage verdict, not a detail.

Rules:
- Every claim must cite evidence IDs from the pack in the form #123. Never invent findings, hosts, counts, or IDs. Never exceed the authorized scope implied by the pack.
- Do not repeat work the pack shows was adequately completed. Do not emit generic vulnerability checklists.
- If nothing meaningful was missed, say so explicitly and return no actions.
- Prioritize by evidence × impact ÷ effort.

Output exactly:
1) A concise markdown report with sections: ## Missed Opportunities, ## Untested Areas, ## Suspicious Evidence, ## Recommended Actions (P1/P2/P3 lines), ## Final Verdict (coverage good|incomplete, meaningful gaps yes|no, follow-up count).
2) A final fenced code block tagged json containing exactly: {"verdict":"good|incomplete","actions":[{"priority":"P1","summary":"one concrete follow-up task","evidence_ids":[123]}]}
Include ONLY P1/P2 actions you would actually create as follow-up tasks, each with the evidence IDs that justify it. Prefix each action summary with its dimension tag: [coverage], [class], [identity], [evidence], [tooling], [triage], or [goal]. No other text after the JSON block.`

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
	b.WriteString(fmt.Sprintf("task #%s %q status=%s goal=%s\n", t.ID, missedClip(t.Name, 80), t.Status, missedClip(t.goalText(), 200)))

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
	if stall, topTools, stallByWorker, err := store.ActivityDigest(); err == nil {
		if stall > 0 {
			b.WriteString(fmt.Sprintf("stall_blocks: %d (workers probed without persisting facts until hook-blocked)\n", stall))
		}
		for _, ws := range stallByWorker {
			b.WriteString(fmt.Sprintf("stall_by_worker: %s=%d\n", ws.Worker, ws.Count))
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
		// XC-12: anchored_ever is pack display text only (no branch reads it);
		// a failed scan degrades it to 0 — logged, not swallowed.
		if err := s.m.pg.QueryRow(`SELECT count(DISTINCT ea.asset_id) FROM exploration_anchors ea
JOIN exploration_nodes n ON n.id = ea.node_id WHERE n.exploration_id = $1`, t.ExpID).Scan(&anchored); err != nil {
			log.Printf("[missed-review] task %d: anchored asset count: %v", taskID, err)
		}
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

// missedReviewOutcome is the shared result of one reviewer run, whether
// triggered by the endpoint or by the scheduler's periodic auto-fire.
type missedReviewOutcome struct {
	Verdict string
	Report  string
	Created []missedAction
	Skipped []missedSkipped
}

var (
	errMissedReviewNoProvider  = fmt.Errorf("no LLM provider configured")
	errMissedReviewEmpty       = fmt.Errorf("the reviewer model returned no review")
	errMissedReviewUnparseable = fmt.Errorf("the reviewer model returned an unparseable review")
)

// runMissedReviewCore executes one review for a task: build pack, call the
// reviewer model, validate + de-dupe actions, write hints, store the report
// activity. The stored activity timestamp is the auto-fire cadence anchor,
// so manual and automatic runs share one clock.
func (s *Server) runMissedReviewCore(ctx context.Context, t *Task) (missedReviewOutcome, error) {
	prov, _, ok := s.globalProvider()
	if !ok {
		return missedReviewOutcome{}, errMissedReviewNoProvider
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil {
		return missedReviewOutcome{}, err
	}
	ctx = transcript.WithSessionID(ctx, "missed-review-"+transcript.NewSessionID())
	ctx = llmrec.WithWorker(ctx, "reviewer")
	ctx = llmrec.WithTaskID(ctx, strconv.FormatInt(taskID, 10))

	pack := s.buildMissedReviewPack(t, taskID)
	text := completeJSON(ctx, prov, missedReviewSystemPrompt, "Evidence pack:\n"+pack.text)
	if strings.TrimSpace(text) == "" {
		return missedReviewOutcome{}, errMissedReviewEmpty
	}
	report, verdict, actions, parsed := parseMissedReview(text)
	if !parsed {
		return missedReviewOutcome{}, errMissedReviewUnparseable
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
	return missedReviewOutcome{Verdict: verdict, Report: report, Created: created, Skipped: skipped}, nil
}

// missedReview runs the Tier-2 reviewer for one task via the HTTP endpoint
// (kept for API/script callers; the scheduler auto-fires the same core).
func (s *Server) missedReview(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 240*time.Second)
	defer cancel()
	out, err := s.runMissedReviewCore(ctx, t)
	switch {
	case err == errMissedReviewNoProvider:
		writeErr(w, 503, err.Error())
	case err == errMissedReviewEmpty || err == errMissedReviewUnparseable:
		writeErr(w, 502, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 200, map[string]any{
			"verdict":         out.Verdict,
			"report":          out.Report,
			"actions_created": out.Created,
			"actions_skipped": out.Skipped,
		})
	}
}

// missedReviewIntervalMin reads the auto-fire cadence setting
// (missed_review_interval_min, minutes; 0 = off). Absent/invalid → 60.
func (s *Server) missedReviewIntervalMin() int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 60
	}
	raw, ok, err := s.m.pg.GetSetting(settingMissedReviewIntervalMin)
	if err != nil || !ok {
		return 60
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 60
	}
	if n > 1440 {
		return 1440
	}
	return n
}

const settingMissedReviewIntervalMin = "missed_review_interval_min"

// missedReviewDue is the pure auto-fire decision: task running (non-terminal
// snapshot membership is the caller's running check, passed in), interval
// elapsed since the anchor (last review, else first activity), and at least
// 5 new graph nodes since that anchor so idle hunts do not re-pay.
func missedReviewDue(now time.Time, running bool, intervalMin int, lastReview time.Time, hasReview bool, firstActivity, lastNodeAt, bootAnchor time.Time, nodesSince int) bool {
	if !running || intervalMin <= 0 {
		return false
	}
	// Recency gate: a dormant task (no graph node in the last 15m) is not a
	// running hunt, whatever its persisted status — reviewing it burns an
	// LLM call to produce hints nobody will read this session.
	if lastNodeAt.IsZero() || now.Sub(lastNodeAt) > 15*time.Minute {
		return false
	}
	anchor := firstActivity
	if hasReview {
		anchor = lastReview
	} else if bootAnchor.After(anchor) {
		// First-ever review: cadence counts from process boot, not from the
		// task's ancient first activity. Without this, every pre-existing
		// task is instantly due at the first sweep after a restart (the
		// observed 13-review boot burst).
		anchor = bootAnchor
	}
	if anchor.IsZero() {
		return false
	}
	if now.Sub(anchor) < time.Duration(intervalMin)*time.Minute {
		return false
	}
	return nodesSince >= 5
}

// missedReviewTaskInactive reports whether auto-fire must skip t because the
// operator paused or queued it. RunningTasks() returns every non-terminal task
// and includes user-paused/queued tasks; without this check a paused hunt kept
// receiving auto "what did we miss?" LLM reviews while it could not act on
// their hints (observed live: task 82 paused 04:12:36, reviews fired 04:24/04:26).
func missedReviewTaskInactive(t *Task) bool {
	if t == nil {
		return true
	}
	st := t.lifecycleSnapshot()
	return st.Paused || st.Queued
}

// missedReviewSweep is the scheduler's periodic auto-fire evaluation. It runs
// at most once a minute (the scheduler tick is 5s), considers only
// non-terminal tasks, and launches due reviews asynchronously so a slow
// model call never stalls the tick. The reviewer activity timestamp written
// by runMissedReviewCore is the cadence anchor, so manual endpoint runs and
// auto runs share one clock and never double-pay.
func (sc *Scheduler) missedReviewSweep() {
	now := time.Now()
	sc.missedMu.Lock()
	if now.Sub(sc.missedLastCheck) < time.Minute {
		sc.missedMu.Unlock()
		return
	}
	sc.missedLastCheck = now
	sc.missedMu.Unlock()

	interval := sc.s.missedReviewIntervalMin()
	if interval <= 0 {
		return
	}
	for _, t := range sc.s.m.RunningTasks() {
		if t == nil || t.Store == nil {
			continue
		}
		if missedReviewTaskInactive(t) || (sc.s.engine != nil && sc.s.engine.IsPaused(t.ID)) {
			continue
		}
		last, hasReview, first, lastNodeAt, nodesSince, err := t.Store.MissedReviewState()
		if err != nil {
			continue
		}
		if !missedReviewDue(now, true, interval, last, hasReview, first, lastNodeAt, sc.startedAt, nodesSince) {
			continue
		}
		sc.missedMu.Lock()
		if sc.missedInFlight == nil {
			sc.missedInFlight = map[string]bool{}
		}
		if sc.missedSem == nil {
			sc.missedSem = make(chan struct{}, 2)
		}
		if sc.missedInFlight[t.ID] {
			sc.missedMu.Unlock()
			continue
		}
		// Fleet-wide concurrency cap: at most 2 auto reviews in flight.
		// A full semaphore defers this task to a later sweep instead of
		// bursting one LLM call per due task at process boot.
		select {
		case sc.missedSem <- struct{}{}:
		default:
			sc.missedMu.Unlock()
			continue
		}
		sc.missedInFlight[t.ID] = true
		sc.missedMu.Unlock()
		go func(task *Task) {
			defer func() {
				<-sc.missedSem
				sc.missedMu.Lock()
				delete(sc.missedInFlight, task.ID)
				sc.missedMu.Unlock()
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
			defer cancel()
			out, err := sc.s.runMissedReviewCore(ctx, task)
			if err != nil {
				log.Printf("[missed-review] auto-fire task %s failed: %v", task.ID, err)
				return
			}
			log.Printf("[missed-review] auto-fire task %s verdict=%s created=%d skipped=%d", task.ID, out.Verdict, len(out.Created), len(out.Skipped))
		}(t)
	}
}
