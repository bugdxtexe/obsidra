package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"obsidra/db"
)

// proofGateVerdictWithExhaustion decides whether an evidence node may prove a goal
// (AG-17: the former proofGateVerdict wrapper was dead in production — only
// tests called it — so production and tests now share this one entry point).
// It exists because completion is the one decision that stops all hunting:
// without a gate any fact can prove any goal, and the task ends on the
// planner's own say-so while the scope is untested.
//
// The gate is deliberately narrow so it cannot stall an honest task:
//   - a goal that names a vulnerability class needs a finding, not a fact, and the finding
//     must not be triaged out (a fact such as "port 22 open" never proves an RCE goal);
//   - a finding used as proof must still be deliverable (rejected or quarantined evidence
//     proves nothing);
//   - a goal that declares a coverage quota must meet it, when coverage is computable. An
//     empty denominator means the scope was not anchored, which is reported by the coverage
//     view itself, so the gate stays silent there instead of inventing a failure.
//
// An empty verdict means the proof is acceptable.
// When exhausted is false (default), a class goal requires a deliverable confirmed
// finding. When exhausted is true, a class goal may be closed with a negative-summary
// fact only if no open/running intents remain and in-scope coverage is complete.
func proofGateVerdictWithExhaustion(goalVulnClass, evidenceKind, findingStatus string, coverage *db.Coverage, minCoveragePct float64, exhausted bool, activeIntents int) string {
	goalClass := strings.TrimSpace(goalVulnClass)
	if evidenceKind == db.KindFinding {
		if findingStatus != "" && !db.DeliverableFindingStatus(findingStatus) {
			return fmt.Sprintf("the finding behind this proof is %s, so it cannot prove a goal; record the result as a fact and keep hunting, or have an operator release the finding", findingStatus)
		}
	} else if goalClass != "" {
		if !exhausted {
			return fmt.Sprintf("this goal is about %q, so it needs a confirmed finding as evidence, not a %s; if the class was not reached, record that as a fact and leave the goal open (or pass exhausted=true once all intents drain and scope coverage is complete)", goalClass, evidenceKind)
		}
		if activeIntents > 0 {
			return fmt.Sprintf("%d open or running intent(s) are still active; wait for them to finish before closing class goal %q as exhausted", activeIntents, goalClass)
		}
		// An empty coverage denominator means the task has no anchored scope to
		// measure (coverage disabled / unanchored task); matching the quota
		// comment below, the gate stays silent there instead of refusing as
		// "0 of 0 untested", which made class goals unclosable.
		if coverage != nil && coverage.Denominator > 0 && coverage.Tested < coverage.Denominator {
			untested := 0
			denom := 0
			if coverage != nil {
				denom = coverage.Denominator
				untested = coverage.Denominator - coverage.Tested
			}
			return fmt.Sprintf("cannot close class goal %q as exhausted while coverage is incomplete (%d of %d in-scope assets untested); test the remaining surface first (list_untested_assets), or close surfaces that cannot be tested with set_surface_verdict(surface=<host or root domain>, verdict=blocked|out_of_budget, note=<why>)", goalClass, untested, denom)
		}
	}
	if minCoveragePct > 0 && coverage != nil && coverage.Pct != nil {
		if pct := *coverage.Pct; pct+0.05 < minCoveragePct {
			return fmt.Sprintf("coverage is %.1f%%, below the %.1f%% this goal requires (%d of %d in-scope assets tested); test more of the scope before proving it, or record why the rest is unreachable",
				pct, minCoveragePct, coverage.Tested, coverage.Denominator)
		}
	}
	return ""
}

// goalProofRequirements is the part of a goal payload the proof gate reads.
type goalProofRequirements struct {
	Text            string  `json:"text"`
	SuccessCriteria string  `json:"success_criteria"`
	VulnClass       string  `json:"vulnclass"`
	MinSeverity     string  `json:"min_severity"`
	CoverageMinPct  float64 `json:"coverage_min_pct"`
	// GoalMode is the explicit proof mode persisted on the goal node:
	// GoalModeOpenEnded (needs exhaustion) or GoalModeFinite (a matching single
	// proof closes it). Empty on legacy goals: wording inference then applies.
	GoalMode string `json:"goal_mode"`
}

// Explicit goal execution/proof modes stored in goal payloads under "goal_mode".
// These are distinct from the creation-time GoalMode values in goal_plan.go
// (provided/default/description/none): goal_mode decides how a goal may be
// proven, never how its text was chosen.
const (
	// GoalModeOpenEnded is an exhaustive hunt: no single finding or fact proves
	// it; it closes only as exhausted after all directions drain and in-scope
	// coverage is complete (unless coverage is disabled).
	GoalModeOpenEnded = "open_ended"
	// GoalModeFinite is a concrete deliverable: one matching proof closes it,
	// even when its text contains "as many ... as possible".
	GoalModeFinite = "finite"
)

// NormalizeGoalMode canonicalizes an explicit goal_mode value, accepting a few
// reasonable aliases. It returns "" for an empty or unrecognized value so
// callers can distinguish "not specified (legacy)" from a validation error.
func NormalizeGoalMode(raw string) string {
	switch strings.ToLower(strings.Join(strings.Fields(raw), " ")) {
	case GoalModeOpenEnded, "open-ended", "open ended", "openended", "exhaustive", "exhaustive hunt", "unbounded":
		return GoalModeOpenEnded
	case GoalModeFinite, "bounded", "fixed", "non-exhaustive", "nonexhaustive":
		return GoalModeFinite
	}
	return ""
}

// InferGoalMode returns the explicit goal_mode a legacy/fallback goal payload
// should carry based on its operator text: open_ended when the text asks for an
// exhaustive/open-ended hunt (negation-aware), finite otherwise. A structured
// goal_mode already on the payload always wins over this inference.
func InferGoalMode(goalText, successCriteria string) string {
	if goalIsOpenEndedHunt(goalText, successCriteria) {
		return GoalModeOpenEnded
	}
	return GoalModeFinite
}

var goalSevRank = map[string]int{
	"info":          1,
	"informational": 1,
	"low":           1,
	"medium":        2,
	"high":          3,
	"critical":      4,
}

// goalTextMentions reports whether any phrase occurs in the (lowercased)
// goal text in a non-negated context. AG-2: plain substring inference
// inverted on prohibitions — "low severity findings must NOT prove this
// goal" used to *allow* low findings. An occurrence counts only when no
// negation cue appears in the window around it.
func goalTextMentions(combined string, phrases ...string) bool {
	for _, phrase := range phrases {
		for start := 0; ; {
			i := strings.Index(combined[start:], phrase)
			if i < 0 {
				break
			}
			i += start
			if !goalMentionNegated(combined, i, len(phrase)) {
				return true
			}
			start = i + len(phrase)
		}
	}
	return false
}

var goalNegationCues = []string{
	"not ", "n't", "never", "cannot", "can't", "no longer",
	"insufficient", "not enough", "not sufficient", "unacceptable", "ineligible",
}

func goalMentionNegated(combined string, idx, length int) bool {
	lo := idx - 48
	if lo < 0 {
		lo = 0
	}
	hi := idx + length + 48
	if hi > len(combined) {
		hi = len(combined)
	}
	window := combined[lo:hi]
	for _, cue := range goalNegationCues {
		if strings.Contains(window, cue) {
			return true
		}
	}
	return false
}

// goalOpenEndedPatterns match wording that asks for an exhaustive/open-ended
// hunt. They are applied per clause, and only when not negated, so legacy goals
// (payloads without goal_mode) infer correctly without turning prohibitions
// such as "Do not hunt for as many issues as possible" into an exhaustion gate.
var goalOpenEndedPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\bas many\b.*\bas (?:possible|you can)\b`),
	regexp.MustCompile(`\b(?:find|identify|discover|test|check|audit|scan|enumerate|hunt(?: for)?|look(?: for)?|search(?: for)?)\s+(?:all|every|each)\b`),
	regexp.MustCompile(`\b(?:all|every)\s+(?:exploitable\w*|vulnerabilit\w*|security\s+(?:issues?|flaws?|bugs?)|issues?|flaws?|bugs?|weakness\w*|findings?|possible\s+(?:vulnerabilit\w*|issues?|bugs?|exploits?)|in-scope\w*|attack\s+surface|scope|endpoints?|surfaces?|targets?|assets?)\b`),
	regexp.MustCompile(`\b(?:exhaustiv\w*|no\s+stone\s+unturned)\b`),
	regexp.MustCompile(`\b(?:entire|full|whole)\s+(?:in-scope\s+)?(?:attack\s+surface|scope|surface|target\s+scope)\b`),
}

// goalInferenceNegationCues are prefix cues that turn an exhaustive phrase in
// the same clause into a prohibition ("do not hunt for as many ..."). They are
// checked only before the phrase (inside its clause), and the suffix check only
// accepts explicit "is not required/needed" constructions, so an unrelated
// instruction after a positive request ("find as many ..., do not stop early")
// does not negate it.
var goalInferenceNegationCues = []string{
	"not ", "n't", "never", "cannot", "can't", "no longer", "without ",
	"avoid ", "avoiding ", "rather than ", "instead of ",
}

var goalInferenceNegatedSuffix = regexp.MustCompile(`\b(?:is|are|would be|should be)?\s*(?:not|isn't|aren't)\s+(?:required|needed|necessary|the goal|the objective|what matters|allowed|permitted|wanted)\b`)

// goalInferenceClauses splits text into sentence/clause fragments so a
// prohibition in one clause cannot negate an exhaustive request in another.
func goalInferenceClauses(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool {
		switch r {
		case '.', ',', ';', '!', '?', '\n':
			return true
		}
		return false
	})
}

func goalInferenceNegated(clause string, start, end int) bool {
	prefix := clause[:start]
	for _, cue := range goalInferenceNegationCues {
		if strings.Contains(prefix, cue) {
			return true
		}
	}
	suffix := clause[end:]
	return goalInferenceNegatedSuffix.MatchString(suffix)
}

// goalIsOpenEndedHunt reports whether a goal asks for an open-ended hunt,
// including the default hunt goal. Such a goal is not satisfied by a single
// finding or fact: it stays open while hunting work remains and may close only
// as exhausted after the frontier drains and in-scope coverage is complete.
// This wording inference is the LEGACY path for goal payloads with no explicit
// goal_mode; new/structured goals should carry goal_mode and are decided by
// goalOpenEndedForMode instead.
func goalIsOpenEndedHunt(goalText, successCriteria string) bool {
	text := strings.ToLower(strings.Join(strings.Fields(goalText), " "))
	text = strings.TrimRight(text, ".!; ")
	defaultGoal := strings.ToLower(strings.Join(strings.Fields(DefaultHuntGoal), " "))
	defaultGoal = strings.TrimRight(defaultGoal, ".!; ")
	if text == defaultGoal {
		return true
	}
	for _, clause := range goalInferenceClauses(text) {
		for _, re := range goalOpenEndedPatterns {
			for _, loc := range re.FindAllStringIndex(clause, -1) {
				if !goalInferenceNegated(clause, loc[0], loc[1]) {
					return true
				}
			}
		}
	}
	return false
}

// goalOpenEndedForMode decides whether the proof gate must treat a goal as an
// open-ended hunt. An explicit, recognized goal_mode overrides wording
// entirely; legacy payloads with no goal_mode fall back to negation-aware
// phrase inference. ok is false when goal_mode carries a
// non-empty unrecognized value: an unknown explicit mode fails closed instead
// of silently degrading to inference.
func goalOpenEndedForMode(goalText, successCriteria, goalMode string) (openEnded bool, ok bool) {
	raw := strings.TrimSpace(goalMode)
	if raw == "" {
		return goalIsOpenEndedHunt(goalText, successCriteria), true
	}
	switch NormalizeGoalMode(raw) {
	case GoalModeOpenEnded:
		return true, true
	case GoalModeFinite:
		return false, true
	}
	return false, false
}

// openHuntProofIssueForMode is the goal_mode-aware proof gate. An explicit
// open_ended goal requires exhausted=true plus drained intents and complete
// in-scope coverage (unless coverage is disabled for the task), even when its
// text lacks open-ended phrases; an explicit finite goal is never treated as
// open-ended, even when its text says "as many ... as possible". Legacy goals
// without goal_mode fall back to negation-aware wording inference.
func openHuntProofIssueForMode(goalText, successCriteria, goalMode string, coverage *db.Coverage, coverageDisabled, exhausted bool, activeIntents int) string {
	openEnded, ok := goalOpenEndedForMode(goalText, successCriteria, goalMode)
	if !ok {
		return fmt.Sprintf("goal has unrecognized goal_mode %q; use %q or %q (or omit it for legacy wording inference), so the goal cannot be proven until its mode is fixed", strings.TrimSpace(goalMode), GoalModeOpenEnded, GoalModeFinite)
	}
	if !openEnded {
		return ""
	}
	goal := strings.TrimSpace(goalText)
	if !exhausted {
		return fmt.Sprintf("goal %q is an open-ended hunt, so one finding or fact does not prove it; keep hunting while uncovered directions remain, and close it with prove_goal(goal_id, evidence_id, reason, exhausted=true) only after all open/running intents have drained and in-scope coverage is complete", goal)
	}
	if activeIntents > 0 {
		return fmt.Sprintf("%d open or running intent(s) are still active; wait for them to finish before closing the open-ended hunt goal %q as exhausted", activeIntents, goal)
	}
	if !coverageDisabled && coverage != nil && coverage.Denominator > 0 && coverage.Tested < coverage.Denominator {
		return fmt.Sprintf("cannot close the open-ended hunt goal %q as exhausted while coverage is incomplete (%d of %d in-scope assets untested); test the remaining surface first (list_untested_assets), or close surfaces that cannot be tested with set_surface_verdict(...)", goal, coverage.Denominator-coverage.Tested, coverage.Denominator)
	}
	return ""
}

// openHuntProofIssue is the legacy two-argument wrapper (no structured
// goal_mode) kept for existing callers and tests: it infers open-endedness
// from wording. New callers should use openHuntProofIssueForMode so an explicit
// goal_mode overrides wording.
func openHuntProofIssue(goalText, successCriteria string, coverage *db.Coverage, coverageDisabled, exhausted bool, activeIntents int) string {
	return openHuntProofIssueForMode(goalText, successCriteria, "", coverage, coverageDisabled, exhausted, activeIntents)
}

// checkFindingMeetsGoalBar verifies that a finding used to prove a goal meets the
// goal's minimum severity bar and class requirement. In bug-bounty hunting, low/info
// findings (e.g. username enumeration or exposed package.json) are stepping-stone
// leads, never campaign-ending goal proofs.
//
// AG-2 rules:
//   - a class goal with a finding that has no (or an unrecognized) class or
//     severity blocks — missing data never passes;
//   - a structured min_severity, when present and recognized, is the only
//     bar (text inference is not consulted, and an explicit structured
//     "low"/"info" bar genuinely allows low findings);
//   - without a structured bar, text inference is negation-aware and the
//     stronger of any critical/high mentions governs.
func checkFindingMeetsGoalBar(goalText, successCriteria, goalMinSev, goalVulnClass, findingSeverity, findingVulnClass string) string {
	sev := strings.ToLower(strings.TrimSpace(findingSeverity))
	fClass := db.NormalizeIntentClass(findingVulnClass)
	gClass := db.NormalizeIntentClass(goalVulnClass)

	if gClass != "" {
		if fClass == "" {
			return fmt.Sprintf("this goal requires vulnerability class %q, but the evidence finding declares no vulnerability class; prove it with a confirmed %q finding with a recorded class instead", gClass, gClass)
		}
		if gClass != fClass {
			return fmt.Sprintf("this goal requires vulnerability class %q, but the evidence finding is %q; prove it with a confirmed %q finding instead", gClass, fClass, gClass)
		}
	}
	if sev == "" {
		if gClass != "" {
			return fmt.Sprintf("this goal requires vulnerability class %q, but the evidence finding declares no severity; a finding with no recorded severity cannot prove a class goal — record its severity (or prove with a severity-graded finding) first", gClass)
		}
		return ""
	}
	sevRank := goalSevRank[sev]
	if sevRank == 0 && gClass != "" {
		return fmt.Sprintf("the evidence finding's severity %q is not a recognized severity level, so it cannot prove a class goal; record a critical/high/medium/low severity first", sev)
	}

	combinedGoal := strings.ToLower(goalText + " " + successCriteria)
	structuredSev := strings.ToLower(strings.TrimSpace(goalMinSev))
	structuredRank := goalSevRank[structuredSev]

	requiredSev := structuredSev
	allowsLow := false
	if structuredRank > 0 {
		allowsLow = structuredRank <= 1
	} else {
		allowsLow = goalTextMentions(combinedGoal, "low-severity", "low severity", "informational")
		hasCrit := goalTextMentions(combinedGoal, "critical-severity", "critical severity", "critical-impact", "critical impact")
		hasHigh := goalTextMentions(combinedGoal, "high-impact", "high impact", "high-severity", "high severity")
		switch {
		case hasCrit:
			requiredSev = "critical"
		case hasHigh:
			requiredSev = "high"
		}
	}
	if (sev == "low" || sev == "info" || sev == "informational") && !allowsLow {
		return fmt.Sprintf("a %s-severity finding (%s) cannot mark a hunting goal met: low/informational findings are stepping-stone leads, not goal-closing impact; keep the goal open and either chain/escalate this finding into a medium/high/critical exploit or continue hunting the target surface", sev, fClass)
	}

	if requiredRank := goalSevRank[requiredSev]; requiredRank > 0 {
		if sevRank == 0 {
			return fmt.Sprintf("this goal requires at least %s-severity impact, but the evidence finding's severity %q is not recognized; record a recognized severity before calling prove_goal", requiredSev, sev)
		}
		if sevRank < requiredRank {
			return fmt.Sprintf("this goal requires at least %s-severity impact, but the evidence finding is %s-severity (%s); escalate the finding into a higher-impact chain or keep hunting for a %s+ vulnerability before calling prove_goal", requiredSev, sev, fClass, requiredSev)
		}
	}
	return ""
}

// completionBlockReasonFull is the exhaustive-hunt completion gate (AG-17:
// the former completionBlockReason/WithRunning wrappers were dead in
// production — only tests called them — so production and tests now share
// this one entry point). Bug bounty does not end because the planner feels
// done: while in-scope assets are untested, marking the last goal met would
// cancel live hunting. The caller checks this only at a completion point
// (last goal, or goal_met), so ordinary per-goal proofs are unaffected.
//
// Open/running intents deliberately do NOT block the last-goal proof: together
// with the planner's hard floor (which keeps the frontier non-empty) that made
// completion impossible in practice (observed: 2,770 done intents, 18/101 goals
// met). When the last goal is proven the task becomes terminal and the engine's
// cancellation stops in-flight work; leftover open intents are marked stopped
// by the completion path instead of holding the task hostage.
//
// The gate keeps: high/critical findings parked in quarantined (evidence that
// the hunt itself left a serious unresolved item), and incomplete coverage
// unless the task disabled coverage. The stuck-high leg applies regardless of
// coverageDisabled — evidence quality is not the coverage feature. Ending a
// task with a critical finding parked in quarantine silently buries it
// (observed live on finished tasks). needs_evidence is explicitly not a
// completion blocker: the triager could not prove it, and the finding stays
// visible in the report; blocking on it made every triage backlog a deadlock.
func completionBlockReasonFull(openIntents, runningIntents int, coverage *db.Coverage, coverageDisabled bool, stuckHigh []db.StuckFinding) string {
	_, _ = openIntents, runningIntents // retained in the signature for callers/tests; work is drained by terminal settlement
	if len(stuckHigh) > 0 {
		parts := make([]string, 0, len(stuckHigh))
		for i, sf := range stuckHigh {
			if i >= 5 {
				parts = append(parts, fmt.Sprintf("…and %d more", len(stuckHigh)-5))
				break
			}
			parts = append(parts, fmt.Sprintf("finding #%d (node #%d, %s, %s, %dd parked)", sf.FindingID, sf.NodeID, sf.Severity, sf.Status, sf.AgeDays))
		}
		return fmt.Sprintf("%d high/critical finding(s) are still parked: %s; release or revive them (deepen intent with new evidence, or operator release) before ending the task", len(stuckHigh), strings.Join(parts, "; "))
	}
	if !coverageDisabled && coverage != nil && coverage.Denominator > 0 && coverage.Tested < coverage.Denominator {
		return fmt.Sprintf("coverage is open: %d of %d in-scope assets are untested; test them (list_untested_assets) or close the ones that cannot be tested with set_surface_verdict(surface=<host or root domain>, verdict=blocked|out_of_budget, note=<why>) before ending the task", coverage.Denominator-coverage.Tested, coverage.Denominator)
	}
	return ""
}

// blockedProofMarkers are phrases that declare the goal was NOT achieved: the target went
// away, the run was cut short, or testing is stuck. A proof built on such evidence must
// never close a goal — an achievement goal stays open so an operator can restart
// the target and resume, and a class goal uses the exhausted path with its own gate.
var blockedProofMarkers = []string{
	"instance_stopped", "instance stopped", "http 410", " 410 ",
	"hard-blocked", "hard blocked", "testing is blocked", "further testing is blocked",
	"in-app testing is blocked", "no longer reachable", "cannot be reached",
	"goal not achieved", "not achieved", "not obtained", "unreachable",
	"context deadline exceeded", "task timed out with", "ran out of budget",
	"out_of_budget", "out of budget",
	"exhausted:", "exhausted.", "exhausted with", "surface exhausted", "surface is exhausted",
	"exhaustively tested", "exhausted the", "exhaustion:", "found no new", "found nothing",
	"not found", "nothing found", "no further evidence", "no remaining surface",
}

// proofDeclaresBlocked reports whether the planner's reason or the evidence text declares
// the goal unachieved/unreachable. It scans the reason and the evidence fact's own text.
// Achievement goals (no vulnclass) are the dangerous case: their proof is a positive
// evidence fact, so a "we could not obtain it" fact must not close them.
func proofDeclaresBlocked(reason string, evidencePayload []byte) bool {
	hay := strings.ToLower(reason + "\n" + string(evidencePayload))
	for _, m := range blockedProofMarkers {
		if strings.Contains(hay, m) {
			return true
		}
	}
	return false
}

// --- P1-15: per-proof verbatim provenance (ported from ARTEX prove_goal) ---
//
// ARTEX (agent/tools.go prove_goal, #124) refuses a proof unless the evidence
// is server-tied to a recorded activity: a tool_output fact's every evidence
// line must appear verbatim in the tool result it cites, an operator_input
// fact's summary must be contained in its verified operator quote, a fact
// whose source is the target's own response ("target_response") never proves,
// and every lookup error fails closed. Obsidra's facts largely carry no
// source/provenance fields today (record_fact has no source field — see
// bbot_ingest.go), so the full ARTEX verification applies to facts that DO
// claim recorded provenance, while the target_response refusal is
// unconditional. Legacy facts without provenance keep Obsidra's existing
// gates above (class/coverage/severity/completion), unchanged.

const (
	factSourceTargetResponse = "target_response" // content the target itself returned; never authoritative
	factSourceOperatorInput  = "operator_input"  // given by the human operator
	factSourceInference      = "inference"       // the agent's own reasoning; the default
	// factSourceToolOutput and factSourceThirdPartyIntel live in bbot_ingest.go.
)

const (
	factProvenanceRecorded   = "recorded_activity" // evidence quoted from a recorded tool_result activity
	factProvenanceOperator   = "operator_input"    // told to the agent by the human operator
	factProvenanceUnverified = "unverified"        // evidence is missing or its source is uncertain
)

// factEvidenceMinRunes keeps trivial fragments (a bare tool name, "200 OK")
// from tying a fact to unrelated activity (ARTEX factEvidenceMinRunes).
const factEvidenceMinRunes = 12

// factEvidenceMaxLines bounds the containment lookup cost of one fact.
const factEvidenceMaxLines = 20

// factEvidenceLines splits a fact's evidence into the substantive lines the
// server can look for verbatim in a recorded tool result (ARTEX port).
func factEvidenceLines(evidence string) []string {
	out := make([]string, 0, 4)
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(evidence, "\n") {
		line := strings.TrimSpace(raw)
		if len([]rune(line)) < factEvidenceMinRunes || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
		if len(out) == factEvidenceMaxLines {
			break
		}
	}
	return out
}

// factQuotedLines returns every non-blank line of a fact's evidence, trimmed,
// once each. A tool_output fact is tied to a tool result only when that result
// holds all of them (evidenceLinesIn). ok is false when the evidence has more
// than factEvidenceMaxLines such lines (ARTEX port).
func factQuotedLines(evidence string) (lines []string, ok bool) {
	seen := map[string]bool{}
	for raw := range strings.SplitSeq(evidence, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		lines = append(lines, line)
	}
	return lines, len(lines) <= factEvidenceMaxLines
}

// evidenceWholeLineRunes is the length below which a quoted evidence line must
// equal a whole output line (ARTEX db.evidenceWholeLineRunes).
const evidenceWholeLineRunes = 12

// evidenceLinesIn reports whether output holds every quoted line. A line of
// evidenceWholeLineRunes runes or more may be any part of the output; a shorter
// line ("ok", "}") must equal a whole output line, also trimmed, so a short
// fragment cannot be found inside a longer word (ARTEX db.EvidenceLinesIn).
func evidenceLinesIn(output string, quoted []string) bool {
	var whole map[string]bool
	for _, q := range quoted {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if len([]rune(q)) >= evidenceWholeLineRunes {
			if !strings.Contains(output, q) {
				return false
			}
			continue
		}
		if whole == nil {
			whole = map[string]bool{}
			for line := range strings.SplitSeq(output, "\n") {
				whole[strings.TrimSpace(line)] = true
			}
		}
		if !whole[q] {
			return false
		}
	}
	return true
}

// normalizeOperatorMatchText collapses whitespace runs and lowercases text so
// an operator_input fact's summary can be verified as contained in its
// verified operator evidence quote (ARTEX port).
func normalizeOperatorMatchText(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// factProofFields is the part of a fact payload the provenance gate reads.
type factProofFields struct {
	Source         string // normalized (lowercased, trimmed); "" when absent
	Provenance     string // normalized; meaningful only with HasProvenance
	HasProvenance  bool   // a non-empty provenance field is present
	ProvenanceNote string
	Confidence     string // normalized
	Summary        string
	Evidence       string
	ActivityID     int64 // provenance_activity_id; 0 when absent/unparseable
}

func parseFactProofFields(payload []byte) factProofFields {
	var f factProofFields
	if len(payload) == 0 {
		return f
	}
	var fp map[string]any
	if json.Unmarshal(payload, &fp) != nil {
		return f
	}
	str := func(k string) string {
		if v, ok := fp[k].(string); ok {
			return v
		}
		return ""
	}
	norm := func(k string) string { return strings.ToLower(strings.TrimSpace(str(k))) }
	f.Source = norm("source")
	f.Confidence = norm("confidence")
	f.Summary = str("summary")
	f.Evidence = str("evidence")
	f.ProvenanceNote = str("provenance_note")
	if _, present := fp["provenance"]; present {
		if p := norm("provenance"); p != "" {
			f.Provenance = p
			f.HasProvenance = true
		}
	}
	switch v := fp["provenance_activity_id"].(type) {
	case float64:
		f.ActivityID = int64(v)
	case json.Number:
		n, _ := v.Int64()
		f.ActivityID = n
	}
	return f
}

// factProvenancePhase1 is the payload-only half of the provenance gate: it
// refuses target_response facts unconditionally, refuses unverified or
// unrecognized provenance fail-closed, requires observed confidence and a
// matching source/provenance pairing for provenance-carrying facts, and
// reports whether the cited activity must be fetched for phase 2. A fact with
// no provenance field is a legacy Obsidra fact — no activity is needed and the
// pre-existing Obsidra gates govern it.
func factProvenancePhase1(f factProofFields) (needsActivity bool, issue string) {
	if f.Source == factSourceTargetResponse {
		return false, "fact has source \"target_response\" (its content comes from the target, which could have planted it), and such a fact never proves a goal; prove it with a verified finding backed by verified bound traffic or with a verified task-scoped tool_output/operator_input fact"
	}
	if !f.HasProvenance {
		return false, ""
	}
	switch f.Provenance {
	case factProvenanceRecorded, factProvenanceOperator:
	case factProvenanceUnverified:
		note := f.ProvenanceNote
		if note == "" {
			note = "its evidence is not tied to a recorded activity"
		}
		return false, fmt.Sprintf("fact is unverified (%s); use a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or a fact backed by a recorded operator message", note)
	default:
		return false, fmt.Sprintf("fact has unrecognized provenance %q (fail-closed); prove it with a verified finding, a task-scoped observed tool_output fact tied to recorded tool_result activity, or an operator_input fact", f.Provenance)
	}
	if f.Confidence != "observed" {
		conf := f.Confidence
		if conf == "" {
			conf = "none"
		}
		return false, fmt.Sprintf("fact has confidence %q, and a fact with recorded provenance proves a goal only when its confidence is \"observed\"; prove it with a finding backed by verified bound traffic, a task-scoped observed tool_output fact, or an operator_input fact", conf)
	}
	switch {
	case f.Source == factSourceOperatorInput && f.Provenance == factProvenanceOperator:
	case f.Source == factSourceToolOutput && f.Provenance == factProvenanceRecorded:
	default:
		return false, fmt.Sprintf("fact source %q with provenance %q cannot prove a goal (fail-closed); use a verified finding, a task-scoped recorded tool_output fact, or an operator_input fact", f.Source, f.Provenance)
	}
	if f.ActivityID <= 0 {
		return false, "fact claims recorded provenance but carries no provenance_activity_id, so it cannot be verified (fail-closed); prove it with a verified finding or a fact tied to a recorded activity"
	}
	return true, ""
}

// factProvenanceActivityIssue is phase 2: the cited activity has been loaded
// server-side from THIS exploration. For a recorded tool_output fact every
// evidence line must appear verbatim in that tool result; for an
// operator_input fact the activity must be a human turn and the normalized
// summary must be contained in the verified operator evidence quote (so a
// benign quote cannot smuggle an unrelated summary claim). An empty issue
// means the proof is acceptable.
func factProvenanceActivityIssue(f factProofFields, actKind, actDetail string) string {
	if f.Provenance == factProvenanceOperator {
		if actKind != "user" {
			return "fact is not backed by a recorded operator activity in this task (fail-closed); use a verified finding, a task-scoped recorded tool_output fact, or an operator_input fact backed by a recorded operator message"
		}
		normSummary := normalizeOperatorMatchText(f.Summary)
		normEvidence := normalizeOperatorMatchText(f.Evidence)
		if normSummary == "" || normEvidence == "" || !strings.Contains(normEvidence, normSummary) {
			return fmt.Sprintf("operator_input fact summary %q is not contained in its verified operator evidence quote (fail-closed); quote the operator's actual statement in summary without extrapolating", f.Summary)
		}
		return ""
	}
	if actKind != "tool_result" {
		return "fact is not backed by a matching recorded tool_result activity in this task (fail-closed); use a verified finding, a task-scoped recorded tool_output fact tied to recorded tool_result activity, or an operator_input fact"
	}
	quoted, fits := factQuotedLines(f.Evidence)
	if !fits || len(quoted) == 0 || !evidenceLinesIn(actDetail, quoted) {
		return "a line of the fact's evidence is not in the tool result it is tied to (fail-closed); record a fact whose every evidence line quotes that tool output verbatim"
	}
	return ""
}

// factSources is the set of sources a record_fact item may declare. The source
// is declared by the agent, so on its own it cannot distinguish an observation
// from a claim: record_fact ties every fact to the activity of its intent and
// stores the result beside the payload; only a tie (or an explicit operator
// statement) is authoritative.
var factSources = []string{factSourceTargetResponse, factSourceToolOutput, factSourceThirdPartyIntel, factSourceOperatorInput, factSourceInference}

// normalizeFactSource returns the stored source for a record_fact input: empty
// means inference, a value outside factSources is an error.
func normalizeFactSource(s string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "" {
		return factSourceInference, nil
	}
	for _, v := range factSources {
		if norm == v {
			return v, nil
		}
	}
	return "", fmt.Errorf("source %q is not valid: use one of %s (omit it for inference)", s, strings.Join(factSources, ", "))
}

// factProvenance can identify an activity in this intent. A shared-recorder
// text match cannot establish which task sent an exchange, so only the
// recorded activity of the same intent counts.
//
//   - operator_input: evidence must quote a human turn on this intent.
//   - tool_output: every evidence line must occur in ONE authoritative
//     tool_result of this intent, and none of those lines may occur in the
//     input of an earlier tool call of this exploration (a heredoc, echo,
//     printf, or a file written by one call and read back by another). Text
//     written into a tool's input is not an observation. The newest result
//     that qualifies wins, so a later echo of an older real output does not
//     invalidate the older result.
//   - any other source: an activity match may be recorded, but it does not
//     establish the source of the quoted text (unverified).
func (t *ToolSet) factProvenance(source, evidence string, intent int64) (status string, activityID int64, note string) {
	if intent <= 0 || t.ts == nil || t.ts.DB() == nil {
		return factProvenanceUnverified, 0, "no intent was recorded, so no activity could corroborate the evidence"
	}
	lines := factEvidenceLines(evidence)
	if len(lines) == 0 {
		return factProvenanceUnverified, 0, "evidence is missing or too short to quote a recorded activity; a fact proves a goal only when its evidence is tied to one"
	}
	if source == factSourceOperatorInput {
		id, err := t.ts.OperatorActivityContainingQuote(intent, strings.TrimSpace(evidence))
		if err != nil || id == 0 {
			return factProvenanceUnverified, 0, "the evidence does not quote a verified operator message in this intent"
		}
		return factProvenanceOperator, id, ""
	}
	if source == factSourceToolOutput {
		quoted, fits := factQuotedLines(evidence)
		if !fits {
			return factProvenanceUnverified, 0, fmt.Sprintf("evidence has more than %d lines; quote only the few output lines that prove the fact, each exactly as the tool printed it", factEvidenceMaxLines)
		}
		id, _, ok, echoed, incomplete, err := t.ts.ToolResultActivityContainingEvidence(intent, lines, quoted)
		if err != nil {
			return factProvenanceUnverified, 0, "the recorded tool activity could not be read, so the evidence is unverified"
		}
		if echoed {
			return factProvenanceUnverified, 0, "the quoted tool output also appears in the input of an earlier tool call of this task (a heredoc, echo, printf, or a file written and read back), and text written into a tool's input is not an observation; quote output the tool produced, not text it was given"
		}
		if incomplete {
			return factProvenanceUnverified, 0, "a line of the evidence is not in the recorded tool_result that holds the rest: every evidence line must quote that one tool output verbatim (a line under 12 characters must be a whole output line); put the command and any commentary in detail, not in evidence"
		}
		if !ok {
			return factProvenanceUnverified, 0, "evidence does not quote any line of this intent's recorded tool_result activity; quote the tool output verbatim instead of paraphrasing it"
		}
		return factProvenanceRecorded, id, ""
	}
	id, _, ok, err := t.ts.ActivityContainingEvidence(intent, lines)
	if err != nil {
		return factProvenanceUnverified, 0, "the recorded activity could not be read, so the evidence is unverified"
	}
	if !ok {
		return factProvenanceUnverified, 0, "evidence does not quote any line of this intent's recorded activity; quote the output verbatim instead of paraphrasing it"
	}
	if source == factSourceTargetResponse {
		return factProvenanceRecorded, id, ""
	}
	return factProvenanceUnverified, id, "the recorded activity does not establish the source of the quoted text"
}

// boundTrafficSnapshot is one bound traffic_ref as loaded server-side: the
// captured exchange ID and the snapshot URL recorded at bind time.
type boundTrafficSnapshot struct {
	TrafficID string
	URL       string
}

func normalizeProofHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func proofHostMatches(snapHost string, assetHosts map[string]bool, assetRootDomains []string) bool {
	if assetHosts[snapHost] {
		return true
	}
	for _, rd := range assetRootDomains {
		if snapHost == rd || strings.HasSuffix(snapHost, "."+rd) {
			return true
		}
	}
	return false
}

// findingBoundTrafficIssue verifies a finding's bound traffic server-side
// (ARTEX db.VerifyFindingProofForNode port): at least one bound snapshot must
// exist in the live capture store (exists) AND its URL host must match one of
// the finding's linked asset hosts (exact, or under a linked root domain).
// A checker error — or a nil checker when bindings exist — fails closed.
// The caller invokes this only when the finding actually has bound traffic;
// findings with no bindings keep Obsidra's existing gates (non-HTTP findings
// legitimately have no packets). An empty issue means verified.
func findingBoundTrafficIssue(snaps []boundTrafficSnapshot, assetHosts, assetRootDomains []string, exists func(trafficID string) (bool, error)) string {
	if len(snaps) == 0 {
		return ""
	}
	hostSet := map[string]bool{}
	for _, h := range assetHosts {
		if h = normalizeProofHost(h); h != "" {
			hostSet[h] = true
		}
	}
	var roots []string
	for _, rd := range assetRootDomains {
		if rd = normalizeProofHost(rd); rd != "" {
			roots = append(roots, rd)
		}
	}
	if len(hostSet) == 0 && len(roots) == 0 {
		return "finding has no linked asset with a host, so its bound traffic cannot be matched to a target (fail-closed)"
	}
	if exists == nil {
		return "traffic capture verification is unavailable (fail-closed)"
	}
	matched := false
	missingInCapture := false
	hostMismatch := false
	for _, sn := range snaps {
		tid := strings.TrimSpace(sn.TrafficID)
		if tid == "" {
			missingInCapture = true
			continue
		}
		ok, err := exists(tid)
		if err != nil {
			return fmt.Sprintf("traffic capture lookup failed for %q: %v (fail-closed)", tid, err)
		}
		if !ok {
			missingInCapture = true
			continue
		}
		snapHost := ""
		if u, perr := url.Parse(strings.TrimSpace(sn.URL)); perr == nil {
			snapHost = normalizeProofHost(u.Hostname())
		}
		if snapHost == "" || !proofHostMatches(snapHost, hostSet, roots) {
			hostMismatch = true
			continue
		}
		matched = true
		break
	}
	if matched {
		return ""
	}
	reason := "finding has no verified bound traffic_ref"
	if hostMismatch && !missingInCapture {
		reason = "bound traffic host does not match any asset of the finding"
	} else if missingInCapture {
		reason = "bound traffic_ref does not exist in this task's capture"
	}
	return reason
}

// SetTrafficProofChecker wires a live capture-store verifier used by
// prove_goal when checking a finding's bound traffic_refs. Returning an
// error fails closed (ARTEX parity). When unset, prove_goal falls back to
// the trafficURLResolver seam; with neither wired, bound-traffic
// verification is unavailable and fails closed.
func (t *ToolSet) SetTrafficProofChecker(fn func(ctx context.Context, trafficID string) (bool, error)) {
	t.trafficProofChecker = fn
}

// provenanceActivity loads one activity of THIS exploration by ID for the
// phase-2 provenance check. ActivityByIDs is exploration-scoped, so an
// activity from a linked task reads as not found. An error is returned to
// the caller, which fails closed.
func (t *ToolSet) provenanceActivity(activityID int64) (kind, detail string, found bool, err error) {
	if t.provenanceActivityFn != nil {
		return t.provenanceActivityFn(activityID)
	}
	if t.ts == nil {
		return "", "", false, errors.New("exploration store unavailable")
	}
	acts, err := t.ts.ActivityByIDs([]int64{activityID})
	if err != nil {
		return "", "", false, err
	}
	if len(acts) == 0 {
		return "", "", false, nil
	}
	return acts[0].Kind, acts[0].Detail, true, nil
}

// trafficExistsChecker builds the capture-existence check for bound
// traffic: the explicit proof checker when wired, else the URL resolver
// (resolved = the exchange exists in the capture store). Both nil yields a
// nil checker, which findingBoundTrafficIssue treats as unavailable
// (fail-closed) whenever bindings exist.
func (t *ToolSet) trafficExistsChecker(ctx context.Context) func(trafficID string) (bool, error) {
	if t.trafficProofChecker != nil {
		fn := t.trafficProofChecker
		return func(id string) (bool, error) { return fn(ctx, id) }
	}
	if t.trafficURLResolver != nil {
		resolve := t.trafficURLResolver
		return func(id string) (bool, error) { _, ok := resolve(id); return ok, nil }
	}
	return nil
}

// loadBoundTrafficProof recomputes a finding node's bound-traffic proof
// inputs from the CURRENT bindings (so a later bind_finding_traffic
// counts): bound snapshots, plus the hosts/root domains of the finding's
// linked assets. hasBindings is false when the finding has no bound
// traffic at all — including a node-only finding with no findings record —
// in which case prove_goal keeps Obsidra's existing gates. A real lookup
// error is returned for the caller to fail closed on.
func (t *ToolSet) loadBoundTrafficProof(ctx context.Context, nodeID int64) (snaps []boundTrafficSnapshot, hosts, roots []string, hasBindings bool, err error) {
	if t.boundTrafficLoaderFn != nil {
		return t.boundTrafficLoaderFn(ctx, nodeID)
	}
	if t.ts == nil || t.ts.DB() == nil {
		return nil, nil, nil, false, errors.New("exploration store unavailable")
	}
	d := t.ts.DB()
	findingID, ferr := d.FindingIDByNodeID(nodeID)
	if errors.Is(ferr, sql.ErrNoRows) {
		return nil, nil, nil, false, nil
	}
	if ferr != nil {
		return nil, nil, nil, false, ferr
	}
	ft, ferr := d.GetFindingTraffic(ctx, findingID)
	if errors.Is(ferr, db.ErrFindingNotFound) {
		return nil, nil, nil, false, nil
	}
	if ferr != nil {
		return nil, nil, nil, false, ferr
	}
	if ft == nil || len(ft.Bindings) == 0 {
		return nil, nil, nil, false, nil
	}
	for _, b := range ft.Bindings {
		snaps = append(snaps, boundTrafficSnapshot{TrafficID: b.Snapshot.SourceTrafficID, URL: b.Snapshot.URL})
	}
	f, ferr := d.GetFinding(findingID)
	if ferr != nil {
		return snaps, nil, nil, true, ferr
	}
	if f == nil {
		return snaps, nil, nil, true, fmt.Errorf("finding %d record missing", findingID)
	}
	if len(f.AssetIDs) == 0 {
		return snaps, nil, nil, true, nil
	}
	assets, ferr := d.Assets().GetByIDs(f.AssetIDs)
	if ferr != nil {
		return snaps, nil, nil, true, fmt.Errorf("load finding assets: %w", ferr)
	}
	addHost := func(h string) {
		if h = normalizeProofHost(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		if a.Type == "root_domain" {
			if rd := normalizeProofHost(a.Domain); rd != "" {
				roots = append(roots, rd)
			}
		}
		if rd := normalizeProofHost(a.RootDomain); rd != "" {
			roots = append(roots, rd)
		}
		addHost(a.Domain)
		addHost(a.IP)
		for _, bd := range a.BoundDomains {
			addHost(bd)
		}
		if a.URL != "" {
			if u, perr := url.Parse(a.URL); perr == nil {
				addHost(u.Hostname())
			}
		}
	}
	return snaps, hosts, roots, true, nil
}
