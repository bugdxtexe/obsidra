package agent

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"obsidra/db"
)

// Skill routing feedback (US5). Visibility is a hard pre-filter: a skill that
// is not visible/eligible can never be selected, regardless of prior feedback.
// Feedback adjustments are bounded to [-0.2, 0.2] and missing/corrupt data
// falls back to base relevance ordering. Off/shadow/inject lesson modes are
// untouched here (this only ranks/records skill routing decisions).

// SkillRoutingResult is the outcome of one feedback-adjusted routing decision.
type SkillRoutingResult struct {
	Selected       []string           `json:"selected"`
	SelectedDetail []db.SelectedSkill `json:"selected_detail,omitempty"`
	Rejected       []db.RejectedSkill `json:"rejected,omitempty"`
	DecisionID     int64              `json:"decision_id,omitempty"`
	Fallback       bool               `json:"fallback,omitempty"`
}

// RankSkillCandidates applies visibility pre-filtering + bounded feedback to a
// base-ordered candidate list. nil visible map means visibility is unknown
// (legacy callers) and no candidate is filtered; a non-nil map treats only true
// entries as eligible. base order is the deterministic tie-break.
func RankSkillCandidates(base []string, visible map[string]bool, feedback map[string]float64, maxSkills int) ([]string, []db.SelectedSkill, []db.RejectedSkill) {
	if maxSkills <= 0 {
		maxSkills = 2
	}
	type cand struct {
		skill   string
		baseIdx int
		base    float64
		score   float64
		visible bool
	}
	seen := map[string]bool{}
	cands := make([]cand, 0, len(base))
	for i, raw := range base {
		slug := strings.TrimSpace(raw)
		if slug == "" || seen[slug] {
			continue
		}
		seen[slug] = true
		vis := true
		if visible != nil {
			vis = visible[slug]
		}
		// Base relevance is spaced 0.15 per rank so bounded feedback (±0.2) can
		// nudge adjacent candidates, while order remains deterministic.
		baseScore := 1.0 - 0.15*float64(i)
		if baseScore < 0.05 {
			baseScore = 0.05
		}
		adj := 0.0
		if feedback != nil {
			if f, ok := feedback[slug]; ok && f == f { // NaN guard
				adj = f
				if adj > 0.2 {
					adj = 0.2
				}
				if adj < -0.2 {
					adj = -0.2
				}
			}
		}
		cands = append(cands, cand{skill: slug, baseIdx: i, base: baseScore, score: baseScore + adj, visible: vis})
	}
	rejected := []db.RejectedSkill{}
	eligible := make([]cand, 0, len(cands))
	for _, c := range cands {
		if !c.visible {
			rejected = append(rejected, db.RejectedSkill{Skill: c.skill, Reason: "not_visible"})
			continue
		}
		eligible = append(eligible, c)
	}
	sort.SliceStable(eligible, func(i, j int) bool {
		if eligible[i].score != eligible[j].score {
			return eligible[i].score > eligible[j].score
		}
		if eligible[i].baseIdx != eligible[j].baseIdx {
			return eligible[i].baseIdx < eligible[j].baseIdx
		}
		return eligible[i].skill < eligible[j].skill
	})
	if len(eligible) > maxSkills {
		for _, c := range eligible[maxSkills:] {
			rejected = append(rejected, db.RejectedSkill{Skill: c.skill, Reason: "lower_rank"})
		}
		eligible = eligible[:maxSkills]
	}
	selected := make([]string, 0, len(eligible))
	detail := make([]db.SelectedSkill, 0, len(eligible))
	for i, c := range eligible {
		selected = append(selected, c.skill)
		detail = append(detail, db.SelectedSkill{Skill: c.skill, Rank: i + 1, Score: c.score})
	}
	return selected, detail, rejected
}

// SelectSkillsForIntentWithFeedback selects skills for an intent using the
// worker's current visibility gate + DB feedback adjustments, records the
// decision when a DB is available, and falls back to base ordering on any
// feedback/DB error (never blocking routing).
func (t *ToolSet) SelectSkillsForIntentWithFeedback(ctx context.Context, vulnClass, summary string, maxSkills int) SkillRoutingResult {
	if maxSkills <= 0 {
		maxSkills = 2
	}
	base := SelectSkillsForIntent(vulnClass, summary, maxSkills*4)
	var visible map[string]bool
	if t != nil {
		visible = t.currentVisibleSkills()
	}
	feedback := map[string]float64{}
	fallback := false
	var rawDB *db.DB
	// Routing decisions and the usage ledger must use the same agent key.
	// Workers run under slot labels (work#1..work#8) while Skill calls are
	// metered under the canonical agent key ("worker"); keeping work#N here
	// made decision_id linkage and feedback adjustments never match.
	agentKey := ""
	if t != nil {
		agentKey = strings.TrimSpace(t.worker)
		if strings.HasPrefix(agentKey, "work#") {
			agentKey = "worker"
		}
	}
	if t != nil && t.ts != nil && t.ts.DB() != nil {
		rawDB = t.ts.DB()
		f, ferr := rawDB.SkillFeedbackAdjustmentsChecked(ctx, agentKey)
		if ferr != nil {
			// F9: a feedback read error is an explicit base-relevance fallback.
			fallback = true
		} else {
			feedback = f
		}
	}
	selected, detail, rejected := RankSkillCandidates(base, visible, feedback, maxSkills)
	res := SkillRoutingResult{Selected: selected, SelectedDetail: detail, Rejected: rejected, Fallback: fallback}
	if rawDB != nil && t.ts != nil {
		ctxKey := strings.TrimSpace(vulnClass) + " " + strings.TrimSpace(summary)
		dec, err := rawDB.RecordSkillRoutingDecision(ctx, db.SkillRoutingDecisionInput{
			TaskID: t.taskID, ExplorationID: t.ts.ID(), AgentKey: agentKey,
			Context: ctxKey, ContextFingerprint: db.SkillContextFingerprint(ctxKey),
			Selected: detail, Rejected: rejected,
		})
		if err == nil {
			res.DecisionID = dec.ID
		} else {
			res.Fallback = true
		}
	}
	return res
}

// routeWorkerSkillsBlockWithFeedback is the worker-prompt integration (T084):
// it selects skills through the feedback-aware, visibility-filtered path (which
// records a skill routing decision when a DB is available), renders the same
// digest block as routeWorkerSkillsBlockWithOverlays, and falls back to base
// catalog routing when no DB/feedback is available. Overlays are applied only
// after selection, so invisible/disabled skills are never routed or overlaid.
func routeWorkerSkillsBlockWithFeedback(ctx context.Context, intent *db.Node, visible map[string]bool, overlays map[string]string, tsx *ToolSet) string {
	if intent == nil {
		return ""
	}
	var payload struct {
		Summary string `json:"summary"`
		EV      struct {
			Class string `json:"class"`
		} `json:"ev"`
	}
	_ = json.Unmarshal(intent.Payload, &payload)
	var slugs []string
	if tsx != nil && tsx.ts != nil && tsx.ts.DB() != nil {
		res := tsx.SelectSkillsForIntentWithFeedback(ctx, payload.EV.Class, payload.Summary, 2)
		slugs = res.Selected
	} else {
		slugs = filterVisibleSkills(SelectSkillsForIntent(payload.EV.Class, payload.Summary, 2), visible)
	}
	return renderWorkerSkillsBlock(slugs, overlays)
}
