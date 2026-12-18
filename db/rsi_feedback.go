package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// RSI closed-loop lesson/skill feedback (US5 / schema v67).
//
// Lesson usage rows are upserted per (lesson, task, mode) with selection
// rank/relevance/basis/injection flag and outcome linkage. Feedback is
// deterministic: improved outcomes boost, adverse outcomes penalize, exposure
// decay keeps fresh evidence ahead; a lesson with >=3 adverse outcomes and more
// adverse than improved outcomes is automatically retired with evidence/reason.
// Operators can retire/restore any lesson; retired lessons never re-admit via
// Dreamer advice (see insertDreamerAdviceLessons).
//
// Skill routing decisions record selected/rejected skills with reasons and a
// context fingerprint; skill_usage rows can link a decision_id; effectiveness
// aggregates feed a bounded adjustment used by the agent selection helper with
// fallback to base relevance on missing/corrupt data.

const (
	lessonAdverseRetireThreshold = 3
	lessonOutcomeImproved        = "improved"
	lessonOutcomeNeutral         = "neutral"
	lessonOutcomeAdverse         = "adverse"
	lessonOutcomeUnknown         = "unknown"
	// LessonOutcomeImproved / LessonOutcomeAdverse are exported outcome labels.
	LessonOutcomeImproved = lessonOutcomeImproved
	LessonOutcomeAdverse  = lessonOutcomeAdverse

	skillOutcomeImproved = "improved"
	skillOutcomeNeutral  = "neutral"
	skillOutcomeAdverse  = "adverse"
	skillOutcomeUnknown  = "unknown"
)

var (
	// ErrLessonFeedbackInvalid marks invalid lesson feedback input.
	ErrLessonFeedbackInvalid = errors.New("invalid lesson feedback input")
	// ErrLessonNotFound marks a missing lesson.
	ErrLessonNotFound = errors.New("lesson not found")
	// ErrSkillFeedbackInvalid marks invalid skill-routing feedback input.
	ErrSkillFeedbackInvalid = errors.New("invalid skill feedback input")
)

// LessonSelection is one selected lesson entry for a bundle.
type LessonSelection struct {
	LessonID  int64
	Rank      int
	Relevance float64
	Basis     string
	Injected  bool
	// Outcome allows recording the delivery + outcome together; empty leaves the
	// existing outcome untouched on upsert.
	Outcome        string
	OutcomeRefKind string
	OutcomeRefID   *int64
}

// LessonFeedbackScore is the deterministic ranking weight for a lesson:
// improved - adverse - 0.05*exposures (bounded to [-1.0, 1.0] for ranking).
func LessonFeedbackScore(improved, adverse, exposures int) float64 {
	score := float64(improved) - float64(adverse) - 0.05*float64(exposures)
	if score > 1 {
		score = 1
	}
	if score < -1 {
		score = -1
	}
	return math.Round(score*1000) / 1000
}

// RecordLessonSelection upserts lesson usage rows for a task/mode with
// selection metadata (rank, relevance, bounded basis, injected flag). Mode
// semantics are unchanged: shadow logs without prompt changes; inject logs and
// appends; off never calls this.
func (d *DB) RecordLessonSelection(ctx context.Context, taskID int64, selections []LessonSelection, mode string) error {
	if d == nil {
		return fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if taskID <= 0 {
		return fmt.Errorf("%w: task_id must be positive", ErrLessonFeedbackInvalid)
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "shadow" && mode != "inject" {
		return fmt.Errorf("unknown lesson mode %q", mode)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for i, sel := range selections {
		if sel.LessonID <= 0 {
			continue
		}
		rank := sel.Rank
		if rank <= 0 {
			rank = i + 1
		}
		basis := strings.TrimSpace(sel.Basis)
		if basis == "" {
			basis = "selection"
		}
		if strings.ContainsRune(basis, 0) {
			return fmt.Errorf("%w: selection_basis must not contain NUL", ErrLessonFeedbackInvalid)
		}
		if utf8.RuneCountInString(basis) > 200 {
			basis = string([]rune(basis)[:200])
		}
		rel := sel.Relevance
		if math.IsNaN(rel) || math.IsInf(rel, 0) {
			rel = 0
		}
		// F6: shadow rows are never injected; only inject-mode rows count as
		// exposures for ranking/retirement (F3).
		injected := mode == "inject"
		outcome := strings.ToLower(strings.TrimSpace(sel.Outcome))
		switch outcome {
		case "", lessonOutcomeImproved, lessonOutcomeNeutral, lessonOutcomeAdverse, lessonOutcomeUnknown:
		default:
			return fmt.Errorf("%w: invalid outcome %q", ErrLessonFeedbackInvalid, sel.Outcome)
		}
		refKind := strings.TrimSpace(sel.OutcomeRefKind)
		if strings.ContainsRune(refKind, 0) || utf8.RuneCountInString(refKind) > 80 {
			return fmt.Errorf("%w: outcome_ref_kind must be control-free and <=80 characters", ErrLessonFeedbackInvalid)
		}
		used := outcome != ""
		preserveSelection := basis == "outcome"
		if _, err := tx.ExecContext(ctx, `
INSERT INTO rsi_lesson_usage(lesson_id,task_id,mode,first_seen_at,last_seen_at,selection_rank,relevance_score,selection_basis,injected,used,outcome,outcome_ref_kind,outcome_ref_id,updated_at)
VALUES($1,$2,$3,now(),now(),$4,$5,$6,$7,$8,$9,$10,$11,now())
ON CONFLICT (lesson_id,task_id,mode) DO UPDATE SET
  last_seen_at=now(),
  selection_rank=CASE WHEN $12 THEN rsi_lesson_usage.selection_rank ELSE EXCLUDED.selection_rank END,
  relevance_score=CASE WHEN $12 THEN rsi_lesson_usage.relevance_score ELSE EXCLUDED.relevance_score END,
  selection_basis=CASE WHEN $12 THEN rsi_lesson_usage.selection_basis ELSE EXCLUDED.selection_basis END,
  injected=rsi_lesson_usage.injected OR EXCLUDED.injected,
  used=rsi_lesson_usage.used OR EXCLUDED.used,
  outcome=CASE WHEN EXCLUDED.outcome <> '' THEN EXCLUDED.outcome ELSE rsi_lesson_usage.outcome END,
  outcome_provisional=CASE WHEN EXCLUDED.outcome <> '' THEN false ELSE rsi_lesson_usage.outcome_provisional END,
  outcome_ref_kind=CASE WHEN EXCLUDED.outcome <> '' THEN EXCLUDED.outcome_ref_kind ELSE rsi_lesson_usage.outcome_ref_kind END,
  outcome_ref_id=CASE WHEN EXCLUDED.outcome <> '' THEN EXCLUDED.outcome_ref_id ELSE rsi_lesson_usage.outcome_ref_id END,
  updated_at=now()`,
			sel.LessonID, taskID, mode, rank, rel, basis, injected, used, outcome, refKind, sel.OutcomeRefID, preserveSelection); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecordLessonOutcome records a task outcome for a lesson (used=true + outcome +
// optional ref) and applies the deterministic auto-retirement rule. Returns the
// lesson's current status/aggregates.
func (d *DB) RecordLessonOutcome(ctx context.Context, taskID, lessonID int64, mode, outcome, refKind string, refID *int64, actor string) (Lesson, error) {
	if d == nil {
		return Lesson{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if taskID <= 0 || lessonID <= 0 {
		return Lesson{}, fmt.Errorf("%w: task_id and lesson_id must be positive", ErrLessonFeedbackInvalid)
	}
	outcome = strings.ToLower(strings.TrimSpace(outcome))
	switch outcome {
	case lessonOutcomeImproved, lessonOutcomeNeutral, lessonOutcomeAdverse, lessonOutcomeUnknown:
	default:
		return Lesson{}, fmt.Errorf("%w: outcome must be improved, neutral, adverse or unknown", ErrLessonFeedbackInvalid)
	}
	if mode == "" {
		mode = "inject"
	}
	if mode != "shadow" && mode != "inject" {
		return Lesson{}, fmt.Errorf("%w: mode must be shadow or inject", ErrLessonFeedbackInvalid)
	}
	actor = defaultActor(actor)
	refKind = strings.TrimSpace(refKind)
	if strings.ContainsRune(refKind, 0) || utf8.RuneCountInString(refKind) > 80 {
		return Lesson{}, fmt.Errorf("%w: outcome_ref_kind must be control-free and <=80 characters", ErrLessonFeedbackInvalid)
	}
	var exists int64
	if err := d.QueryRowContext(ctx, `SELECT id FROM rsi_lessons WHERE id=$1`, lessonID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Lesson{}, fmt.Errorf("%w: lesson %d", ErrLessonNotFound, lessonID)
		}
		return Lesson{}, err
	}
	if err := d.RecordLessonSelection(ctx, taskID, []LessonSelection{{
		LessonID: lessonID, Rank: 1, Basis: "outcome",
		Outcome: outcome, OutcomeRefKind: refKind, OutcomeRefID: refID,
	}}, mode); err != nil {
		return Lesson{}, err
	}
	if mode == "shadow" {
		// F3: shadow outcomes are recorded for comparison only; they never drive
		// inject ranking or auto-retirement.
		return d.GetLesson(ctx, lessonID)
	}
	return d.evaluateLessonFeedback(ctx, lessonID, actor)
}

// evaluateLessonFeedback auto-retires a lesson when adverse >= threshold and
// adverse > improved, recording reason/evidence and audit. Restored/retired
// states are respected (already-retired rows are not re-retired).
func (d *DB) evaluateLessonFeedback(ctx context.Context, lessonID int64, actor string) (Lesson, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return Lesson{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	var baseline time.Time
	err = tx.QueryRowContext(ctx, `SELECT status, feedback_baseline_at FROM rsi_lessons WHERE id=$1 FOR UPDATE`, lessonID).Scan(&status, &baseline)
	if errors.Is(err, sql.ErrNoRows) {
		return Lesson{}, fmt.Errorf("%w: lesson %d", ErrLessonNotFound, lessonID)
	}
	if err != nil {
		return Lesson{}, err
	}
	// F1/F3/F4 baseline: only injected outcomes recorded after the lesson's
	// feedback_baseline_at count. That baseline is independent of updated_at
	// (which extraction upserts and auto-retirement advance for recency); only
	// an operator restore resets it. Shadow rows never retire a lesson.
	var adverse, improved int
	if err := tx.QueryRowContext(ctx, `SELECT
  COUNT(*) FILTER (WHERE outcome='adverse' AND NOT outcome_provisional),
  COUNT(*) FILTER (WHERE outcome='improved' AND NOT outcome_provisional)
FROM rsi_lesson_usage WHERE lesson_id=$1 AND injected AND mode='inject' AND last_seen_at > $2`, lessonID, baseline).Scan(&adverse, &improved); err != nil {
		return Lesson{}, err
	}
	if status != "retired" && adverse >= lessonAdverseRetireThreshold && adverse > improved {
		reason := fmt.Sprintf("auto-retired: %d adverse outcomes vs %d improved (threshold %d)", adverse, improved, lessonAdverseRetireThreshold)
		if _, err := tx.ExecContext(ctx, `UPDATE rsi_lessons SET status='retired', retired_reason=$2, retired_by=$3, updated_at=now() WHERE id=$1`, lessonID, reason, actor); err != nil {
			return Lesson{}, err
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: actor, Action: "lesson.auto_retire", ObjectKind: "lesson", ObjectID: fmt.Sprintf("%d", lessonID), Reason: reason,
			Before: map[string]any{"status": status}, After: map[string]any{"status": "retired", "adverse": adverse, "improved": improved},
		}); err != nil {
			return Lesson{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Lesson{}, err
	}
	return d.GetLesson(ctx, lessonID)
}

// RecordTaskLessonOutcomes associates a task-level outcome with every lesson
// usage row for that task that has no outcome yet (or overwrites when overwrite
// is true), then evaluates auto-retirement per affected lesson.
func (d *DB) RecordTaskLessonOutcomes(ctx context.Context, taskID int64, outcome, refKind string, refID *int64, actor string, overwrite bool) (int, error) {
	if d == nil {
		return 0, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	outcome = strings.ToLower(strings.TrimSpace(outcome))
	switch outcome {
	case lessonOutcomeImproved, lessonOutcomeNeutral, lessonOutcomeAdverse, lessonOutcomeUnknown:
	default:
		return 0, fmt.Errorf("%w: invalid outcome %q", ErrLessonFeedbackInvalid, outcome)
	}
	refKind = strings.TrimSpace(refKind)
	if strings.ContainsRune(refKind, 0) || utf8.RuneCountInString(refKind) > 80 {
		return 0, fmt.Errorf("%w: outcome_ref_kind must be control-free and <=80 characters", ErrLessonFeedbackInvalid)
	}
	actor = defaultActor(actor)
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT lesson_id FROM rsi_lesson_usage WHERE task_id=$1 AND injected AND ($2 OR outcome='')`, taskID, overwrite)
	if err != nil {
		return 0, err
	}
	var lessonIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		lessonIDs = append(lessonIDs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(lessonIDs) == 0 {
		return 0, nil
	}
	if _, err := d.ExecContext(ctx, `
UPDATE rsi_lesson_usage SET outcome=$2, outcome_provisional=false, outcome_ref_kind=$3, outcome_ref_id=$4, used=true, last_seen_at=now(), updated_at=now()
WHERE task_id=$1 AND injected AND ($5 OR outcome='')`, taskID, outcome, refKind, refID, overwrite); err != nil {
		return 0, err
	}
	for _, id := range lessonIDs {
		if _, err := d.evaluateLessonFeedback(ctx, id, actor); err != nil {
			return 0, err
		}
	}
	// F-L05: task-level outcome is also a production signal for skill routing
	// decisions recorded for this task (later authoritative finding outcomes
	// replace it through RecordTaskFindingLessonOutcome).
	if _, serr := d.RecordTaskSkillOutcome(ctx, taskID, outcome, actor); serr != nil {
		return len(lessonIDs), serr
	}
	return len(lessonIDs), nil
}

// RecordTaskFindingLessonOutcome records an authoritative finding-level
// disposition event and recomputes the injected lesson outcomes for its task.
//
// Precedence is tracked per finding: a later disposition replaces the previous
// outcome recorded for THAT finding (so confirmed -> false_positive and
// needs_evidence -> confirmed both correct the lesson signal). Across findings
// of one task a final adverse outcome dominates final improved outcomes, and a
// pending neutral state never erases a final outcome. Adverse verdicts that
// still await review (`provisional`, e.g. inconclusive retest or critic
// downgrade) replace the prior outcome but are not counted toward ranking or
// auto-retirement until a final disposition resolves them. The task-level
// aggregate always replaces the coarse task_terminal fallback.
//
// It returns the number of injected lesson usage rows updated and evaluates
// auto-retirement for each affected lesson after the recomputation commits.
func (d *DB) RecordTaskFindingLessonOutcome(ctx context.Context, taskID, findingID int64, outcome, refKind string, refID *int64, provisional bool, actor string) (int, error) {
	if d == nil {
		return 0, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if taskID <= 0 || findingID <= 0 {
		return 0, fmt.Errorf("%w: task_id and finding_id must be positive", ErrLessonFeedbackInvalid)
	}
	outcome = strings.ToLower(strings.TrimSpace(outcome))
	switch outcome {
	case lessonOutcomeImproved, lessonOutcomeNeutral, lessonOutcomeAdverse, lessonOutcomeUnknown:
	default:
		return 0, fmt.Errorf("%w: invalid outcome %q", ErrLessonFeedbackInvalid, outcome)
	}
	refKind = strings.TrimSpace(refKind)
	if refKind == "" || strings.ContainsRune(refKind, 0) || utf8.RuneCountInString(refKind) > 80 {
		return 0, fmt.Errorf("%w: outcome_ref_kind must be non-empty, control-free and <=80 characters", ErrLessonFeedbackInvalid)
	}
	actor = defaultActor(actor)

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	// Serialize outcome recomputation per task without blocking other tasks or
	// reusing the task-budget advisory key.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, fmt.Sprintf("rsi-lesson-outcome:%d", taskID)); err != nil {
		return 0, err
	}
	var actualTask sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&actualTask); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("%w: finding %d", ErrFindingNotFound, findingID)
		}
		return 0, err
	}
	if !actualTask.Valid || actualTask.Int64 != taskID {
		return 0, fmt.Errorf("%w: finding %d does not belong to task %d", ErrLessonFeedbackInvalid, findingID, taskID)
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO rsi_task_finding_outcomes(task_id,finding_id,outcome,provisional,ref_kind,ref_id,actor,updated_at)
VALUES($1,$2,$3,$4,$5,$6,$7,now())
ON CONFLICT (task_id,finding_id) DO UPDATE SET
  outcome=EXCLUDED.outcome,
  provisional=EXCLUDED.provisional,
  ref_kind=EXCLUDED.ref_kind,
  ref_id=EXCLUDED.ref_id,
  actor=EXCLUDED.actor,
  updated_at=now()`, taskID, findingID, outcome, provisional, refKind, refID, actor); err != nil {
		return 0, err
	}

	type outcomeCandidate struct {
		findingID   int64
		outcome     string
		provisional bool
		refKind     string
		refID       *int64
	}
	var finalAdverse, finalImproved, provisionalAdverse, neutral, firstAny *outcomeCandidate
	rows, err := tx.QueryContext(ctx, `SELECT finding_id, outcome, provisional, ref_kind, ref_id
FROM rsi_task_finding_outcomes WHERE task_id=$1 ORDER BY updated_at DESC, finding_id DESC`, taskID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var c outcomeCandidate
		var ref sql.NullInt64
		if err := rows.Scan(&c.findingID, &c.outcome, &c.provisional, &c.refKind, &ref); err != nil {
			rows.Close()
			return 0, err
		}
		if ref.Valid {
			x := ref.Int64
			c.refID = &x
		}
		if firstAny == nil {
			copy := c
			firstAny = &copy
		}
		switch {
		case !c.provisional && c.outcome == lessonOutcomeAdverse:
			if finalAdverse == nil {
				copy := c
				finalAdverse = &copy
			}
		case !c.provisional && c.outcome == lessonOutcomeImproved:
			if finalImproved == nil {
				copy := c
				finalImproved = &copy
			}
		case c.provisional && c.outcome == lessonOutcomeAdverse:
			if provisionalAdverse == nil {
				copy := c
				provisionalAdverse = &copy
			}
		case !c.provisional && c.outcome == lessonOutcomeNeutral:
			if neutral == nil {
				copy := c
				neutral = &copy
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	chosen := firstAny
	switch {
	case finalAdverse != nil:
		chosen = finalAdverse
	case finalImproved != nil:
		chosen = finalImproved
	case provisionalAdverse != nil:
		chosen = provisionalAdverse
	case neutral != nil:
		chosen = neutral
	}

	lessonRows, err := tx.QueryContext(ctx, `SELECT DISTINCT lesson_id FROM rsi_lesson_usage
WHERE task_id=$1 AND injected AND mode='inject' ORDER BY lesson_id`, taskID)
	if err != nil {
		return 0, err
	}
	var lessonIDs []int64
	for lessonRows.Next() {
		var id int64
		if err := lessonRows.Scan(&id); err != nil {
			lessonRows.Close()
			return 0, err
		}
		lessonIDs = append(lessonIDs, id)
	}
	lessonRows.Close()
	if err := lessonRows.Err(); err != nil {
		return 0, err
	}
	if chosen != nil && len(lessonIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `
UPDATE rsi_lesson_usage
   SET outcome=$2, outcome_provisional=$3, outcome_ref_kind=$4, outcome_ref_id=$5,
       used=true, last_seen_at=now(), updated_at=now()
 WHERE task_id=$1 AND injected AND mode='inject'`,
			taskID, chosen.outcome, chosen.provisional, chosen.refKind, chosen.refID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	for _, id := range lessonIDs {
		if _, err := d.evaluateLessonFeedback(ctx, id, actor); err != nil {
			return len(lessonIDs), err
		}
	}
	// F-L05: propagate the authoritative task/finding aggregate outcome to the
	// skill routing decisions recorded for this task so bounded skill feedback
	// adjustments reflect real dispositions (provisional adverse verdicts are
	// neutral until finalized).
	if chosen != nil {
		skillOutcome := chosen.outcome
		if chosen.provisional {
			skillOutcome = skillOutcomeNeutral
		}
		if _, serr := d.RecordTaskSkillOutcome(ctx, taskID, skillOutcome, actor); serr != nil {
			return len(lessonIDs), serr
		}
	}
	return len(lessonIDs), nil
}

// RecordTaskSkillOutcome attaches an authoritative task outcome to every skill
// routing decision recorded for the task (F-L05). A corrective disposition
// replaces the previous outcome so feedback adjustments follow the final state;
// each change is audited through UpdateSkillRoutingDecisionOutcome. Deciding on
// the same outcome again is a no-op. Returns the number of decisions updated.
func (d *DB) RecordTaskSkillOutcome(ctx context.Context, taskID int64, outcome, actor string) (int, error) {
	if d == nil {
		return 0, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if taskID <= 0 {
		return 0, fmt.Errorf("%w: task_id must be positive", ErrSkillFeedbackInvalid)
	}
	outcome, err := validateSkillOutcome(outcome)
	if err != nil {
		return 0, err
	}
	if outcome == "" {
		return 0, fmt.Errorf("%w: outcome is required", ErrSkillFeedbackInvalid)
	}
	rows, err := d.QueryContext(ctx, `SELECT id, outcome FROM skill_routing_decisions WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return 0, err
	}
	type decisionOutcome struct {
		id      int64
		outcome string
	}
	var decs []decisionOutcome
	for rows.Next() {
		var dc decisionOutcome
		if err := rows.Scan(&dc.id, &dc.outcome); err != nil {
			rows.Close()
			return 0, err
		}
		decs = append(decs, dc)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	updated := 0
	for _, dc := range decs {
		if dc.outcome == outcome {
			continue
		}
		if _, uerr := d.UpdateSkillRoutingDecisionOutcome(ctx, dc.id, outcome); uerr != nil {
			return updated, uerr
		}
		updated++
	}
	return updated, nil
}

// LinkSkillUsageToLatestDecision auto-links a freshly metered Skill call
// (InsertSkillUsage) to the newest routing decision for the same task and agent
// key that selected that skill (F-L05). Cross-task and cross-agent rows never
// match; an already-linked row is left untouched. Returns the linked decision id
// (0 when no matching decision exists).
func (d *DB) LinkSkillUsageToLatestDecision(ctx context.Context, usageID int64) (int64, error) {
	if d == nil || usageID <= 0 {
		return 0, fmt.Errorf("%w: usage_id must be positive", ErrSkillFeedbackInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var skill, agent string
	var taskID, decisionID sql.NullInt64
	if err := d.QueryRowContext(ctx, `SELECT skill, COALESCE(agent_key,''), task_id, decision_id FROM skill_usage WHERE id=$1`, usageID).Scan(&skill, &agent, &taskID, &decisionID); err != nil {
		return 0, err
	}
	if !taskID.Valid || taskID.Int64 <= 0 || decisionID.Valid || strings.TrimSpace(agent) == "" || strings.TrimSpace(skill) == "" {
		return 0, nil
	}
	var id int64
	err := d.QueryRowContext(ctx, `SELECT id FROM skill_routing_decisions
WHERE task_id=$1 AND agent_key=$2
  AND selected_skills @> jsonb_build_array(jsonb_build_object('skill', $3::text))
ORDER BY id DESC LIMIT 1`, taskID.Int64, agent, skill).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if err := d.LinkSkillUsageToDecision(ctx, usageID, id); err != nil {
		return 0, err
	}
	return id, nil
}

// GetLesson returns one lesson with usage/feedback aggregates.
func (d *DB) GetLesson(ctx context.Context, lessonID int64) (Lesson, error) {
	if d == nil {
		return Lesson{}, fmt.Errorf("no database")
	}
	var l Lesson
	var evidenceRaw []byte
	var lastSeen time.Time
	var usedFlag int
	err := d.QueryRowContext(ctx, `
SELECT l.id, l.kind, l.cue, l.action, COALESCE(l.category_id,0), COALESCE(l.company_id,0), l.status,
  (SELECT COUNT(*) FROM rsi_lesson_evidence e WHERE e.lesson_id=l.id AND e.withdrawn_at IS NULL),
  COALESCE((SELECT jsonb_agg(e.source_kind || ':' || e.source_id::text ||
          CASE WHEN e.detail <> '' THEN ' (' || e.detail || ')' ELSE '' END
          ORDER BY e.source_kind, e.source_id)
        FROM rsi_lesson_evidence e WHERE e.lesson_id=l.id AND e.withdrawn_at IS NULL), '[]'::jsonb),
  l.updated_at, COALESCE(l.retired_reason,''), COALESCE(l.retired_by,''),
  (SELECT COUNT(*) FROM rsi_lesson_usage u WHERE u.lesson_id=l.id AND (u.injected OR u.mode <> 'inject')),
  (SELECT COALESCE(MAX(u.last_seen_at), l.updated_at) FROM rsi_lesson_usage u WHERE u.lesson_id=l.id AND (u.injected OR u.mode <> 'inject')),
  (SELECT COUNT(*) FROM rsi_lesson_usage u WHERE u.lesson_id=l.id AND u.injected),
  (SELECT COUNT(*) FROM rsi_lesson_usage u WHERE u.lesson_id=l.id AND u.injected AND u.mode='inject' AND u.outcome='adverse' AND NOT u.outcome_provisional AND u.last_seen_at > l.feedback_baseline_at),
  (SELECT COUNT(*) FROM rsi_lesson_usage u WHERE u.lesson_id=l.id AND u.injected AND u.mode='inject' AND u.outcome='improved' AND NOT u.outcome_provisional AND u.last_seen_at > l.feedback_baseline_at),
  (SELECT COUNT(*) FROM rsi_lesson_usage u WHERE u.lesson_id=l.id AND u.injected AND u.used),
  COALESCE((SELECT MAX(u.outcome) FROM rsi_lesson_usage u WHERE u.lesson_id=l.id AND u.injected AND u.mode='inject' AND u.outcome <> '' AND u.last_seen_at > l.feedback_baseline_at), '')
FROM rsi_lessons l WHERE l.id=$1`, lessonID).Scan(
		&l.ID, &l.Kind, &l.Cue, &l.Action, &l.CategoryID, &l.CompanyID, &l.Status, &l.Support, &evidenceRaw,
		&l.UpdatedAt, &l.RetiredReason, &l.RetiredBy, &l.UsedCount, &lastSeen, &l.ExposureCount, &l.AdverseCount, &l.ImprovedCount, &usedFlag, &l.Outcome)
	if errors.Is(err, sql.ErrNoRows) {
		return Lesson{}, fmt.Errorf("%w: lesson %d", ErrLessonNotFound, lessonID)
	}
	if err != nil {
		return Lesson{}, err
	}
	logDiscarded("GetLesson evidence unmarshal", json.Unmarshal(evidenceRaw, &l.Evidence))
	l.Used = usedFlag > 0
	if !lastSeen.IsZero() {
		ls := lastSeen
		l.LastSeenAt = &ls
	}
	l.FeedbackScore = LessonFeedbackScore(l.ImprovedCount, l.AdverseCount, l.ExposureCount)
	return l, nil
}

// RetireLesson operator transition: retires a non-retired lesson with reason/audit.
func (d *DB) RetireLesson(ctx context.Context, lessonID int64, actor, reason string) (Lesson, error) {
	if d == nil {
		return Lesson{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if strings.ContainsRune(reason, 0) || reason == "" || utf8.RuneCountInString(reason) > 500 {
		return Lesson{}, fmt.Errorf("%w: reason is required (control-free, <=500 chars)", ErrLessonFeedbackInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return Lesson{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM rsi_lessons WHERE id=$1 FOR UPDATE`, lessonID).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Lesson{}, fmt.Errorf("%w: lesson %d", ErrLessonNotFound, lessonID)
		}
		return Lesson{}, err
	}
	if status == "retired" {
		return Lesson{}, fmt.Errorf("%w: lesson %d is already retired", ErrLessonFeedbackInvalid, lessonID)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE rsi_lessons SET status='retired', retired_reason=$2, retired_by=$3, updated_at=now() WHERE id=$1`, lessonID, reason, actor); err != nil {
		return Lesson{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "lesson.retire", ObjectKind: "lesson", ObjectID: fmt.Sprintf("%d", lessonID), Reason: reason,
		Before: map[string]any{"status": status}, After: map[string]any{"status": "retired"},
	}); err != nil {
		return Lesson{}, err
	}
	if err := tx.Commit(); err != nil {
		return Lesson{}, err
	}
	return d.GetLesson(ctx, lessonID)
}

// RestoreLesson operator transition: restores a retired lesson to candidate.
func (d *DB) RestoreLesson(ctx context.Context, lessonID int64, actor, reason string) (Lesson, error) {
	if d == nil {
		return Lesson{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if strings.ContainsRune(reason, 0) || utf8.RuneCountInString(reason) > 500 {
		return Lesson{}, fmt.Errorf("%w: reason must be control-free and <=500 characters", ErrLessonFeedbackInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return Lesson{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM rsi_lessons WHERE id=$1 FOR UPDATE`, lessonID).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Lesson{}, fmt.Errorf("%w: lesson %d", ErrLessonNotFound, lessonID)
		}
		return Lesson{}, err
	}
	if status != "retired" {
		return Lesson{}, fmt.Errorf("%w: lesson %d is not retired", ErrLessonFeedbackInvalid, lessonID)
	}
	// F2: restore requires live evidence; a lesson whose evidence was withdrawn
	// cannot be re-admitted until fresh evidence exists.
	var liveEvidence int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM rsi_lesson_evidence WHERE lesson_id=$1 AND withdrawn_at IS NULL`, lessonID).Scan(&liveEvidence); err != nil {
		return Lesson{}, err
	}
	if liveEvidence == 0 {
		return Lesson{}, fmt.Errorf("%w: lesson %d has no live evidence and cannot be restored", ErrLessonFeedbackInvalid, lessonID)
	}
	// Restore resets the dedicated feedback baseline: prior adverse/improved
	// history is retained for audit but no longer pins the restored lesson at
	// score -1 (F1). updated_at still records when the row changed.
	if _, err := tx.ExecContext(ctx, `UPDATE rsi_lessons SET status='candidate', retired_reason='', retired_by='', feedback_baseline_at=now(), updated_at=now() WHERE id=$1`, lessonID); err != nil {
		return Lesson{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "lesson.restore", ObjectKind: "lesson", ObjectID: fmt.Sprintf("%d", lessonID), Reason: reason,
		Before: map[string]any{"status": "retired"}, After: map[string]any{"status": "candidate"},
	}); err != nil {
		return Lesson{}, err
	}
	if err := tx.Commit(); err != nil {
		return Lesson{}, err
	}
	return d.GetLesson(ctx, lessonID)
}

// LessonListFilter selects lessons for operator views.
type LessonListFilter struct {
	Status    string
	Kind      string
	CompanyID int64
}

// ListLessons returns lessons with usage/effectiveness aggregates for operators.
func (d *DB) ListLessons(ctx context.Context, f LessonListFilter, limit int, beforeID int64) ([]Lesson, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	if s := strings.TrimSpace(f.Status); s != "" {
		switch s {
		case "candidate", "adopted", "retired":
		default:
			return nil, fmt.Errorf("%w: unknown lesson status %q", ErrLessonFeedbackInvalid, s)
		}
		args = append(args, s)
		where = append(where, fmt.Sprintf("l.status=$%d", len(args)))
	}
	if k := strings.TrimSpace(f.Kind); k != "" {
		args = append(args, k)
		where = append(where, fmt.Sprintf("l.kind=$%d", len(args)))
	}
	if f.CompanyID > 0 {
		args = append(args, f.CompanyID)
		where = append(where, fmt.Sprintf("l.company_id=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("l.id < $%d", len(args)))
	}
	args = append(args, limit)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT l.id FROM rsi_lessons l WHERE %s ORDER BY l.id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Lesson, 0, len(ids))
	for _, id := range ids {
		l, err := d.GetLesson(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// LessonUsageRow is one raw lesson usage/exposure row.
type LessonUsageRow struct {
	LessonID           int64      `json:"lesson_id"`
	TaskID             int64      `json:"task_id"`
	Mode               string     `json:"mode"`
	FirstSeenAt        time.Time  `json:"first_seen_at"`
	LastSeenAt         time.Time  `json:"last_seen_at"`
	SelectionRank      int        `json:"selection_rank"`
	RelevanceScore     float64    `json:"relevance_score"`
	SelectionBasis     string     `json:"selection_basis,omitempty"`
	Injected           bool       `json:"injected"`
	Used               bool       `json:"used"`
	Outcome            string     `json:"outcome,omitempty"`
	OutcomeProvisional bool       `json:"outcome_provisional,omitempty"`
	OutcomeRefKind     string     `json:"outcome_ref_kind,omitempty"`
	OutcomeRefID       *int64     `json:"outcome_ref_id,omitempty"`
	UpdatedAt          *time.Time `json:"updated_at,omitempty"`
}

// ListLessonUsage returns usage rows for a lesson/task (operator view).
func (d *DB) ListLessonUsage(ctx context.Context, lessonID, taskID int64, limit int) ([]LessonUsageRow, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := []string{"1=1"}
	args := []any{}
	if lessonID > 0 {
		args = append(args, lessonID)
		where = append(where, fmt.Sprintf("lesson_id=$%d", len(args)))
	}
	if taskID > 0 {
		args = append(args, taskID)
		where = append(where, fmt.Sprintf("task_id=$%d", len(args)))
	}
	args = append(args, limit)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT lesson_id,task_id,mode,first_seen_at,last_seen_at,selection_rank,relevance_score,selection_basis,injected,used,outcome,outcome_provisional,outcome_ref_kind,outcome_ref_id,updated_at
FROM rsi_lesson_usage WHERE %s ORDER BY last_seen_at DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LessonUsageRow{}
	for rows.Next() {
		var r LessonUsageRow
		var ref sql.NullInt64
		var updated sql.NullTime
		if err := rows.Scan(&r.LessonID, &r.TaskID, &r.Mode, &r.FirstSeenAt, &r.LastSeenAt, &r.SelectionRank, &r.RelevanceScore, &r.SelectionBasis, &r.Injected, &r.Used, &r.Outcome, &r.OutcomeProvisional, &r.OutcomeRefKind, &ref, &updated); err != nil {
			return nil, err
		}
		if ref.Valid {
			x := ref.Int64
			r.OutcomeRefID = &x
		}
		if updated.Valid {
			t := updated.Time
			r.UpdatedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Skill routing decisions and effectiveness ---

// SelectedSkill is one routed skill with rank/score.
type SelectedSkill struct {
	Skill string  `json:"skill"`
	Rank  int     `json:"rank"`
	Score float64 `json:"score"`
}

// RejectedSkill is one routing candidate that was not selected and why.
type RejectedSkill struct {
	Skill  string `json:"skill"`
	Reason string `json:"reason"`
}

// SkillRoutingDecision is one recorded routing decision.
type SkillRoutingDecision struct {
	ID                 int64           `json:"id"`
	TaskID             int64           `json:"task_id,omitempty"`
	ExplorationID      int64           `json:"exploration_id,omitempty"`
	IntentID           int64           `json:"intent_id,omitempty"`
	AgentKey           string          `json:"agent_key,omitempty"`
	ContextFingerprint string          `json:"context_fingerprint"`
	SelectedSkills     json.RawMessage `json:"selected_skills"`
	RejectedSkills     json.RawMessage `json:"rejected_skills"`
	Outcome            string          `json:"outcome,omitempty"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

// SkillRoutingDecisionInput records a routing decision. When RecordUsage is true
// one skill_usage row per selected skill is inserted with decision_id linkage.
type SkillRoutingDecisionInput struct {
	TaskID             int64
	ExplorationID      int64
	IntentID           int64
	AgentKey           string
	Context            string
	ContextFingerprint string
	Selected           []SelectedSkill
	Rejected           []RejectedSkill
	Outcome            string
	RecordUsage        bool
}

var skillFingerprintRE = regexp.MustCompile(`^ctx:[0-9a-f]{32}$`)

// SkillContextFingerprint hashes normalized routing context (class/host/route/
// summary) so raw context text is never stored in decisions.
func SkillContextFingerprint(context string) string {
	norm := strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(context))), " ")
	if norm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(norm))
	return "ctx:" + hex.EncodeToString(sum[:16])
}

func validateSkillOutcome(outcome string) (string, error) {
	outcome = strings.ToLower(strings.TrimSpace(outcome))
	switch outcome {
	case "", skillOutcomeImproved, skillOutcomeNeutral, skillOutcomeAdverse, skillOutcomeUnknown:
		return outcome, nil
	}
	return "", fmt.Errorf("%w: outcome must be improved, neutral, adverse or unknown", ErrSkillFeedbackInvalid)
}

// RecordSkillRoutingDecision records selected/rejected skills with context
// fingerprint, plus optional skill_usage linkage rows.
func (d *DB) RecordSkillRoutingDecision(ctx context.Context, in SkillRoutingDecisionInput) (SkillRoutingDecision, error) {
	if d == nil {
		return SkillRoutingDecision{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	outcome, err := validateSkillOutcome(in.Outcome)
	if err != nil {
		return SkillRoutingDecision{}, err
	}
	if len(in.Selected) > 20 || len(in.Rejected) > 50 {
		return SkillRoutingDecision{}, fmt.Errorf("%w: too many skills in decision", ErrSkillFeedbackInvalid)
	}
	seenSel := map[string]bool{}
	for i := range in.Selected {
		s := &in.Selected[i]
		s.Skill = strings.TrimSpace(s.Skill)
		if s.Skill == "" || len(s.Skill) > 160 || seenSel[s.Skill] {
			return SkillRoutingDecision{}, fmt.Errorf("%w: invalid or duplicate selected skill", ErrSkillFeedbackInvalid)
		}
		seenSel[s.Skill] = true
		if s.Rank <= 0 {
			s.Rank = i + 1
		}
		if math.IsNaN(s.Score) || math.IsInf(s.Score, 0) {
			return SkillRoutingDecision{}, fmt.Errorf("%w: selected skill score must be finite", ErrSkillFeedbackInvalid)
		}
	}
	seenRej := map[string]bool{}
	for i := range in.Rejected {
		r := &in.Rejected[i]
		r.Skill = strings.TrimSpace(r.Skill)
		r.Reason = strings.TrimSpace(r.Reason)
		if r.Skill == "" || len(r.Skill) > 160 || r.Reason == "" || len(r.Reason) > 120 {
			return SkillRoutingDecision{}, fmt.Errorf("%w: rejected skill entries require skill and reason (<=120 chars)", ErrSkillFeedbackInvalid)
		}
		if strings.ContainsRune(r.Reason, 0) || strings.ContainsRune(r.Skill, 0) {
			return SkillRoutingDecision{}, fmt.Errorf("%w: rejected skill entries must not contain NUL", ErrSkillFeedbackInvalid)
		}
		if seenRej[r.Skill] {
			return SkillRoutingDecision{}, fmt.Errorf("%w: duplicate rejected skill %q", ErrSkillFeedbackInvalid, r.Skill)
		}
		seenRej[r.Skill] = true
	}
	if in.ContextFingerprint == "" {
		in.ContextFingerprint = SkillContextFingerprint(in.Context)
	}
	// F8: caller-supplied fingerprints must be hashed ctx: values, never raw
	// context text (prevents sentinel/raw context persistence).
	if in.ContextFingerprint != "" && !skillFingerprintRE.MatchString(in.ContextFingerprint) {
		return SkillRoutingDecision{}, fmt.Errorf("%w: context_fingerprint must be a hashed ctx:<32 hex> value", ErrSkillFeedbackInvalid)
	}
	agentKey := strings.TrimSpace(in.AgentKey)
	if len(agentKey) > 120 {
		return SkillRoutingDecision{}, fmt.Errorf("%w: agent key too long", ErrSkillFeedbackInvalid)
	}
	selJSON, _ := json.Marshal(in.Selected)
	rejJSON, _ := json.Marshal(in.Rejected)
	if len(selJSON) > 16<<10 || len(rejJSON) > 32<<10 {
		return SkillRoutingDecision{}, fmt.Errorf("%w: decision payload too large", ErrSkillFeedbackInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return SkillRoutingDecision{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var taskArg, expArg, intentArg any
	if in.TaskID > 0 {
		taskArg = in.TaskID
	}
	if in.ExplorationID > 0 {
		expArg = in.ExplorationID
	}
	if in.IntentID > 0 {
		intentArg = in.IntentID
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO skill_routing_decisions(task_id,exploration_id,intent_id,agent_key,context_fingerprint,selected_skills,rejected_skills,outcome)
VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8) RETURNING id`,
		taskArg, expArg, intentArg, agentKey, in.ContextFingerprint, string(selJSON), string(rejJSON), outcome).Scan(&id); err != nil {
		return SkillRoutingDecision{}, err
	}
	if in.RecordUsage {
		for _, s := range in.Selected {
			if _, err := tx.ExecContext(ctx, `INSERT INTO skill_usage(skill,agent_key,task_id,exploration_id,intent_id,args_len,found,decision_id)
VALUES($1,$2,$3,$4,$5,0,true,$6)`, s.Skill, agentKey, taskArg, expArg, intentArg, id); err != nil {
				return SkillRoutingDecision{}, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return SkillRoutingDecision{}, err
	}
	return d.GetSkillRoutingDecision(ctx, id)
}

func scanSkillRoutingDecision(sc interface{ Scan(...any) error }) (SkillRoutingDecision, error) {
	var d SkillRoutingDecision
	var sel, rej []byte
	err := sc.Scan(&d.ID, &d.TaskID, &d.ExplorationID, &d.IntentID, &d.AgentKey, &d.ContextFingerprint, &sel, &rej, &d.Outcome, &d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return d, err
	}
	d.SelectedSkills = json.RawMessage(sel)
	d.RejectedSkills = json.RawMessage(rej)
	return d, nil
}

const skillDecisionCols = `id,COALESCE(task_id,0),COALESCE(exploration_id,0),COALESCE(intent_id,0),agent_key,context_fingerprint,selected_skills,rejected_skills,outcome,created_at,updated_at`

// GetSkillRoutingDecision returns one decision.
func (d *DB) GetSkillRoutingDecision(ctx context.Context, id int64) (SkillRoutingDecision, error) {
	var dec SkillRoutingDecision
	err := d.QueryRowContext(ctx, `SELECT `+skillDecisionCols+` FROM skill_routing_decisions WHERE id=$1`, id).
		Scan(&dec.ID, &dec.TaskID, &dec.ExplorationID, &dec.IntentID, &dec.AgentKey, &dec.ContextFingerprint, &dec.SelectedSkills, &dec.RejectedSkills, &dec.Outcome, &dec.CreatedAt, &dec.UpdatedAt)
	return dec, err
}

// ListSkillRoutingDecisions lists decisions newest first (all agents).
func (d *DB) ListSkillRoutingDecisions(ctx context.Context, taskID int64, limit int, beforeID int64) ([]SkillRoutingDecision, bool, error) {
	return d.ListSkillRoutingDecisionsForAgent(ctx, taskID, "", limit, beforeID)
}

// ListSkillRoutingDecisionsForAgent lists decisions newest first, optionally
// filtered by task and/or agent_key (F10).
func (d *DB) ListSkillRoutingDecisionsForAgent(ctx context.Context, taskID int64, agentKey string, limit int, beforeID int64) ([]SkillRoutingDecision, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := []string{"1=1"}
	args := []any{}
	if taskID > 0 {
		args = append(args, taskID)
		where = append(where, fmt.Sprintf("task_id=$%d", len(args)))
	}
	if ak := strings.TrimSpace(agentKey); ak != "" {
		args = append(args, ak)
		where = append(where, fmt.Sprintf("agent_key=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT id FROM skill_routing_decisions WHERE %s ORDER BY id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, false, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(ids) > limit
	if hasMore {
		ids = ids[:limit]
	}
	out := make([]SkillRoutingDecision, 0, len(ids))
	for _, id := range ids {
		dec, err := d.GetSkillRoutingDecision(ctx, id)
		if err != nil {
			return nil, false, err
		}
		out = append(out, dec)
	}
	return out, hasMore, nil
}

// UpdateSkillRoutingDecisionOutcome attaches an outcome to a decision with
// audit (F8) in one transaction; an audit failure rolls back the change.
func (d *DB) UpdateSkillRoutingDecisionOutcome(ctx context.Context, id int64, outcome string) (SkillRoutingDecision, error) {
	if d == nil {
		return SkillRoutingDecision{}, fmt.Errorf("no database")
	}
	outcome, err := validateSkillOutcome(outcome)
	if err != nil {
		return SkillRoutingDecision{}, err
	}
	if outcome == "" {
		return SkillRoutingDecision{}, fmt.Errorf("%w: outcome is required", ErrSkillFeedbackInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return SkillRoutingDecision{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var prev string
	if err := tx.QueryRowContext(ctx, `SELECT outcome FROM skill_routing_decisions WHERE id=$1 FOR UPDATE`, id).Scan(&prev); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SkillRoutingDecision{}, fmt.Errorf("%w: decision %d not found", ErrSkillFeedbackInvalid, id)
		}
		return SkillRoutingDecision{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE skill_routing_decisions SET outcome=$2, updated_at=now() WHERE id=$1`, id, outcome); err != nil {
		return SkillRoutingDecision{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: defaultActor(""), Action: "skill_routing.outcome", ObjectKind: "skill_routing_decision", ObjectID: fmt.Sprintf("%d", id), Before: map[string]any{"outcome": prev}, After: map[string]any{"outcome": outcome}}); err != nil {
		return SkillRoutingDecision{}, err
	}
	if err := tx.Commit(); err != nil {
		return SkillRoutingDecision{}, err
	}
	return d.GetSkillRoutingDecision(ctx, id)
}

// LinkSkillUsageToDecision attaches a recent skill_usage row for skill/task to a
// routing decision (used by metered skill calls to close the loop).
func (d *DB) LinkSkillUsageToDecision(ctx context.Context, usageID, decisionID int64) error {
	if d == nil || usageID <= 0 || decisionID <= 0 {
		return fmt.Errorf("%w: usage_id and decision_id must be positive", ErrSkillFeedbackInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var uTask, uDecision sql.NullInt64
	var uAgent string
	if err := tx.QueryRowContext(ctx, `SELECT task_id, agent_key, decision_id FROM skill_usage WHERE id=$1 FOR UPDATE`, usageID).Scan(&uTask, &uAgent, &uDecision); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: skill usage %d not found", ErrSkillFeedbackInvalid, usageID)
		}
		return err
	}
	if uDecision.Valid && uDecision.Int64 != decisionID {
		return fmt.Errorf("%w: skill usage %d is already linked to decision %d", ErrSkillFeedbackInvalid, usageID, uDecision.Int64)
	}
	var dTask sql.NullInt64
	var dAgent string
	if err := tx.QueryRowContext(ctx, `SELECT task_id, agent_key FROM skill_routing_decisions WHERE id=$1`, decisionID).Scan(&dTask, &dAgent); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: routing decision %d not found", ErrSkillFeedbackInvalid, decisionID)
		}
		return err
	}
	// F7: usage and decision must belong to the same task/agent context; reject
	// cross-task/cross-agent linking and never overwrite a different link.
	if uTask.Valid && dTask.Valid && uTask.Int64 != dTask.Int64 {
		return fmt.Errorf("%w: skill usage task does not match decision task", ErrSkillFeedbackInvalid)
	}
	if uTask.Valid != dTask.Valid {
		return fmt.Errorf("%w: skill usage and decision task context mismatch", ErrSkillFeedbackInvalid)
	}
	if strings.TrimSpace(uAgent) != "" && strings.TrimSpace(dAgent) != "" && strings.TrimSpace(uAgent) != strings.TrimSpace(dAgent) {
		return fmt.Errorf("%w: skill usage agent does not match decision agent", ErrSkillFeedbackInvalid)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE skill_usage SET decision_id=$2 WHERE id=$1`, usageID, decisionID); err != nil {
		return err
	}
	return tx.Commit()
}

// SkillEffectiveness is the per-skill operator aggregate.
type SkillEffectiveness struct {
	Skill      string         `json:"skill"`
	Decisions  int            `json:"decisions"`
	Selected   int            `json:"selected"`
	Rejected   int            `json:"rejected"`
	Calls      int            `json:"calls"`
	FoundCalls int            `json:"found_calls"`
	Outcomes   map[string]int `json:"outcomes"`
	Score      float64        `json:"score"`
}

// SkillEffectivenessForOperator aggregates routing decisions + skill_usage calls
// per skill and computes a bounded deterministic score (improved - adverse) /
// max(1, decisions with outcome), clamped to [-1,1].
func (d *DB) SkillEffectivenessForOperator(ctx context.Context, agentKey string, limit int) ([]SkillEffectiveness, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	agentKey = strings.TrimSpace(agentKey)
	bySkill := map[string]*SkillEffectiveness{}
	get := func(skill string) *SkillEffectiveness {
		if bySkill[skill] == nil {
			bySkill[skill] = &SkillEffectiveness{Skill: skill, Outcomes: map[string]int{}}
		}
		return bySkill[skill]
	}
	// Decisions (bounded read) -> selected/rejected counts + outcomes per skill.
	rows, err := d.QueryContext(ctx, `SELECT selected_skills, rejected_skills, outcome FROM skill_routing_decisions
WHERE ($1 = '' OR agent_key=$1) ORDER BY id DESC LIMIT 5000`, agentKey)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var selRaw, rejRaw []byte
		var outcome string
		if err := rows.Scan(&selRaw, &rejRaw, &outcome); err != nil {
			rows.Close()
			return nil, err
		}
		var sel []SelectedSkill
		if json.Unmarshal(selRaw, &sel) == nil {
			for _, s := range sel {
				e := get(s.Skill)
				e.Decisions++
				e.Selected++
				if outcome != "" {
					e.Outcomes[outcome]++
				}
			}
		}
		var rej []RejectedSkill
		if json.Unmarshal(rejRaw, &rej) == nil {
			for _, r := range rej {
				e := get(r.Skill)
				e.Decisions++
				e.Rejected++
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Usage calls.
	urows, err := d.QueryContext(ctx, `SELECT skill, COUNT(*), COUNT(*) FILTER (WHERE found) FROM skill_usage
WHERE ($1 = '' OR agent_key=$1) GROUP BY skill`, agentKey)
	if err != nil {
		return nil, err
	}
	for urows.Next() {
		var skill string
		var calls, found int
		if err := urows.Scan(&skill, &calls, &found); err != nil {
			urows.Close()
			return nil, err
		}
		e := get(skill)
		e.Calls = calls
		e.FoundCalls = found
	}
	urows.Close()
	if err := urows.Err(); err != nil {
		return nil, err
	}
	out := make([]SkillEffectiveness, 0, len(bySkill))
	for _, e := range bySkill {
		withOutcome := 0
		for _, n := range e.Outcomes {
			withOutcome += n
		}
		if withOutcome > 0 {
			e.Score = math.Round(float64(e.Outcomes[skillOutcomeImproved]-e.Outcomes[skillOutcomeAdverse])/float64(withOutcome)*1000) / 1000
		}
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Selected != out[j].Selected {
			return out[i].Selected > out[j].Selected
		}
		if out[i].Calls != out[j].Calls {
			return out[i].Calls > out[j].Calls
		}
		return out[i].Skill < out[j].Skill
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// SkillFeedbackAdjustments returns a bounded per-skill adjustment in [-0.2,0.2]
// derived from decision outcomes; missing/corrupt data yields an empty map so
// callers fall back to base relevance.
func (d *DB) SkillFeedbackAdjustments(ctx context.Context, agentKey string) map[string]float64 {
	out, _ := d.SkillFeedbackAdjustmentsChecked(ctx, agentKey)
	return out
}

// SkillFeedbackAdjustmentsChecked is SkillFeedbackAdjustments with the read
// error surfaced so callers can mark fallback (F9) instead of silently treating
// a DB error as "no feedback".
func (d *DB) SkillFeedbackAdjustmentsChecked(ctx context.Context, agentKey string) (map[string]float64, error) {
	out := map[string]float64{}
	if d == nil {
		return out, fmt.Errorf("no database")
	}
	rows, err := d.QueryContext(ctx, `SELECT selected_skills, outcome FROM skill_routing_decisions WHERE outcome <> '' AND ($1 = '' OR agent_key=$1) ORDER BY id DESC LIMIT 1000`, strings.TrimSpace(agentKey))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	type agg struct{ improved, adverse, total int }
	counts := map[string]*agg{}
	for rows.Next() {
		var raw []byte
		var outcome string
		if err := rows.Scan(&raw, &outcome); err != nil {
			continue
		}
		var sel []SelectedSkill
		if json.Unmarshal(raw, &sel) != nil {
			continue
		}
		for _, s := range sel {
			a := counts[s.Skill]
			if a == nil {
				a = &agg{}
				counts[s.Skill] = a
			}
			a.total++
			switch outcome {
			case skillOutcomeImproved:
				a.improved++
			case skillOutcomeAdverse:
				a.adverse++
			}
		}
	}
	for skill, a := range counts {
		if a.total == 0 {
			continue
		}
		adj := 0.2 * float64(a.improved-a.adverse) / float64(a.total)
		if adj > 0.2 {
			adj = 0.2
		}
		if adj < -0.2 {
			adj = -0.2
		}
		out[skill] = math.Round(adj*1000) / 1000
	}
	if err := rows.Err(); err != nil {
		return map[string]float64{}, err
	}
	return out, nil
}

// findingStatusLessonOutcome maps a finding disposition status to a lesson
// outcome for T082 association. Confirmed/fixed/resolved support the lesson;
// false_positive/ignored/duplicate/risk_accepted are adjudicated negatives.
// needs_evidence/needs_review are pending triage states: they are recorded as
// neutral so they never count as lesson failures or drive auto-retirement, and
// a later final disposition replaces them. Unknown/unclassified states return
// "" (no-op).
func findingStatusLessonOutcome(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case FindingConfirmed, FindingFixed, FindingResolved:
		return lessonOutcomeImproved
	case FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted:
		return lessonOutcomeAdverse
	case FindingNeedsEvidence, FindingNeedsReview:
		return lessonOutcomeNeutral
	default:
		return ""
	}
}

// retestVerdictLessonOutcome maps a completed retest verdict to a lesson
// outcome: fixed/reproduced support the lesson; inconclusive weakens it.
func retestVerdictLessonOutcome(verdict string) string {
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case "fixed", "reproduced":
		return lessonOutcomeImproved
	case "inconclusive":
		return lessonOutcomeAdverse
	default:
		return ""
	}
}

// associateFindingLessonOutcome best-effort associates a finding/retest outcome
// with the injected lessons of its task (T082). It runs after the finding write
// commits (never inside the finding transaction) and failures are logged, never
// rolled back into the finding decision. Tests exercise the durable DB row; the
// outcome precedence lives in RecordTaskFindingLessonOutcome.
func (d *DB) associateFindingLessonOutcome(ctx context.Context, findingID int64, outcome, refKind string, refID *int64, actor string, provisional bool) {
	if d == nil || findingID <= 0 || outcome == "" {
		return
	}
	var taskID sql.NullInt64
	if err := d.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil || !taskID.Valid || taskID.Int64 <= 0 {
		return
	}
	_, _ = d.RecordTaskFindingLessonOutcome(ctx, taskID.Int64, findingID, outcome, refKind, refID, provisional, actor)
}
