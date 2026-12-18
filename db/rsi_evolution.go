package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Evolution-plane foundation (RSI Slice 1, shadow-only).
//
// This file is storage and accounting only: a capability snapshot aggregates
// existing research tables, and a strategy-candidate registry records proposals
// with an explicit governed lifecycle. Nothing consumes a candidate to change
// prompts, skills, tools, guard policies or scope. Promotion/rollback are
// recorded decisions; applying a candidate is out of scope for this slice.

const (
	CandidateStatusProposed    = "proposed"
	CandidateStatusBenchmarked = "benchmarked"
	CandidateStatusShadow      = "shadow"
	CandidateStatusPromoted    = "promoted"
	CandidateStatusRejected    = "rejected"
	CandidateStatusRolledBack  = "rolled_back"
)

var candidateStatuses = map[string]bool{
	CandidateStatusProposed:    true,
	CandidateStatusBenchmarked: true,
	CandidateStatusShadow:      true,
	CandidateStatusPromoted:    true,
	CandidateStatusRejected:    true,
	CandidateStatusRolledBack:  true,
}

// candidateTransitions is the complete allowed state machine. A candidate
// cannot skip evaluation stages, and terminal states cannot be re-entered.
var candidateTransitions = map[string]map[string]bool{
	CandidateStatusProposed: {
		CandidateStatusBenchmarked: true,
		CandidateStatusRejected:    true,
	},
	CandidateStatusBenchmarked: {
		CandidateStatusShadow:   true,
		CandidateStatusRejected: true,
	},
	CandidateStatusShadow: {
		CandidateStatusPromoted: true,
		CandidateStatusRejected: true,
	},
	CandidateStatusPromoted: {
		CandidateStatusRolledBack: true,
	},
}

var (
	// ErrInvalidCandidateTransition marks a forbidden lifecycle move (or an
	// unknown target status); the wrapped message names from and to.
	ErrInvalidCandidateTransition = errors.New("invalid strategy candidate transition")
	// ErrStrategyCandidateNotFound marks a transition against a missing id.
	ErrStrategyCandidateNotFound = errors.New("strategy candidate not found")
	// ErrInvalidStrategyCandidate marks rejected candidate input (validation).
	ErrInvalidStrategyCandidate = errors.New("invalid strategy candidate")
	// ErrBenchmarkEvidenceRequired marks a shadow/promotion move attempted
	// before any benchmark reference was recorded on the candidate.
	ErrBenchmarkEvidenceRequired = errors.New("benchmark evidence required")
)

// ValidCandidateStatus reports whether status is a known candidate state.
func ValidCandidateStatus(status string) bool {
	return candidateStatuses[strings.TrimSpace(status)]
}

const (
	candidateTitleMax      = 200
	candidateTargetMax     = 200
	candidateHypothesisMax = 2000
	candidateNotesMax      = 2000
	candidateActorMax      = 120
	candidateJSONMaxBytes  = 64 << 10
)

// StrategyCandidate is one recorded strategy proposal. Patch and BenchmarkRefs
// hold JSON exactly as stored; nothing in this package executes them.
type StrategyCandidate struct {
	ID             int64           `json:"id"`
	Title          string          `json:"title"`
	Target         string          `json:"target"`
	Hypothesis     string          `json:"hypothesis"`
	Patch          json.RawMessage `json:"patch"`
	Status         string          `json:"status"`
	BenchmarkRefs  json.RawMessage `json:"benchmark_refs"`
	BenchmarkNotes string          `json:"benchmark_notes"`
	// BenchmarkEvidence is a derived, additive read block; it is never stored on
	// the candidate row (the frozen snapshots live in rsi_candidate_evidence_snapshots).
	BenchmarkEvidence *BenchmarkEvidence `json:"benchmark_evidence,omitempty"`
	CreatedBy         string             `json:"created_by"`
	DecidedBy         string             `json:"decided_by"`
	DecisionNote      string             `json:"decision_note"`
	CreatedAt         time.Time          `json:"created_at"`
	UpdatedAt         time.Time          `json:"updated_at"`
}

func normalizeCandidateJSON(raw json.RawMessage, def string, first byte, maxBytes int) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage(def), nil
	}
	if len(trimmed) > maxBytes {
		return nil, fmt.Errorf("JSON field exceeds %d bytes", maxBytes)
	}
	if trimmed[0] != first || !json.Valid(trimmed) {
		kind := "object"
		if first == '[' {
			kind = "array"
		}
		return nil, fmt.Errorf("JSON field must be a valid %s", kind)
	}
	return json.RawMessage(trimmed), nil
}

// validateStrategyCandidate normalizes and checks a new candidate. New rows
// always start proposed; callers cannot create one already promoted.
func validateStrategyCandidate(c *StrategyCandidate) error {
	c.Title = strings.TrimSpace(c.Title)
	c.Target = strings.TrimSpace(c.Target)
	c.Hypothesis = strings.TrimSpace(c.Hypothesis)
	c.BenchmarkNotes = strings.TrimSpace(c.BenchmarkNotes)
	c.CreatedBy = strings.TrimSpace(c.CreatedBy)

	if c.Title == "" || utf8.RuneCountInString(c.Title) > candidateTitleMax {
		return fmt.Errorf("title must be 1..%d characters", candidateTitleMax)
	}
	if c.Target == "" || utf8.RuneCountInString(c.Target) > candidateTargetMax {
		return fmt.Errorf("target must be 1..%d characters", candidateTargetMax)
	}
	if c.Hypothesis == "" || utf8.RuneCountInString(c.Hypothesis) > candidateHypothesisMax {
		return fmt.Errorf("hypothesis must be 1..%d characters", candidateHypothesisMax)
	}
	if utf8.RuneCountInString(c.BenchmarkNotes) > candidateNotesMax {
		return fmt.Errorf("benchmark_notes must be at most %d characters", candidateNotesMax)
	}
	if utf8.RuneCountInString(c.CreatedBy) > candidateActorMax {
		return fmt.Errorf("created_by must be at most %d characters", candidateActorMax)
	}
	if c.Status != "" && c.Status != CandidateStatusProposed {
		return fmt.Errorf("new strategy candidate must start %q, got %q", CandidateStatusProposed, c.Status)
	}
	c.Status = CandidateStatusProposed

	patch, err := normalizeCandidateJSON(c.Patch, "{}", '{', candidateJSONMaxBytes)
	if err != nil {
		return fmt.Errorf("patch: %w", err)
	}
	c.Patch = patch
	refs, err := normalizeCandidateJSON(c.BenchmarkRefs, "[]", '[', candidateJSONMaxBytes)
	if err != nil {
		return fmt.Errorf("benchmark_refs: %w", err)
	}
	c.BenchmarkRefs = refs
	return nil
}

func scanStrategyCandidate(sc interface{ Scan(...any) error }) (StrategyCandidate, error) {
	var c StrategyCandidate
	var patch, refs []byte
	err := sc.Scan(&c.ID, &c.Title, &c.Target, &c.Hypothesis, &patch, &c.Status, &refs,
		&c.BenchmarkNotes, &c.CreatedBy, &c.DecidedBy, &c.DecisionNote, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	c.Patch = json.RawMessage(patch)
	c.BenchmarkRefs = json.RawMessage(refs)
	return c, nil
}

// InsertStrategyCandidate records a new proposed candidate. A duplicate title
// among pending (proposed) rows returns the existing row's id with inserted=false
// instead of a unique-violation error; a rejected/rolled-back candidate frees
// the title for a later proposal.
func (d *DB) InsertStrategyCandidate(ctx context.Context, c StrategyCandidate) (id int64, inserted bool, err error) {
	if d == nil {
		return 0, false, fmt.Errorf("no database")
	}
	if err := validateStrategyCandidate(&c); err != nil {
		return 0, false, fmt.Errorf("%w: %v", ErrInvalidStrategyCandidate, err)
	}
	err = d.QueryRowContext(ctx, `
INSERT INTO rsi_strategy_candidates(title,target,hypothesis,patch,status,benchmark_refs,benchmark_notes,created_by)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (title) WHERE status='proposed' DO NOTHING
RETURNING id`,
		c.Title, c.Target, c.Hypothesis, string(c.Patch), c.Status, string(c.BenchmarkRefs), c.BenchmarkNotes, c.CreatedBy).
		Scan(&id)
	if err == nil {
		return id, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	// The insert was skipped because a proposed row with this title already
	// exists (possibly committed by a concurrent request).
	if err := d.QueryRowContext(ctx, `
SELECT id FROM rsi_strategy_candidates WHERE title=$1 AND status='proposed'`, c.Title).Scan(&id); err != nil {
		return 0, false, fmt.Errorf("resolve existing pending candidate %q: %w", c.Title, err)
	}
	return id, false, nil
}

// ListStrategyCandidates returns candidates newest first. An empty status lists
// all; an unknown status is an error. limit is clamped to 1..200 (default 50).
func (d *DB) ListStrategyCandidates(ctx context.Context, status string, limit int) ([]StrategyCandidate, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	status = strings.TrimSpace(status)
	if status != "" && !candidateStatuses[status] {
		return nil, fmt.Errorf("unknown candidate status %q", status)
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	query := `SELECT id,title,target,hypothesis,patch,status,benchmark_refs,benchmark_notes,created_by,decided_by,decision_note,created_at,updated_at
FROM rsi_strategy_candidates`
	args := []any{}
	if status != "" {
		query += ` WHERE status=$1`
		args = append(args, status)
	}
	query += fmt.Sprintf(` ORDER BY created_at DESC, id DESC LIMIT $%d`, len(args)+1)
	args = append(args, limit)

	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	out := []StrategyCandidate{}
	for rows.Next() {
		c, err := scanStrategyCandidate(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range out {
		ev, err := candidateBenchmarkEvidenceQ(ctx, d, out[i])
		if err != nil {
			return nil, err
		}
		out[i].BenchmarkEvidence = ev
	}
	return out, nil
}

// CandidateTransitionResult is returned by TransitionStrategyCandidateWithResult:
// the new status plus the frozen evidence snapshot when the transition was
// shadow or promoted.
type CandidateTransitionResult struct {
	Status           string                     `json:"status"`
	EvidenceSnapshot *CandidateEvidenceSnapshot `json:"evidence_snapshot,omitempty"`
	Activation       *StrategyActivation        `json:"activation,omitempty"`
	Rollback         *StrategyRollback          `json:"rollback,omitempty"`
}

// CandidateTransitionOptions carries additive transition inputs. EvaluationID
// selects the completed shadow evaluation that justifies promotion; when zero,
// the latest completed evaluation for the candidate is used.
type CandidateTransitionOptions struct {
	EvaluationID int64
}

// TransitionStrategyCandidate records one governed lifecycle move. decidedBy is
// required for every transition; note is optional. Missing ids return
// ErrStrategyCandidateNotFound; forbidden/unknown moves wrap
// ErrInvalidCandidateTransition. Entering shadow or promoted requires every
// benchmark reference to resolve to a verified benchmark run (verified candidate
// evidence); refusals wrap ErrBenchmarkEvidenceRequired with itemized reasons and
// leave status unchanged.
func (d *DB) TransitionStrategyCandidate(ctx context.Context, id int64, to, decidedBy, note string) error {
	_, err := d.TransitionStrategyCandidateWithResult(ctx, id, to, decidedBy, note)
	return err
}

// TransitionStrategyCandidateWithResult is TransitionStrategyCandidate plus the
// frozen evidence snapshot created for shadow/promoted transitions.
func (d *DB) TransitionStrategyCandidateWithResult(ctx context.Context, id int64, to, decidedBy, note string) (CandidateTransitionResult, error) {
	return d.TransitionStrategyCandidateWithOptions(ctx, id, to, decidedBy, note, CandidateTransitionOptions{})
}

// TransitionStrategyCandidateWithOptions records one governed lifecycle move
// with optional additive inputs (evaluation selection for promotion). Entering
// shadow/promoted requires verified benchmark evidence; promotion additionally
// requires a completed eligible shadow evaluation and creates the immutable
// strategy version, target activation and provenance rows in the same
// transaction. promoted -> rolled_back performs a verified rollback when the
// active version came from this candidate.
func (d *DB) TransitionStrategyCandidateWithOptions(ctx context.Context, id int64, to, decidedBy, note string, opts CandidateTransitionOptions) (CandidateTransitionResult, error) {
	var res CandidateTransitionResult
	if d == nil {
		return res, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	to = strings.TrimSpace(to)
	decidedBy = strings.TrimSpace(decidedBy)
	note = strings.TrimSpace(note)
	if decidedBy == "" {
		return res, fmt.Errorf("decided_by is required for a strategy candidate transition")
	}
	if utf8.RuneCountInString(decidedBy) > candidateActorMax {
		return res, fmt.Errorf("decided_by must be at most %d characters", candidateActorMax)
	}
	if utf8.RuneCountInString(note) > candidateNotesMax {
		return res, fmt.Errorf("decision_note must be at most %d characters", candidateNotesMax)
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck

	var from, target string
	var refsRaw, patchRaw []byte
	err = tx.QueryRowContext(ctx, `SELECT status, benchmark_refs, target, patch FROM rsi_strategy_candidates WHERE id=$1 FOR UPDATE`, id).Scan(&from, &refsRaw, &target, &patchRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return res, fmt.Errorf("strategy candidate #%d not found: %w", id, ErrStrategyCandidateNotFound)
	}
	if err != nil {
		return res, err
	}
	if !candidateTransitions[from][to] {
		return res, fmt.Errorf("%w: %s -> %s", ErrInvalidCandidateTransition, from, to)
	}

	var snapshot *CandidateEvidenceSnapshot
	if to == CandidateStatusShadow || to == CandidateStatusPromoted {
		if !benchmarkRefsRecorded(refsRaw) {
			return res, fmt.Errorf("%w: %s -> %s requires recorded benchmark references; record them with POST /api/rsi/candidates/{id}/benchmark first",
				ErrBenchmarkEvidenceRequired, from, to)
		}
		cand := StrategyCandidate{ID: id, Target: target, Patch: json.RawMessage(patchRaw), BenchmarkRefs: json.RawMessage(refsRaw)}
		now := time.Now().UTC()
		verif, verr := verifyCandidateBenchmarkRefsQ(ctx, tx, cand, now, true)
		if verr != nil {
			return res, verr
		}
		if !verif.Evidence.Verified {
			msg := strings.Join(verif.Errors, "; ")
			if msg == "" {
				msg = "benchmark references could not be verified"
			}
			return res, fmt.Errorf("%w: %s -> %s: %s", ErrBenchmarkEvidenceRequired, from, to, msg)
		}
		rawResolved, merr := json.Marshal(verif.Resolved)
		if merr != nil {
			return res, fmt.Errorf("marshal resolved benchmark evidence: %w", merr)
		}
		snap := CandidateEvidenceSnapshot{
			CandidateID: id, Transition: to, ResolvedRefs: json.RawMessage(rawResolved),
			RefsDigest: verif.RefsDigest, VerifiedBy: decidedBy,
		}
		if err := tx.QueryRowContext(ctx, `
INSERT INTO rsi_candidate_evidence_snapshots(candidate_id, transition, resolved_refs, refs_digest, verified_by, verified_at)
VALUES($1,$2,$3,$4,$5,$6) RETURNING id, verified_at, created_at`,
			id, to, string(snap.ResolvedRefs), snap.RefsDigest, decidedBy, now).Scan(&snap.ID, &snap.VerifiedAt, &snap.CreatedAt); err != nil {
			return res, err
		}
		snapshot = &snap
	}

	if to == CandidateStatusPromoted {
		cand := StrategyCandidate{ID: id, Target: target, Patch: json.RawMessage(patchRaw), BenchmarkRefs: json.RawMessage(refsRaw)}
		snapID := int64(0)
		refsDigest := ""
		if snapshot != nil {
			snapID = snapshot.ID
			refsDigest = snapshot.RefsDigest
		}
		ver, act, tgt, perr := promoteCandidateInTx(ctx, tx, cand, opts.EvaluationID, decidedBy, note, snapID, refsDigest)
		if perr != nil {
			return res, perr
		}
		_ = tgt
		_ = ver
		res.Activation = act
	}
	if to == CandidateStatusRolledBack {
		cand := StrategyCandidate{ID: id, Target: target, Patch: json.RawMessage(patchRaw), BenchmarkRefs: json.RawMessage(refsRaw)}
		rb, act, tgt, rerr := rollbackCandidateInTx(ctx, tx, cand, decidedBy, note)
		if rerr != nil {
			if errors.Is(rerr, ErrRollbackVerification) {
				// Roll back the candidate transaction, then persist the failed
				// rollback row + audit in its own short transaction so the record
				// survives and the operator can inspect/retry it.
				_ = tx.Rollback()
				failReason := strings.TrimSpace(note)
				if failReason == "" {
					failReason = fmt.Sprintf("candidate %d rolled back", id)
				}
				_, _ = d.RecordFailedRollbackStandalone(ctx, target, RollbackTriggerOperator, decidedBy, failReason,
					map[string]any{"candidate_id": id, "transition": "rolled_back"}, rerr.Error())
			}
			return res, rerr
		}
		_ = tgt
		res.Rollback = rb
		if act != nil {
			res.Activation = act
		}
	}

	upd, err := tx.ExecContext(ctx, `
UPDATE rsi_strategy_candidates SET status=$2, decided_by=$3, decision_note=$4
WHERE id=$1 AND status=$5`, id, to, decidedBy, note, from)
	if err != nil {
		return res, err
	}
	if n, err := upd.RowsAffected(); err != nil {
		return res, err
	} else if n != 1 {
		return res, fmt.Errorf("%w: %s -> %s (row changed concurrently)", ErrInvalidCandidateTransition, from, to)
	}

	auditAfter := map[string]any{"status": to, "decided_by": decidedBy, "note_len": utf8.RuneCountInString(note)}
	if snapshot != nil {
		auditAfter["evidence_snapshot_id"] = snapshot.ID
		auditAfter["evidence_refs_digest"] = snapshot.RefsDigest
	}
	if res.Activation != nil {
		auditAfter["activation_id"] = res.Activation.ID
		auditAfter["activation_action"] = res.Activation.Action
	}
	if res.Rollback != nil {
		auditAfter["rollback_id"] = res.Rollback.ID
		auditAfter["rollback_outcome"] = res.Rollback.Outcome
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: decidedBy, Action: "candidate.transition", ObjectKind: "strategy_candidate", ObjectID: strconv.FormatInt(id, 10),
		Before: map[string]any{"status": from}, After: auditAfter,
	}); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	res.Status = to
	res.EvidenceSnapshot = snapshot
	return res, nil
}

// SetStrategyCandidateBenchmark records the benchmark/evaluation references for
// a candidate. It is allowed while the candidate is proposed, benchmarked or in
// shadow; promoted/rejected/rolled-back rows are immutable. refs must be a
// non-empty JSON array (bench run ids, evaluator report paths, or structured
// references), and notes are optional. A shadow candidate may not add a
// reference to a withdrawn benchmark run.
func (d *DB) SetStrategyCandidateBenchmark(ctx context.Context, id int64, refs json.RawMessage, notes string) error {
	return d.setStrategyCandidateBenchmark(ctx, id, refs, notes, "")
}

// SetStrategyCandidateBenchmarkWithActor is SetStrategyCandidateBenchmark plus an
// operator-audit row written in the same transaction (used by HTTP handlers).
func (d *DB) SetStrategyCandidateBenchmarkWithActor(ctx context.Context, id int64, refs json.RawMessage, notes, actor string) error {
	return d.setStrategyCandidateBenchmark(ctx, id, refs, notes, actor)
}

func (d *DB) setStrategyCandidateBenchmark(ctx context.Context, id int64, refs json.RawMessage, notes, actor string) error {
	if d == nil {
		return fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	normRefs, err := normalizeBenchmarkRefs(refs)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidStrategyCandidate, err)
	}
	notes = strings.TrimSpace(notes)
	if utf8.RuneCountInString(notes) > candidateNotesMax {
		return fmt.Errorf("%w: benchmark_notes must be at most %d characters", ErrInvalidStrategyCandidate, candidateNotesMax)
	}
	actor = strings.TrimSpace(actor)
	if utf8.RuneCountInString(actor) > candidateActorMax {
		return fmt.Errorf("%w: actor must be at most %d characters", ErrInvalidStrategyCandidate, candidateActorMax)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	var oldRefs []byte
	err = tx.QueryRowContext(ctx, `SELECT status, benchmark_refs FROM rsi_strategy_candidates WHERE id=$1 FOR UPDATE`, id).Scan(&status, &oldRefs)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("strategy candidate #%d not found: %w", id, ErrStrategyCandidateNotFound)
	}
	if err != nil {
		return err
	}
	switch status {
	case CandidateStatusProposed, CandidateStatusBenchmarked, CandidateStatusShadow:
	default:
		return fmt.Errorf("%w: benchmark references cannot be changed in status %q", ErrInvalidStrategyCandidate, status)
	}
	if status == CandidateStatusShadow {
		if err := lockShadowCandidateBenchmarkRefsQ(ctx, tx, normRefs); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE rsi_strategy_candidates SET benchmark_refs=$2, benchmark_notes=$3 WHERE id=$1`,
		id, string(normRefs), notes); err != nil {
		return err
	}
	if actor != "" {
		refCount := 0
		var arr []json.RawMessage
		if json.Unmarshal(normRefs, &arr) == nil {
			refCount = len(arr)
		}
		oldDigest, _ := CanonicalJSONDigest(oldRefs)
		newDigest, _ := CanonicalJSONDigest(normRefs)
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: actor, Action: "candidate.benchmark_refs.set", ObjectKind: "strategy_candidate", ObjectID: strconv.FormatInt(id, 10),
			Before: map[string]any{"status": status, "benchmark_refs_digest": oldDigest},
			After:  map[string]any{"status": status, "ref_count": refCount, "benchmark_refs_digest": newDigest, "notes_len": utf8.RuneCountInString(notes)},
		}); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// NormalizeBenchmarkRefs validates that refs is a non-empty JSON array of
// non-empty references and returns the trimmed JSON. HTTP handlers use it to
// reject malformed input before touching the database.
func NormalizeBenchmarkRefs(raw json.RawMessage) (json.RawMessage, error) {
	return normalizeBenchmarkRefs(raw)
}

// normalizeBenchmarkRefs validates that refs is a non-empty JSON array of
// non-empty references.
func normalizeBenchmarkRefs(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("benchmark_refs must contain at least one benchmark reference")
	}
	if len(trimmed) > candidateJSONMaxBytes {
		return nil, fmt.Errorf("benchmark_refs exceeds %d bytes", candidateJSONMaxBytes)
	}
	if trimmed[0] != '[' || !json.Valid(trimmed) {
		return nil, fmt.Errorf("benchmark_refs must be a valid JSON array")
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		return nil, fmt.Errorf("benchmark_refs must be a valid JSON array")
	}
	if len(arr) == 0 {
		return nil, fmt.Errorf("benchmark_refs must contain at least one benchmark reference")
	}
	for _, el := range arr {
		e := bytes.TrimSpace(el)
		if len(e) == 0 || bytes.Equal(e, []byte("null")) {
			return nil, fmt.Errorf("benchmark_refs entries must not be empty")
		}
		if e[0] == '"' {
			var s string
			if err := json.Unmarshal(e, &s); err != nil || strings.TrimSpace(s) == "" {
				return nil, fmt.Errorf("benchmark_refs string entries must not be empty")
			}
		}
	}
	return json.RawMessage(trimmed), nil
}

// benchmarkRefsRecorded reports whether stored benchmark_refs contains at least
// one non-empty reference.
func benchmarkRefsRecorded(raw []byte) bool {
	_, err := normalizeBenchmarkRefs(raw)
	return err == nil
}

// ---------------------------------------------------------------------------
// Capability snapshots
// ---------------------------------------------------------------------------

// CapabilityMetrics is the payload stored in rsi_capability_snapshots.metrics.
// Creation counts use the half-open window [from, to) on created_at; calibration
// uses hypotheses whose terminal state was written in the window (updated_at),
// so a hypothesis created earlier and closed now is scored here but not counted
// as newly created.
type CapabilityMetrics struct {
	TasksCreated           int                `json:"tasks_created"`
	TasksByStatus          map[string]int     `json:"tasks_by_status"`
	FindingsCreated        int                `json:"findings_created"`
	FindingsByVerification map[string]int     `json:"findings_by_verification"`
	FindingsBySeverity     map[string]int     `json:"findings_by_severity"`
	FindingsByRiskTier     map[string]int     `json:"findings_by_risk_tier,omitempty"`
	HypothesesCreated      int                `json:"hypotheses_created"`
	HypothesesByState      map[string]int     `json:"hypotheses_by_state"`
	HypothesesClosed       int                `json:"hypotheses_closed"`
	HypothesesWithSiblings int                `json:"hypotheses_with_siblings"`
	IntentsWithHypotheses  int                `json:"intents_with_hypotheses"`
	Calibration            CalibrationMetrics `json:"calibration"`
	LessonsCreated         int                `json:"lessons_created"`
	LessonUsage            map[string]int     `json:"lesson_usage"`
	SkillCalls             int                `json:"skill_calls"`
	TopSkills              map[string]int     `json:"top_skills"`
	LLMCalls               int                `json:"llm_calls"`
	LLMCostUSD             float64            `json:"llm_cost_usd"`
	LLMInputTokens         int64              `json:"llm_input_tokens"`
	LLMOutputTokens        int64              `json:"llm_output_tokens"`
}

// CalibrationMetrics scores stated confidence against observed outcomes for
// hypotheses closed in the window. Blocked hypotheses are excluded (they were
// never really tested); non-terminal rows are excluded too.
type CalibrationMetrics struct {
	Scored int                 `json:"scored"`
	Brier  *float64            `json:"brier"` // mean((confidence-outcome)^2); nil when Scored==0
	Bins   map[string]BinStats `json:"bins"`
}

// BinStats summarizes one confidence bucket. Buckets are [lower, upper) except
// the last which includes 1.0: "0.0-0.2", "0.2-0.4", "0.4-0.6", "0.6-0.8", "0.8-1.0".
type BinStats struct {
	N              int     `json:"n"`
	MeanConfidence float64 `json:"mean_confidence"`
	OutcomeRate    float64 `json:"outcome_rate"`
}

// CapabilitySnapshot is one stored aggregate row.
type CapabilitySnapshot struct {
	ID          int64           `json:"id"`
	WindowStart time.Time       `json:"window_start"`
	WindowEnd   time.Time       `json:"window_end"`
	GeneratedBy string          `json:"generated_by"`
	Metrics     json.RawMessage `json:"metrics"`
	ScheduleID  int64           `json:"schedule_id,omitempty"`
	WindowKey   string          `json:"window_key,omitempty"`
	Trigger     string          `json:"trigger,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
}

var calibrationBinLabels = []string{"0.0-0.2", "0.2-0.4", "0.4-0.6", "0.6-0.8", "0.8-1.0"}

type calibrationSample struct {
	Confidence float64
	Outcome    float64 // 1 = confirmed, 0 = refuted
}

func roundTo(v float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return math.Round(v*p) / p
}

func computeCalibration(samples []calibrationSample) CalibrationMetrics {
	m := CalibrationMetrics{Scored: len(samples), Bins: map[string]BinStats{}}
	if len(samples) == 0 {
		return m
	}
	type acc struct {
		n       int
		conf    float64
		outcome float64
	}
	accs := make([]acc, len(calibrationBinLabels))
	var sumSq float64
	for _, s := range samples {
		conf := s.Confidence
		if conf < 0 {
			conf = 0
		}
		if conf > 1 {
			conf = 1
		}
		out := 0.0
		if s.Outcome == 1 {
			out = 1
		}
		idx := 4
		switch {
		case conf < 0.2:
			idx = 0
		case conf < 0.4:
			idx = 1
		case conf < 0.6:
			idx = 2
		case conf < 0.8:
			idx = 3
		}
		accs[idx].n++
		accs[idx].conf += conf
		accs[idx].outcome += out
		diff := conf - out
		sumSq += diff * diff
	}
	brier := roundTo(sumSq/float64(len(samples)), 6)
	m.Brier = &brier
	for i, a := range accs {
		if a.n == 0 {
			continue
		}
		m.Bins[calibrationBinLabels[i]] = BinStats{
			N:              a.n,
			MeanConfidence: roundTo(a.conf/float64(a.n), 4),
			OutcomeRate:    roundTo(a.outcome/float64(a.n), 4),
		}
	}
	return m
}

// ComputeCapabilitySnapshot aggregates existing research tables over the
// half-open window [from, to) inside one read-only transaction. All maps are
// non-nil so the JSON is stable (empty objects, never null maps); Brier is nil
// when no hypotheses were closed in the window.
func (d *DB) ComputeCapabilitySnapshot(ctx context.Context, from, to time.Time, generatedBy string) (CapabilityMetrics, error) {
	m := CapabilityMetrics{
		TasksByStatus:          map[string]int{},
		FindingsByVerification: map[string]int{},
		FindingsBySeverity:     map[string]int{},
		FindingsByRiskTier:     map[string]int{},
		HypothesesByState:      map[string]int{},
		Calibration:            CalibrationMetrics{Bins: map[string]BinStats{}},
		LessonUsage:            map[string]int{},
		TopSkills:              map[string]int{},
	}
	if d == nil {
		return m, fmt.Errorf("no database")
	}
	from, to = from.UTC(), to.UTC()
	if !to.After(from) {
		return m, fmt.Errorf("snapshot window must end after it starts")
	}
	_ = strings.TrimSpace(generatedBy) // provenance is recorded on insert; not part of metrics

	tx, err := d.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return m, err
	}
	defer tx.Rollback() //nolint:errcheck

	groupCount := func(query string, dst map[string]int) (int, error) {
		rows, err := tx.QueryContext(ctx, query, from, to)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		total := 0
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				return 0, err
			}
			dst[k] = n
			total += n
		}
		return total, rows.Err()
	}

	if m.TasksCreated, err = groupCount(
		`SELECT status, count(*) FROM tasks WHERE created_at >= $1 AND created_at < $2 GROUP BY status`, m.TasksByStatus); err != nil {
		return m, fmt.Errorf("tasks metrics: %w", err)
	}
	if m.FindingsCreated, err = groupCount(
		`SELECT COALESCE(verification_status,''), count(*) FROM findings WHERE created_at >= $1 AND created_at < $2 GROUP BY 1`, m.FindingsByVerification); err != nil {
		return m, fmt.Errorf("findings verification metrics: %w", err)
	}
	if _, err = groupCount(
		`SELECT COALESCE(severity,''), count(*) FROM findings WHERE created_at >= $1 AND created_at < $2 GROUP BY 1`, m.FindingsBySeverity); err != nil {
		return m, fmt.Errorf("findings severity metrics: %w", err)
	}
	if _, err = groupCount(
		`SELECT COALESCE(NULLIF(risk_tier,''),'unclassified'), count(*) FROM findings WHERE created_at >= $1 AND created_at < $2 GROUP BY 1`, m.FindingsByRiskTier); err != nil {
		return m, fmt.Errorf("findings risk tier metrics: %w", err)
	}
	if m.HypothesesCreated, err = groupCount(
		`SELECT state, count(*) FROM hypotheses WHERE created_at >= $1 AND created_at < $2 GROUP BY state`, m.HypothesesByState); err != nil {
		return m, fmt.Errorf("hypotheses metrics: %w", err)
	}
	m.HypothesesClosed = m.HypothesesByState["confirmed"] + m.HypothesesByState["refuted"] + m.HypothesesByState["blocked"]

	// Sibling structure is a property of the current graph, not the window.
	if err := tx.QueryRowContext(ctx, `
SELECT count(*), count(*) FILTER (WHERE n > 1)
FROM (SELECT parent_intent_id, count(*) AS n FROM hypotheses
      WHERE parent_intent_id IS NOT NULL GROUP BY parent_intent_id) s`).
		Scan(&m.IntentsWithHypotheses, &m.HypothesesWithSiblings); err != nil {
		return m, fmt.Errorf("hypothesis sibling metrics: %w", err)
	}

	calRows, err := tx.QueryContext(ctx, `
SELECT confidence, state FROM hypotheses
WHERE state IN ('confirmed','refuted') AND updated_at >= $1 AND updated_at < $2`, from, to)
	if err != nil {
		return m, fmt.Errorf("calibration cohort: %w", err)
	}
	var samples []calibrationSample
	for calRows.Next() {
		var conf float64
		var state string
		if err := calRows.Scan(&conf, &state); err != nil {
			calRows.Close()
			return m, fmt.Errorf("calibration scan: %w", err)
		}
		out := 0.0
		if state == "confirmed" {
			out = 1
		}
		samples = append(samples, calibrationSample{Confidence: conf, Outcome: out})
	}
	if err := calRows.Err(); err != nil {
		calRows.Close()
		return m, fmt.Errorf("calibration rows: %w", err)
	}
	calRows.Close()
	m.Calibration = computeCalibration(samples)

	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM rsi_lessons WHERE created_at >= $1 AND created_at < $2`, from, to).Scan(&m.LessonsCreated); err != nil {
		return m, fmt.Errorf("lessons metrics: %w", err)
	}
	if _, err := groupCount(`SELECT mode, count(*) FROM rsi_lesson_usage WHERE shown_at >= $1 AND shown_at < $2 GROUP BY mode`, m.LessonUsage); err != nil {
		return m, fmt.Errorf("lesson usage metrics: %w", err)
	}

	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM skill_usage WHERE ts >= $1 AND ts < $2`, from, to).Scan(&m.SkillCalls); err != nil {
		return m, fmt.Errorf("skill call metrics: %w", err)
	}
	skillRows, err := tx.QueryContext(ctx, `
SELECT skill, count(*) AS n FROM skill_usage
WHERE ts >= $1 AND ts < $2 GROUP BY skill ORDER BY n DESC, skill ASC LIMIT 5`, from, to)
	if err != nil {
		return m, fmt.Errorf("top skills metrics: %w", err)
	}
	for skillRows.Next() {
		var skill string
		var n int
		if err := skillRows.Scan(&skill, &n); err != nil {
			skillRows.Close()
			return m, fmt.Errorf("top skills scan: %w", err)
		}
		m.TopSkills[skill] = n
	}
	if err := skillRows.Err(); err != nil {
		skillRows.Close()
		return m, fmt.Errorf("top skills rows: %w", err)
	}
	skillRows.Close()

	// llm_usage is ensured on demand at server start, so a fresh database may
	// not have it yet; treat an absent table as zero spend rather than failing.
	var hasLLM bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('llm_usage') IS NOT NULL`).Scan(&hasLLM); err != nil {
		return m, fmt.Errorf("llm_usage presence: %w", err)
	}
	if hasLLM {
		var cost float64
		if err := tx.QueryRowContext(ctx, `
SELECT count(*), COALESCE(SUM(cost_usd),0)::float8, COALESCE(SUM(input_tokens),0)::bigint, COALESCE(SUM(output_tokens),0)::bigint
FROM llm_usage WHERE ts >= $1 AND ts < $2`, from, to).
			Scan(&m.LLMCalls, &cost, &m.LLMInputTokens, &m.LLMOutputTokens); err != nil {
			return m, fmt.Errorf("llm usage metrics: %w", err)
		}
		m.LLMCostUSD = roundTo(cost, 6)
	}

	if err := tx.Commit(); err != nil {
		return m, err
	}
	return m, nil
}

// InsertCapabilitySnapshot stores one computed snapshot. The metrics JSON is
// the marshaled CapabilityMetrics; callers should pass the value returned by
// ComputeCapabilitySnapshot so the stored metrics match the window.
func (d *DB) InsertCapabilitySnapshot(ctx context.Context, windowStart, windowEnd time.Time, generatedBy string, m CapabilityMetrics) (int64, error) {
	if d == nil {
		return 0, fmt.Errorf("no database")
	}
	if !windowEnd.After(windowStart) {
		return 0, fmt.Errorf("snapshot window must end after it starts")
	}
	generatedBy = strings.TrimSpace(generatedBy)
	if utf8.RuneCountInString(generatedBy) > candidateActorMax {
		return 0, fmt.Errorf("generated_by must be at most %d characters", candidateActorMax)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return 0, fmt.Errorf("marshal capability metrics: %w", err)
	}
	var id int64
	if err := d.QueryRowContext(ctx, `
INSERT INTO rsi_capability_snapshots(window_start, window_end, generated_by, metrics)
VALUES($1,$2,$3,$4) RETURNING id`, windowStart.UTC(), windowEnd.UTC(), generatedBy, string(raw)).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

// ListCapabilitySnapshots returns snapshots newest first. limit is clamped to
// 1..100 (default 10).
func (d *DB) ListCapabilitySnapshots(ctx context.Context, limit int) ([]CapabilitySnapshot, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if limit <= 0 {
		limit = 10
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, window_start, window_end, generated_by, metrics, COALESCE(schedule_id,0), COALESCE(window_key,''), COALESCE(trigger,'manual'), created_at
FROM rsi_capability_snapshots ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CapabilitySnapshot{}
	for rows.Next() {
		var s CapabilitySnapshot
		var metrics []byte
		if err := rows.Scan(&s.ID, &s.WindowStart, &s.WindowEnd, &s.GeneratedBy, &metrics, &s.ScheduleID, &s.WindowKey, &s.Trigger, &s.CreatedAt); err != nil {
			return nil, err
		}
		s.Metrics = json.RawMessage(metrics)
		out = append(out, s)
	}
	return out, rows.Err()
}
