package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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
)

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
	CreatedBy      string          `json:"created_by"`
	DecidedBy      string          `json:"decided_by"`
	DecisionNote   string          `json:"decision_note"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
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
		return 0, false, err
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
	defer rows.Close()
	out := []StrategyCandidate{}
	for rows.Next() {
		c, err := scanStrategyCandidate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// TransitionStrategyCandidate records one governed lifecycle move. decidedBy is
// required for every transition; note is optional. Missing ids return
// ErrStrategyCandidateNotFound; forbidden/unknown moves wrap
// ErrInvalidCandidateTransition.
func (d *DB) TransitionStrategyCandidate(ctx context.Context, id int64, to, decidedBy, note string) error {
	if d == nil {
		return fmt.Errorf("no database")
	}
	to = strings.TrimSpace(to)
	decidedBy = strings.TrimSpace(decidedBy)
	note = strings.TrimSpace(note)
	if decidedBy == "" {
		return fmt.Errorf("decided_by is required for a strategy candidate transition")
	}
	if utf8.RuneCountInString(decidedBy) > candidateActorMax {
		return fmt.Errorf("decided_by must be at most %d characters", candidateActorMax)
	}
	if utf8.RuneCountInString(note) > candidateNotesMax {
		return fmt.Errorf("decision_note must be at most %d characters", candidateNotesMax)
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var from string
	err = tx.QueryRowContext(ctx, `SELECT status FROM rsi_strategy_candidates WHERE id=$1 FOR UPDATE`, id).Scan(&from)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("strategy candidate #%d not found: %w", id, ErrStrategyCandidateNotFound)
	}
	if err != nil {
		return err
	}
	if !candidateTransitions[from][to] {
		return fmt.Errorf("%w: %s -> %s", ErrInvalidCandidateTransition, from, to)
	}
	res, err := tx.ExecContext(ctx, `
UPDATE rsi_strategy_candidates SET status=$2, decided_by=$3, decision_note=$4
WHERE id=$1 AND status=$5`, id, to, decidedBy, note, from)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return fmt.Errorf("%w: %s -> %s (row changed concurrently)", ErrInvalidCandidateTransition, from, to)
	}
	return tx.Commit()
}
