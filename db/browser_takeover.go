package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Browser takeover handoff states. released is terminal; every other state
// blocks agent browser actions for the lease.
const (
	BrowserTakeoverPaused      = "operator_paused"
	BrowserTakeoverControlled  = "operator_controlled"
	BrowserTakeoverReleasing   = "releasing"
	BrowserTakeoverInterrupted = "interrupted"
	BrowserTakeoverBlocked     = "blocked"
	BrowserTakeoverReleased    = "released"
)

const (
	BrowserTakeoverCheckpointNone     = "none"
	BrowserTakeoverCheckpointPending  = "pending"
	BrowserTakeoverCheckpointVerified = "verified"
	BrowserTakeoverCheckpointFailed   = "failed"
)

var (
	ErrBrowserTakeoverNotFound   = errors.New("browser takeover: not found")
	ErrBrowserTakeoverConflict   = errors.New("browser takeover: controller conflict")
	ErrBrowserTakeoverIneligible = errors.New("browser takeover: lease is not eligible")
	ErrBrowserTakeoverForbidden  = errors.New("browser takeover: task/lease mismatch")
	ErrBrowserTakeoverInvalid    = errors.New("browser takeover: invalid input")
)

// BrowserTakeover is one operator handoff history row. A non-released row is
// the authoritative block on agent browser actions for its lease.
type BrowserTakeover struct {
	ID               int64      `json:"id"`
	LeaseID          int64      `json:"lease_id"`
	TaskID           int64      `json:"task_id"`
	Operator         string     `json:"operator"`
	State            string     `json:"state"`
	StartedAt        time.Time  `json:"started_at"`
	LastActivityAt   time.Time  `json:"last_activity_at"`
	IdleDeadlineAt   time.Time  `json:"idle_deadline_at"`
	MaxDeadlineAt    time.Time  `json:"max_deadline_at"`
	EndedAt          *time.Time `json:"ended_at,omitempty"`
	EndReason        string     `json:"end_reason,omitempty"`
	CheckpointSeq    *int       `json:"checkpoint_seq,omitempty"`
	CheckpointStatus string     `json:"checkpoint_status"`
	CheckpointError  string     `json:"checkpoint_error,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// Active reports whether this row still blocks agent actions for the lease.
func (t *BrowserTakeover) Active() bool { return t != nil && t.State != BrowserTakeoverReleased }

// BrowserTakeoverEvent is one append-only handoff audit event.
type BrowserTakeoverEvent struct {
	ID         int64           `json:"id"`
	TakeoverID int64           `json:"takeover_id"`
	LeaseID    int64           `json:"lease_id"`
	TaskID     int64           `json:"task_id"`
	Actor      string          `json:"actor"`
	Event      string          `json:"event"`
	PriorState string          `json:"prior_state,omitempty"`
	NewState   string          `json:"new_state,omitempty"`
	Reason     string          `json:"reason,omitempty"`
	Outcome    string          `json:"outcome,omitempty"`
	Metadata   json.RawMessage `json:"metadata,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

// BrowserTakeoverStore owns takeover persistence. All state transitions lock
// the lease and active takeover rows inside one transaction.
type BrowserTakeoverStore struct{ db *DB }

// BrowserTakeovers returns the takeover store for this database.
func (d *DB) BrowserTakeovers() *BrowserTakeoverStore { return &BrowserTakeoverStore{db: d} }

const browserTakeoverColumns = `id,lease_id,task_id,operator,state,started_at,last_activity_at,idle_deadline_at,max_deadline_at,ended_at,end_reason,checkpoint_seq,checkpoint_status,checkpoint_error,created_at,updated_at`

type takeoverRowScanner interface{ Scan(...any) error }

func scanBrowserTakeover(sc takeoverRowScanner) (*BrowserTakeover, error) {
	var t BrowserTakeover
	var ended sql.NullTime
	var seq sql.NullInt64
	if err := sc.Scan(&t.ID, &t.LeaseID, &t.TaskID, &t.Operator, &t.State,
		&t.StartedAt, &t.LastActivityAt, &t.IdleDeadlineAt, &t.MaxDeadlineAt,
		&ended, &t.EndReason, &seq, &t.CheckpointStatus, &t.CheckpointError,
		&t.CreatedAt, &t.UpdatedAt); err != nil {
		return nil, err
	}
	if ended.Valid {
		v := ended.Time
		t.EndedAt = &v
	}
	if seq.Valid {
		v := int(seq.Int64)
		t.CheckpointSeq = &v
	}
	if len(t.CheckpointStatus) == 0 {
		t.CheckpointStatus = BrowserTakeoverCheckpointNone
	}
	return &t, nil
}

func validateTakeoverState(state string) bool {
	switch state {
	case BrowserTakeoverPaused, BrowserTakeoverControlled, BrowserTakeoverReleasing,
		BrowserTakeoverInterrupted, BrowserTakeoverBlocked, BrowserTakeoverReleased:
		return true
	}
	return false
}

func validateTakeoverCheckpointStatus(status string) bool {
	switch status {
	case BrowserTakeoverCheckpointNone, BrowserTakeoverCheckpointPending,
		BrowserTakeoverCheckpointVerified, BrowserTakeoverCheckpointFailed:
		return true
	}
	return false
}

func cleanTakeoverOperator(operator string) (string, error) {
	operator = strings.TrimSpace(operator)
	if operator == "" || len(operator) > 200 {
		return "", fmt.Errorf("%w: operator is required and bounded", ErrBrowserTakeoverInvalid)
	}
	return operator, nil
}

func boundedTakeoverText(raw string, max int) string {
	raw = strings.TrimSpace(raw)
	if max <= 0 {
		return ""
	}
	if len(raw) > max {
		raw = raw[:max]
	}
	return raw
}

// sanitizeTakeoverMetadata removes any accidental secret-bearing fields from
// audit metadata before it is persisted. Callers should only pass safe
// action-kind/coordinate/URL/length/outcome fields; this is defence in depth.
func sanitizeTakeoverMetadata(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`{}`)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return json.RawMessage(`{}`)
	}
	var clean func(any) any
	clean = func(x any) any {
		switch m := x.(type) {
		case map[string]any:
			out := make(map[string]any, len(m))
			for k, val := range m {
				lk := strings.ToLower(strings.TrimSpace(k))
				if lk == "text" || lk == "value" || lk == "password" || lk == "passwd" ||
					lk == "otp" || lk == "code" || lk == "cookie" || lk == "cookies" ||
					lk == "authorization" || lk == "token" || lk == "secret" || lk == "key" {
					continue
				}
				out[k] = clean(val)
			}
			return out
		case []any:
			out := make([]any, len(m))
			for i := range m {
				out[i] = clean(m[i])
			}
			return out
		default:
			return x
		}
	}
	b, err := json.Marshal(clean(v))
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

func (s *BrowserTakeoverStore) appendEventTx(ctx context.Context, tx *sql.Tx, t *BrowserTakeover, actor, event, prior, next, reason, outcome string, metadata json.RawMessage) error {
	actor = boundedTakeoverText(actor, 200)
	if actor == "" {
		actor = "system"
	}
	event = boundedTakeoverText(event, 100)
	reason = boundedTakeoverText(reason, 500)
	outcome = boundedTakeoverText(outcome, 100)
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	metadata = sanitizeTakeoverMetadata(metadata)
	_, err := tx.ExecContext(ctx, `INSERT INTO browser_takeover_events
(takeover_id,lease_id,task_id,actor,event,prior_state,new_state,reason,outcome,metadata)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		t.ID, t.LeaseID, t.TaskID, actor, event, prior, next, reason, outcome, metadata)
	return err
}

// ActiveForLease returns the non-released takeover row for leaseID, or nil.
func (s *BrowserTakeoverStore) ActiveForLease(ctx context.Context, leaseID int64) (*BrowserTakeover, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser takeover store unavailable")
	}
	t, err := scanBrowserTakeover(s.db.QueryRowContext(ctx, `SELECT `+browserTakeoverColumns+`
FROM browser_takeovers WHERE lease_id=$1 AND state <> 'released' ORDER BY id DESC LIMIT 1`, leaseID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("browser takeover active: %w", err)
	}
	return t, nil
}

// Get returns one takeover row by id.
func (s *BrowserTakeoverStore) Get(ctx context.Context, id int64) (*BrowserTakeover, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser takeover store unavailable")
	}
	t, err := scanBrowserTakeover(s.db.QueryRowContext(ctx, `SELECT `+browserTakeoverColumns+` FROM browser_takeovers WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %d", ErrBrowserTakeoverNotFound, id)
	}
	if err != nil {
		return nil, fmt.Errorf("browser takeover get: %w", err)
	}
	return t, nil
}

// ListActiveForTask returns all non-released takeover rows for a task.
func (s *BrowserTakeoverStore) ListActiveForTask(ctx context.Context, taskID int64) ([]BrowserTakeover, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser takeover store unavailable")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+browserTakeoverColumns+`
FROM browser_takeovers WHERE task_id=$1 AND state <> 'released' ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, fmt.Errorf("browser takeover list active: %w", err)
	}
	defer rows.Close()
	var out []BrowserTakeover
	for rows.Next() {
		t, err := scanBrowserTakeover(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// ListActive returns every non-released takeover row (for deadline recovery).
func (s *BrowserTakeoverStore) ListActive(ctx context.Context) ([]BrowserTakeover, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser takeover store unavailable")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+browserTakeoverColumns+`
FROM browser_takeovers WHERE state <> 'released' ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("browser takeover list active: %w", err)
	}
	defer rows.Close()
	var out []BrowserTakeover
	for rows.Next() {
		t, err := scanBrowserTakeover(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// Events returns newest-first audit events for one task/lease, returned in
// chronological order. limit is bounded to 1..200.
func (s *BrowserTakeoverStore) Events(ctx context.Context, taskID, leaseID int64, limit int) ([]BrowserTakeoverEvent, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser takeover store unavailable")
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,takeover_id,lease_id,task_id,actor,event,prior_state,new_state,reason,outcome,metadata,created_at
FROM browser_takeover_events WHERE task_id=$1 AND lease_id=$2 ORDER BY id DESC LIMIT $3`, taskID, leaseID, limit)
	if err != nil {
		return nil, fmt.Errorf("browser takeover events: %w", err)
	}
	defer rows.Close()
	var out []BrowserTakeoverEvent
	for rows.Next() {
		var e BrowserTakeoverEvent
		if err := rows.Scan(&e.ID, &e.TakeoverID, &e.LeaseID, &e.TaskID, &e.Actor, &e.Event,
			&e.PriorState, &e.NewState, &e.Reason, &e.Outcome, &e.Metadata, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// Start creates or updates a non-released takeover row. desiredState is
// operator_paused or operator_controlled. The lease row is locked and checked
// for task ownership, live status and expiry; one active row per lease is
// enforced by both the transaction and the partial unique index.
func (s *BrowserTakeoverStore) Start(ctx context.Context, leaseID, taskID int64, operator, desiredState string, idleTimeout, maxDuration time.Duration) (*BrowserTakeover, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser takeover store unavailable")
	}
	operator, err := cleanTakeoverOperator(operator)
	if err != nil {
		return nil, err
	}
	if desiredState != BrowserTakeoverPaused && desiredState != BrowserTakeoverControlled {
		return nil, fmt.Errorf("%w: start state %q", ErrBrowserTakeoverInvalid, desiredState)
	}
	if idleTimeout <= 0 || maxDuration <= 0 {
		return nil, fmt.Errorf("%w: deadlines must be positive", ErrBrowserTakeoverInvalid)
	}
	if leaseID <= 0 || taskID <= 0 {
		return nil, fmt.Errorf("%w: lease and task are required", ErrBrowserTakeoverInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var leaseTask int64
	var leaseStatus string
	var expires sql.NullTime
	if err := tx.QueryRowContext(ctx, `SELECT task_id,status,expires_at FROM browser_leases WHERE id=$1 FOR UPDATE`, leaseID).Scan(&leaseTask, &leaseStatus, &expires); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: lease %d", ErrBrowserTakeoverNotFound, leaseID)
		}
		return nil, fmt.Errorf("browser takeover lock lease: %w", err)
	}
	if leaseTask != taskID {
		return nil, fmt.Errorf("%w: lease %d belongs to task %d", ErrBrowserTakeoverForbidden, leaseID, leaseTask)
	}
	if leaseStatus != BrowserLeaseStatusActive && leaseStatus != BrowserLeaseStatusDegraded {
		return nil, fmt.Errorf("%w: lease status %s", ErrBrowserTakeoverIneligible, leaseStatus)
	}
	now := time.Now().UTC()
	if expires.Valid && !expires.Time.After(now) {
		return nil, fmt.Errorf("%w: lease is expired", ErrBrowserTakeoverIneligible)
	}
	existing, err := scanBrowserTakeover(tx.QueryRowContext(ctx, `SELECT `+browserTakeoverColumns+`
FROM browser_takeovers WHERE lease_id=$1 AND state <> 'released' FOR UPDATE`, leaseID))
	hasExisting := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("browser takeover active lookup: %w", err)
	}
	if hasExisting {
		if existing.TaskID != taskID {
			return nil, fmt.Errorf("%w: takeover belongs to task %d", ErrBrowserTakeoverForbidden, existing.TaskID)
		}
		if existing.Operator != operator {
			return nil, fmt.Errorf("%w: lease is held by another operator", ErrBrowserTakeoverConflict)
		}
		switch existing.State {
		case BrowserTakeoverPaused:
			if desiredState == BrowserTakeoverPaused {
				return existing, tx.Commit()
			}
			// paused -> controlled
		case BrowserTakeoverControlled:
			if desiredState == BrowserTakeoverControlled {
				return existing, tx.Commit()
			}
			return nil, fmt.Errorf("%w: lease is already operator-controlled", ErrBrowserTakeoverConflict)
		default:
			return nil, fmt.Errorf("%w: takeover state %s cannot start another handoff", ErrBrowserTakeoverConflict, existing.State)
		}
		// Paused -> controlled: keep the original max deadline, refresh activity.
		idle := now.Add(idleTimeout)
		if idle.After(existing.MaxDeadlineAt) {
			idle = existing.MaxDeadlineAt
		}
		if _, err := tx.ExecContext(ctx, `UPDATE browser_takeovers
SET state=$2,last_activity_at=$3,idle_deadline_at=$4,updated_at=$3 WHERE id=$1`, existing.ID, BrowserTakeoverControlled, now, idle); err != nil {
			return nil, fmt.Errorf("browser takeover start: %w", err)
		}
		updated, err := scanBrowserTakeover(tx.QueryRowContext(ctx, `SELECT `+browserTakeoverColumns+` FROM browser_takeovers WHERE id=$1`, existing.ID))
		if err != nil {
			return nil, err
		}
		if err := s.appendEventTx(ctx, tx, updated, operator, "takeover_started", existing.State, BrowserTakeoverControlled, "", "ok", json.RawMessage(`{}`)); err != nil {
			return nil, err
		}
		return updated, tx.Commit()
	}
	// No active row: create one.
	maxDeadline := now.Add(maxDuration)
	idleDeadline := now.Add(idleTimeout)
	if idleDeadline.After(maxDeadline) {
		idleDeadline = maxDeadline
	}
	event := "operator_paused"
	if desiredState == BrowserTakeoverControlled {
		event = "takeover_started"
	}
	row := tx.QueryRowContext(ctx, `INSERT INTO browser_takeovers
(lease_id,task_id,operator,state,started_at,last_activity_at,idle_deadline_at,max_deadline_at,checkpoint_status,created_at,updated_at)
VALUES($1,$2,$3,$4,$5,$5,$6,$7,'none',$5,$5) RETURNING `+browserTakeoverColumns,
		leaseID, taskID, operator, desiredState, now, idleDeadline, maxDeadline)
	created, err := scanBrowserTakeover(row)
	if err != nil {
		return nil, fmt.Errorf("browser takeover create: %w", err)
	}
	if err := s.appendEventTx(ctx, tx, created, operator, event, "", desiredState, "", "ok", json.RawMessage(`{}`)); err != nil {
		return nil, err
	}
	return created, tx.Commit()
}

// BeginRelease locks the active takeover row for operator and enters the
// releasing state with a pending checkpoint. It accepts paused/controlled and
// interrupted/blocked rows for explicit operator recovery.
func (s *BrowserTakeoverStore) BeginRelease(ctx context.Context, leaseID, taskID int64, operator, reason string) (*BrowserTakeover, error) {
	return s.BeginReleaseAs(ctx, leaseID, taskID, operator, operator, reason)
}

// BeginReleaseAs is BeginRelease with a separate audit actor (for example
// "system" for a timeout/disconnect auto-release). ownerOperator is the
// takeover row's owner and must match; actor is recorded in the audit event.
func (s *BrowserTakeoverStore) BeginReleaseAs(ctx context.Context, leaseID, taskID int64, ownerOperator, actor, reason string) (*BrowserTakeover, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser takeover store unavailable")
	}
	operator, err := cleanTakeoverOperator(ownerOperator)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(actor) == "" {
		actor = operator
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	t, err := scanBrowserTakeover(tx.QueryRowContext(ctx, `SELECT `+browserTakeoverColumns+`
FROM browser_takeovers WHERE lease_id=$1 AND state <> 'released' FOR UPDATE`, leaseID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: no active takeover for lease %d", ErrBrowserTakeoverNotFound, leaseID)
	}
	if err != nil {
		return nil, err
	}
	if t.TaskID != taskID {
		return nil, fmt.Errorf("%w: takeover belongs to task %d", ErrBrowserTakeoverForbidden, t.TaskID)
	}
	if t.Operator != operator {
		return nil, fmt.Errorf("%w: lease is held by another operator", ErrBrowserTakeoverConflict)
	}
	switch t.State {
	case BrowserTakeoverPaused, BrowserTakeoverControlled, BrowserTakeoverInterrupted, BrowserTakeoverBlocked:
	default:
		return nil, fmt.Errorf("%w: cannot release from %s", ErrBrowserTakeoverConflict, t.State)
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE browser_takeovers
SET state=$2,checkpoint_status='pending',checkpoint_error='',updated_at=$3 WHERE id=$1`, t.ID, BrowserTakeoverReleasing, now); err != nil {
		return nil, fmt.Errorf("browser takeover begin release: %w", err)
	}
	prior := t.State
	t.State = BrowserTakeoverReleasing
	t.CheckpointStatus = BrowserTakeoverCheckpointPending
	t.CheckpointError = ""
	t.UpdatedAt = now
	if err := s.appendEventTx(ctx, tx, t, actor, "release_requested", prior, BrowserTakeoverReleasing, reason, "pending", json.RawMessage(`{}`)); err != nil {
		return nil, err
	}
	return t, tx.Commit()
}

// FinishRelease completes a releasing transition. verified=true records the
// checkpoint and transitions to targetState (operator_paused or released);
// verified=false enters blocked and never permits agent resume.
func (s *BrowserTakeoverStore) FinishRelease(ctx context.Context, takeoverID int64, actor string, verified bool, checkpointSeq int, checkpointErr, endReason, targetState string) (*BrowserTakeover, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser takeover store unavailable")
	}
	if targetState != BrowserTakeoverPaused && targetState != BrowserTakeoverReleased {
		return nil, fmt.Errorf("%w: target state %q", ErrBrowserTakeoverInvalid, targetState)
	}
	actor = boundedTakeoverText(actor, 200)
	if actor == "" {
		actor = "system"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	t, err := scanBrowserTakeover(tx.QueryRowContext(ctx, `SELECT `+browserTakeoverColumns+` FROM browser_takeovers WHERE id=$1 FOR UPDATE`, takeoverID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %d", ErrBrowserTakeoverNotFound, takeoverID)
	}
	if err != nil {
		return nil, err
	}
	if t.State != BrowserTakeoverReleasing {
		return nil, fmt.Errorf("%w: finish release requires releasing, got %s", ErrBrowserTakeoverConflict, t.State)
	}
	now := time.Now().UTC()
	endReason = boundedTakeoverText(endReason, 100)
	if verified {
		if checkpointSeq <= 0 {
			return nil, fmt.Errorf("%w: verified checkpoint requires a positive sequence", ErrBrowserTakeoverInvalid)
		}
		var ended any
		if targetState == BrowserTakeoverReleased {
			ended = now
		}
		if _, err := tx.ExecContext(ctx, `UPDATE browser_takeovers
SET state=$2,checkpoint_seq=$3,checkpoint_status='verified',checkpoint_error='',end_reason=$4,ended_at=$5,updated_at=$6 WHERE id=$1`,
			t.ID, targetState, checkpointSeq, endReason, ended, now); err != nil {
			return nil, fmt.Errorf("browser takeover finish release: %w", err)
		}
		prior := t.State
		t.State = targetState
		t.CheckpointSeq = &checkpointSeq
		t.CheckpointStatus = BrowserTakeoverCheckpointVerified
		t.CheckpointError = ""
		t.EndReason = endReason
		if targetState == BrowserTakeoverReleased {
			t.EndedAt = &now
		}
		t.UpdatedAt = now
		if err := s.appendEventTx(ctx, tx, t, actor, "checkpoint_verified", prior, targetState, "", "ok", json.RawMessage(`{"checkpoint_seq":`+fmt.Sprintf("%d", checkpointSeq)+`}`)); err != nil {
			return nil, err
		}
		if err := s.appendEventTx(ctx, tx, t, actor, "state_changed", prior, targetState, endReason, "ok", json.RawMessage(`{}`)); err != nil {
			return nil, err
		}
		return t, tx.Commit()
	}
	// Fail closed: keep the row active in blocked state.
	if _, err := tx.ExecContext(ctx, `UPDATE browser_takeovers
SET state=$2,checkpoint_status='failed',checkpoint_error=$3,end_reason=$4,updated_at=$5 WHERE id=$1`,
		t.ID, BrowserTakeoverBlocked, boundedTakeoverText(checkpointErr, 500), endReason, now); err != nil {
		return nil, fmt.Errorf("browser takeover block: %w", err)
	}
	prior := t.State
	t.State = BrowserTakeoverBlocked
	t.CheckpointStatus = BrowserTakeoverCheckpointFailed
	t.CheckpointError = boundedTakeoverText(checkpointErr, 500)
	t.EndReason = endReason
	t.UpdatedAt = now
	if err := s.appendEventTx(ctx, tx, t, actor, "checkpoint_failed", prior, BrowserTakeoverBlocked, checkpointErr, "failed", json.RawMessage(`{}`)); err != nil {
		return nil, err
	}
	if err := s.appendEventTx(ctx, tx, t, actor, "state_changed", prior, BrowserTakeoverBlocked, endReason, "failed", json.RawMessage(`{}`)); err != nil {
		return nil, err
	}
	return t, tx.Commit()
}

// UpdateActivity extends the idle deadline (capped by max_deadline_at) for the
// controller/owner. It does not change state and does not write an audit row.
func (s *BrowserTakeoverStore) UpdateActivity(ctx context.Context, takeoverID int64, operator string, idleTimeout time.Duration) (*BrowserTakeover, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("browser takeover store unavailable")
	}
	if idleTimeout <= 0 {
		return nil, fmt.Errorf("%w: idle timeout must be positive", ErrBrowserTakeoverInvalid)
	}
	operator, err := cleanTakeoverOperator(operator)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	t, err := scanBrowserTakeover(tx.QueryRowContext(ctx, `SELECT `+browserTakeoverColumns+` FROM browser_takeovers WHERE id=$1 FOR UPDATE`, takeoverID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %d", ErrBrowserTakeoverNotFound, takeoverID)
	}
	if err != nil {
		return nil, err
	}
	if t.Operator != operator {
		return nil, fmt.Errorf("%w: lease is held by another operator", ErrBrowserTakeoverConflict)
	}
	if t.State != BrowserTakeoverPaused && t.State != BrowserTakeoverControlled {
		return nil, fmt.Errorf("%w: activity is not accepted in state %s", ErrBrowserTakeoverConflict, t.State)
	}
	now := time.Now().UTC()
	idle := now.Add(idleTimeout)
	if idle.After(t.MaxDeadlineAt) {
		idle = t.MaxDeadlineAt
	}
	if _, err := tx.ExecContext(ctx, `UPDATE browser_takeovers SET last_activity_at=$2,idle_deadline_at=$3,updated_at=$2 WHERE id=$1`, t.ID, now, idle); err != nil {
		return nil, fmt.Errorf("browser takeover activity: %w", err)
	}
	t.LastActivityAt = now
	t.IdleDeadlineAt = idle
	t.UpdatedAt = now
	return t, tx.Commit()
}

// MarkInterrupted changes every non-released takeover row to interrupted on
// service restart. It returns the number of rows changed. No row is silently
// returned to agent-active.
func (s *BrowserTakeoverStore) MarkInterrupted(ctx context.Context, reason string) (int64, error) {
	if s == nil || s.db == nil {
		return 0, errors.New("browser takeover store unavailable")
	}
	reason = boundedTakeoverText(reason, 200)
	if reason == "" {
		reason = "service_restart"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	rows, err := tx.QueryContext(ctx, `SELECT `+browserTakeoverColumns+` FROM browser_takeovers WHERE state <> 'released' FOR UPDATE`)
	if err != nil {
		return 0, err
	}
	var active []BrowserTakeover
	for rows.Next() {
		t, err := scanBrowserTakeover(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		active = append(active, *t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	for i := range active {
		t := &active[i]
		prior := t.State
		if _, err := tx.ExecContext(ctx, `UPDATE browser_takeovers SET state=$2,end_reason=$3,updated_at=$4 WHERE id=$1`, t.ID, BrowserTakeoverInterrupted, reason, now); err != nil {
			return 0, err
		}
		t.State = BrowserTakeoverInterrupted
		t.EndReason = reason
		t.UpdatedAt = now
		if err := s.appendEventTx(ctx, tx, t, "system", "service_restart", prior, BrowserTakeoverInterrupted, reason, "interrupted", json.RawMessage(`{}`)); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int64(len(active)), nil
}

// AppendEvent records an audit event for an existing takeover row. Used for
// denials, control-action metadata, and timeout/disconnect events.
func (s *BrowserTakeoverStore) AppendEvent(ctx context.Context, takeoverID int64, actor, event, priorState, newState, reason, outcome string, metadata json.RawMessage) error {
	if s == nil || s.db == nil {
		return errors.New("browser takeover store unavailable")
	}
	t, err := s.Get(ctx, takeoverID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := s.appendEventTx(ctx, tx, t, actor, event, priorState, newState, reason, outcome, metadata); err != nil {
		return err
	}
	return tx.Commit()
}
