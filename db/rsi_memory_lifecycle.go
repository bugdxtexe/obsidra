package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// RSI memory lifecycle helpers (US3): KB usage/retirement, legislation
// dismiss/expiry/rollback, and scoped target-learning administration.

var (
	// ErrKBNotFound marks a missing KB entry.
	ErrKBNotFound = errors.New("kb entry not found")
	// ErrKBEntryLifecycle marks an invalid KB lifecycle transition.
	ErrKBEntryLifecycle = errors.New("invalid kb entry lifecycle")
	// ErrLegislationLifecycle marks an invalid legislation lifecycle transition.
	ErrLegislationLifecycle = errors.New("invalid legislation lifecycle")
	// ErrTargetLearningLifecycle marks invalid target-learning lifecycle input.
	ErrTargetLearningLifecycle = errors.New("invalid target learning lifecycle")
)

// --- KB usage ledger and retirement ---

// KBUsage is one KB retrieval/delivery event.
type KBUsage struct {
	ID               int64     `json:"id"`
	KBID             int64     `json:"kb_id"`
	TaskID           int64     `json:"task_id,omitempty"`
	ExplorationID    int64     `json:"exploration_id,omitempty"`
	AgentKey         string    `json:"agent_key,omitempty"`
	EventKind        string    `json:"event_kind"`
	QueryFingerprint string    `json:"query_fingerprint,omitempty"`
	Score            float64   `json:"score"`
	Outcome          string    `json:"outcome,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

// KBQueryFingerprint hashes a query string so raw queries (which may contain
// sensitive terms/tokens) are never stored in the usage ledger.
func KBQueryFingerprint(query string) string {
	norm := strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(query))), " ")
	if norm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(norm))
	return "q:" + hex.EncodeToString(sum[:16])
}

// RecordKBUsage appends a usage event and increments the KB entry counters in
// the same transaction.
func (d *DB) RecordKBUsage(ctx context.Context, u KBUsage) (KBUsage, error) {
	if d == nil {
		return KBUsage{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if u.KBID <= 0 {
		return KBUsage{}, fmt.Errorf("%w: kb_id is required", ErrKBEntryLifecycle)
	}
	u.EventKind = strings.ToLower(strings.TrimSpace(u.EventKind))
	switch u.EventKind {
	case "search_hit", "explicit_use":
	default:
		return KBUsage{}, fmt.Errorf("%w: event_kind must be search_hit or explicit_use", ErrKBEntryLifecycle)
	}
	u.AgentKey = strings.TrimSpace(u.AgentKey)
	if utf8.RuneCountInString(u.AgentKey) > 120 {
		return KBUsage{}, fmt.Errorf("%w: agent_key too long", ErrKBEntryLifecycle)
	}
	u.QueryFingerprint = strings.TrimSpace(u.QueryFingerprint)
	if len(u.QueryFingerprint) > 128 {
		return KBUsage{}, fmt.Errorf("%w: query_fingerprint too long", ErrKBEntryLifecycle)
	}
	u.Outcome = strings.TrimSpace(u.Outcome)
	if utf8.RuneCountInString(u.Outcome) > 500 {
		u.Outcome = string([]rune(u.Outcome)[:500])
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return KBUsage{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var exists int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM kb_entries WHERE id=$1 FOR SHARE`, u.KBID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return KBUsage{}, fmt.Errorf("%w: kb entry %d", ErrKBNotFound, u.KBID)
		}
		return KBUsage{}, err
	}
	if err := tx.QueryRowContext(ctx, `
INSERT INTO kb_usage(kb_id,task_id,exploration_id,agent_key,event_kind,query_fingerprint,score,outcome)
VALUES($1,NULLIF($2,0),NULLIF($3,0),$4,$5,$6,$7,$8) RETURNING id, created_at`,
		u.KBID, u.TaskID, u.ExplorationID, u.AgentKey, u.EventKind, u.QueryFingerprint, u.Score, u.Outcome).Scan(&u.ID, &u.CreatedAt); err != nil {
		return KBUsage{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE kb_entries SET usage_count=usage_count+1, last_used_at=now(), updated_at=now() WHERE id=$1`, u.KBID); err != nil {
		return KBUsage{}, err
	}
	if err := tx.Commit(); err != nil {
		return KBUsage{}, err
	}
	return u, nil
}

// ListKBUsage returns usage events for a KB entry newest first.
func (d *DB) ListKBUsage(ctx context.Context, kbID int64, limit int) ([]KBUsage, error) {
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
	rows, err := d.QueryContext(ctx, `SELECT id, kb_id, COALESCE(task_id,0), COALESCE(exploration_id,0), agent_key, event_kind, query_fingerprint, score, outcome, created_at
FROM kb_usage WHERE kb_id=$1 ORDER BY id DESC LIMIT $2`, kbID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KBUsage{}
	for rows.Next() {
		var u KBUsage
		if err := rows.Scan(&u.ID, &u.KBID, &u.TaskID, &u.ExplorationID, &u.AgentKey, &u.EventKind, &u.QueryFingerprint, &u.Score, &u.Outcome, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ListKBEntries lists KB entries for operator views (status "" = all, active or
// retired), newest first.
func (d *DB) ListKBEntries(ctx context.Context, status string, limit int, beforeID int64) ([]KBEntry, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "", "active", "retired":
	default:
		return nil, false, fmt.Errorf("%w: unknown status %q", ErrKBEntryLifecycle, status)
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	if status != "" {
		args = append(args, status)
		where = append(where, fmt.Sprintf("status=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+kbEntryCols+` FROM kb_entries WHERE %s ORDER BY id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []KBEntry{}
	for rows.Next() {
		e, err := scanKBEntry(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// ListKBEntriesFiltered is ListKBEntries with the operator q filter evaluated in
// SQL before LIMIT (F-L11): matching on title/description/tags, newest first,
// keyset cursor id < beforeID, hasMore from a limit+1 fetch. Filtering after the
// page slice previously returned empty/short pages whenever matches were older.
func (d *DB) ListKBEntriesFiltered(ctx context.Context, status string, limit int, beforeID int64, q string) ([]KBEntry, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "", "active", "retired":
	default:
		return nil, false, fmt.Errorf("%w: unknown status %q", ErrKBEntryLifecycle, status)
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	if status != "" {
		args = append(args, status)
		where = append(where, fmt.Sprintf("status=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	if ql := strings.ToLower(strings.TrimSpace(q)); ql != "" {
		args = append(args, ql)
		// strpos is literal substring matching (no LIKE wildcard interpretation),
		// matching the operator endpoint's previous case-insensitive semantics.
		where = append(where, fmt.Sprintf("strpos(lower(title || ' ' || description || ' ' || COALESCE(tags::text,'')), $%d) > 0", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+kbEntryCols+` FROM kb_entries WHERE %s ORDER BY id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []KBEntry{}
	for rows.Next() {
		e, err := scanKBEntry(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

func retireKBEntryTx(ctx context.Context, tx *sql.Tx, id int64, actor, reason string) (bool, error) {
	res, err := tx.ExecContext(ctx, `UPDATE kb_entries SET status='retired', retired_at=now(), retired_by=$2, retirement_reason=$3, updated_at=now()
WHERE id=$1 AND status='active'`, id, actor, reason)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RetireKBEntry retires an active KB entry with reason/actor and audit.
func (d *DB) RetireKBEntry(ctx context.Context, id int64, actor, reason string) (KBEntry, error) {
	if d == nil {
		return KBEntry{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return KBEntry{}, fmt.Errorf("%w: retirement reason is required", ErrKBEntryLifecycle)
	}
	if utf8.RuneCountInString(reason) > memoryReasonMax {
		return KBEntry{}, fmt.Errorf("%w: reason too long", ErrKBEntryLifecycle)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return KBEntry{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM kb_entries WHERE id=$1 FOR UPDATE`, id).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return KBEntry{}, fmt.Errorf("%w: kb entry %d", ErrKBNotFound, id)
		}
		return KBEntry{}, err
	}
	if status != "active" {
		return KBEntry{}, fmt.Errorf("%w: kb entry %d is already retired", ErrKBEntryLifecycle, id)
	}
	if _, err := retireKBEntryTx(ctx, tx, id, actor, reason); err != nil {
		return KBEntry{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "kb.retire", ObjectKind: "kb_entry", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
		Before: map[string]any{"status": "active"}, After: map[string]any{"status": "retired"},
	}); err != nil {
		return KBEntry{}, err
	}
	e, err := scanKBEntry(tx.QueryRowContext(ctx, `SELECT `+kbEntryCols+` FROM kb_entries WHERE id=$1`, id))
	if err != nil {
		return KBEntry{}, err
	}
	if err := tx.Commit(); err != nil {
		return KBEntry{}, err
	}
	return e, nil
}

// ReactivateKBEntry restores a retired KB entry to active with audit.
func (d *DB) ReactivateKBEntry(ctx context.Context, id int64, actor, reason string) (KBEntry, error) {
	if d == nil {
		return KBEntry{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > memoryReasonMax {
		return KBEntry{}, fmt.Errorf("%w: reason too long", ErrKBEntryLifecycle)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return KBEntry{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM kb_entries WHERE id=$1 FOR UPDATE`, id).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return KBEntry{}, fmt.Errorf("%w: kb entry %d", ErrKBNotFound, id)
		}
		return KBEntry{}, err
	}
	if status != "retired" {
		return KBEntry{}, fmt.Errorf("%w: kb entry %d is not retired", ErrKBEntryLifecycle, id)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE kb_entries SET status='active', retired_at=NULL, retired_by='', retirement_reason='', updated_at=now() WHERE id=$1`, id); err != nil {
		return KBEntry{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "kb.reactivate", ObjectKind: "kb_entry", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
		Before: map[string]any{"status": "retired"}, After: map[string]any{"status": "active"},
	}); err != nil {
		return KBEntry{}, err
	}
	e, err := scanKBEntry(tx.QueryRowContext(ctx, `SELECT `+kbEntryCols+` FROM kb_entries WHERE id=$1`, id))
	if err != nil {
		return KBEntry{}, err
	}
	if err := tx.Commit(); err != nil {
		return KBEntry{}, err
	}
	return e, nil
}

// --- Legislation lifecycle ---

// ExpireLegislationProposals lazily transitions pending/applied proposals whose
// expires_at <= now() to expired; applied ones retire their KB entry idempotently.
func (d *DB) ExpireLegislationProposals(ctx context.Context) (int, error) {
	if d == nil {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	rows, err := tx.QueryContext(ctx, `SELECT id, status, applied_kb_id FROM legislation_proposals
WHERE status IN ('pending','applied') AND expires_at IS NOT NULL AND expires_at <= now()
FOR UPDATE`)
	if err != nil {
		return 0, err
	}
	type expRow struct {
		id     int64
		status string
		kbID   int64
	}
	var expiring []expRow
	for rows.Next() {
		var e expRow
		if err := rows.Scan(&e.id, &e.status, &e.kbID); err != nil {
			rows.Close()
			return 0, err
		}
		expiring = append(expiring, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, e := range expiring {
		if e.status == legislationStatusApplied && e.kbID > 0 {
			if _, err := retireKBEntryTx(ctx, tx, e.kbID, "legislation-expiry", fmt.Sprintf("legislation proposal #%d expired", e.id)); err != nil {
				return 0, err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE legislation_proposals SET status='expired', updated_at=now() WHERE id=$1`, e.id); err != nil {
			return 0, err
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: "legislation-expiry", Action: "legislation.expire", ObjectKind: "legislation_proposal", ObjectID: fmt.Sprintf("%d", e.id),
			Before: map[string]any{"status": e.status}, After: map[string]any{"status": legislationStatusExpired, "applied_kb_id": e.kbID},
		}); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(expiring), nil
}

func getLegislationProposalTx(ctx context.Context, tx *sql.Tx, id int64) (LegislationProposal, error) {
	return scanLegislationProposal(tx.QueryRowContext(ctx, `SELECT `+legislationCols+` FROM legislation_proposals WHERE id=$1 FOR UPDATE`, id))
}

// DismissLegislationProposal dismisses a pending proposal with actor/reason/audit.
func (d *DB) DismissLegislationProposal(ctx context.Context, id int64, actor, reason string) (LegislationProposal, error) {
	if d == nil {
		return LegislationProposal{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > memoryReasonMax {
		return LegislationProposal{}, fmt.Errorf("%w: reason too long", ErrLegislationLifecycle)
	}
	if _, err := d.ExpireLegislationProposals(ctx); err != nil {
		return LegislationProposal{}, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return LegislationProposal{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	p, err := getLegislationProposalTx(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return LegislationProposal{}, fmt.Errorf("legislation: proposal %d not found", id)
	}
	if err != nil {
		return LegislationProposal{}, err
	}
	if p.Status != legislationStatusPending {
		return LegislationProposal{}, fmt.Errorf("%w: proposal %d is %s, not pending", ErrLegislationLifecycle, id, p.Status)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE legislation_proposals SET status='dismissed', dismissed_at=now(), dismissed_by=$2, dismiss_reason=$3, updated_at=now() WHERE id=$1`, id, actor, reason); err != nil {
		return LegislationProposal{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "legislation.dismiss", ObjectKind: "legislation_proposal", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
		Before: map[string]any{"status": p.Status}, After: map[string]any{"status": legislationStatusDismissed},
	}); err != nil {
		return LegislationProposal{}, err
	}
	updated, err := scanLegislationProposal(tx.QueryRowContext(ctx, `SELECT `+legislationCols+` FROM legislation_proposals WHERE id=$1`, id))
	if err != nil {
		return LegislationProposal{}, err
	}
	if err := tx.Commit(); err != nil {
		return LegislationProposal{}, err
	}
	return updated, nil
}

// SetLegislationExpiry sets/clears a proposal expiry and audits the change.
func (d *DB) SetLegislationExpiry(ctx context.Context, id int64, expiresAt *time.Time, actor, reason string) (LegislationProposal, error) {
	if d == nil {
		return LegislationProposal{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > memoryReasonMax {
		return LegislationProposal{}, fmt.Errorf("%w: reason too long", ErrLegislationLifecycle)
	}
	if _, err := d.ExpireLegislationProposals(ctx); err != nil {
		return LegislationProposal{}, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return LegislationProposal{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	p, err := getLegislationProposalTx(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return LegislationProposal{}, fmt.Errorf("legislation: proposal %d not found", id)
	}
	if err != nil {
		return LegislationProposal{}, err
	}
	if p.Status != legislationStatusPending && p.Status != legislationStatusApplied {
		return LegislationProposal{}, fmt.Errorf("%w: cannot set expiry on %s proposal", ErrLegislationLifecycle, p.Status)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE legislation_proposals SET expires_at=$2, updated_at=now() WHERE id=$1`, id, expiresAt); err != nil {
		return LegislationProposal{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "legislation.expiry_set", ObjectKind: "legislation_proposal", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
		Before: map[string]any{"expires_at": p.ExpiresAt}, After: map[string]any{"expires_at": expiresAt},
	}); err != nil {
		return LegislationProposal{}, err
	}
	updated, err := scanLegislationProposal(tx.QueryRowContext(ctx, `SELECT `+legislationCols+` FROM legislation_proposals WHERE id=$1`, id))
	if err != nil {
		return LegislationProposal{}, err
	}
	if err := tx.Commit(); err != nil {
		return LegislationProposal{}, err
	}
	return updated, nil
}

// RollbackLegislationProposal rolls back an applied proposal, retiring the KB
// entry it created (idempotent if already retired), with audit/history.
func (d *DB) RollbackLegislationProposal(ctx context.Context, id int64, actor, reason string) (LegislationProposal, error) {
	if d == nil {
		return LegislationProposal{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return LegislationProposal{}, fmt.Errorf("%w: rollback reason is required", ErrLegislationLifecycle)
	}
	if utf8.RuneCountInString(reason) > memoryReasonMax {
		return LegislationProposal{}, fmt.Errorf("%w: reason too long", ErrLegislationLifecycle)
	}
	if _, err := d.ExpireLegislationProposals(ctx); err != nil {
		return LegislationProposal{}, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return LegislationProposal{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	p, err := getLegislationProposalTx(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return LegislationProposal{}, fmt.Errorf("legislation: proposal %d not found", id)
	}
	if err != nil {
		return LegislationProposal{}, err
	}
	if (p.Status != legislationStatusApplied && p.Status != legislationStatusExpired) || p.AppliedKBID <= 0 {
		return LegislationProposal{}, fmt.Errorf("%w: proposal %d is %s and has no applied KB entry to roll back", ErrLegislationLifecycle, id, p.Status)
	}
	if p.AppliedKBID > 0 {
		if _, err := retireKBEntryTx(ctx, tx, p.AppliedKBID, actor, fmt.Sprintf("legislation proposal #%d rolled back: %s", id, reason)); err != nil {
			return LegislationProposal{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE legislation_proposals SET status='rolled_back', rolled_back_at=now(), rolled_back_by=$2, rollback_reason=$3, updated_at=now() WHERE id=$1`, id, actor, reason); err != nil {
		return LegislationProposal{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "legislation.rollback", ObjectKind: "legislation_proposal", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
		Before: map[string]any{"status": p.Status, "applied_kb_id": p.AppliedKBID}, After: map[string]any{"status": legislationStatusRolledBack},
	}); err != nil {
		return LegislationProposal{}, err
	}
	updated, err := scanLegislationProposal(tx.QueryRowContext(ctx, `SELECT `+legislationCols+` FROM legislation_proposals WHERE id=$1`, id))
	if err != nil {
		return LegislationProposal{}, err
	}
	if err := tx.Commit(); err != nil {
		return LegislationProposal{}, err
	}
	return updated, nil
}

// LegislationApplyOptions carries caller attribution for the KB entry an
// apply creates. The zero value keeps the database-level defaults: task_id 0
// and source "legislation:<proposal id>".
type LegislationApplyOptions struct {
	TaskID int64
	Source string
}

// ApplyLegislationProposal creates the KB entry for a pending proposal and
// marks it applied (actor/expiry/audit) in one transaction. The proposal row is
// locked and rechecked for pending status AND expiry under that lock before any
// KB insert, so a concurrent dismissal/expiry between a caller's lookup/sweep
// and this call cannot leave an orphan active KB entry that rollback cannot
// reach. Optional opts attribute the KB entry (and apply audit) to a task and
// source; when Source is empty the legacy "legislation:<id>" source is used.
func (d *DB) ApplyLegislationProposal(ctx context.Context, id int64, actor string, expiresAt *time.Time, opts ...LegislationApplyOptions) (LegislationProposal, error) {
	if d == nil {
		return LegislationProposal{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	var opt LegislationApplyOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	source := strings.TrimSpace(opt.Source)
	if source == "" {
		source = fmt.Sprintf("legislation:%d", id)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return LegislationProposal{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	p, err := getLegislationProposalTx(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return LegislationProposal{}, fmt.Errorf("legislation: proposal %d not found", id)
	}
	if err != nil {
		return LegislationProposal{}, err
	}
	if p.Status != legislationStatusPending {
		return LegislationProposal{}, fmt.Errorf("%w: proposal %d is already %s (not pending); refusing to apply again", ErrLegislationLifecycle, id, p.Status)
	}
	// Recheck expiry under the row lock. The lazy sweep runs in its own
	// transaction, so a proposal can become due between a caller's lookup/sweep
	// and this lock; an expired draft must never gain a KB entry.
	var expired bool
	if err := tx.QueryRowContext(ctx, `SELECT expires_at IS NOT NULL AND expires_at <= clock_timestamp() FROM legislation_proposals WHERE id=$1`, id).Scan(&expired); err != nil {
		return LegislationProposal{}, err
	}
	if expired {
		if _, err := tx.ExecContext(ctx, `UPDATE legislation_proposals SET status='expired', updated_at=now() WHERE id=$1`, id); err != nil {
			return LegislationProposal{}, err
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: "legislation-expiry", Action: "legislation.expire", ObjectKind: "legislation_proposal", ObjectID: fmt.Sprintf("%d", id),
			Before: map[string]any{"status": legislationStatusPending}, After: map[string]any{"status": legislationStatusExpired, "applied_kb_id": int64(0)},
		}); err != nil {
			return LegislationProposal{}, err
		}
		if err := tx.Commit(); err != nil {
			return LegislationProposal{}, err
		}
		return LegislationProposal{}, fmt.Errorf("%w: proposal %d is already expired (not pending); refusing to apply", ErrLegislationLifecycle, id)
	}
	if err := validateLegislationProposal(p); err != nil {
		return LegislationProposal{}, err
	}
	commands, _ := json.Marshal(p.Commands)
	if p.Commands == nil {
		commands = []byte("[]")
	}
	tags, _ := json.Marshal(p.Tags)
	if p.Tags == nil {
		tags = []byte("[]")
	}
	var kbID int64
	err = tx.QueryRowContext(ctx, `INSERT INTO kb_entries(title,description,detail,commands,tags,source,task_id)
VALUES($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7) ON CONFLICT(title) DO NOTHING RETURNING id`,
		strings.TrimSpace(p.Title), p.Description, p.Detail, string(commands), string(tags), source, opt.TaskID).Scan(&kbID)
	if errors.Is(err, sql.ErrNoRows) {
		return LegislationProposal{}, fmt.Errorf("legislation: a KB entry titled %q already exists", strings.TrimSpace(p.Title))
	}
	if err != nil {
		return LegislationProposal{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE legislation_proposals SET status='applied', applied_kb_id=$2, applied_at=now(), applied_by=$3, expires_at=COALESCE($4, expires_at), updated_at=now() WHERE id=$1 AND status='pending'`,
		id, kbID, actor, expiresAt); err != nil {
		return LegislationProposal{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "legislation.apply", ObjectKind: "legislation_proposal", ObjectID: fmt.Sprintf("%d", id),
		After: map[string]any{"status": legislationStatusApplied, "applied_kb_id": kbID, "task_id": opt.TaskID, "source": source},
	}); err != nil {
		return LegislationProposal{}, err
	}
	updated, err := scanLegislationProposal(tx.QueryRowContext(ctx, `SELECT `+legislationCols+` FROM legislation_proposals WHERE id=$1`, id))
	if err != nil {
		return LegislationProposal{}, err
	}
	if err := tx.Commit(); err != nil {
		return LegislationProposal{}, err
	}
	return updated, nil
}

// --- Target-learning scope and lifecycle ---

const targetLearningCols = `id, task_id, host, kind, line, evidence_exchange_id, control_exchange_id,
COALESCE(death_condition,'{}'::jsonb), status, expired_reason, expired_by_exchange_id, created_at, expired_at,
scope_kind, COALESCE(company_id,0), COALESCE(program_id,0)`

func scanTargetLearning(sc interface{ Scan(...any) error }) (TargetLearning, error) {
	var l TargetLearning
	var dcRaw []byte
	var expiredAt sql.NullTime
	err := sc.Scan(&l.ID, &l.TaskID, &l.Host, &l.Kind, &l.Line, &l.EvidenceExchangeID, &l.ControlExchangeID, &dcRaw,
		&l.Status, &l.ExpiredReason, &l.ExpiredByExchangeID, &l.CreatedAt, &expiredAt, &l.ScopeKind, &l.CompanyID, &l.ProgramID)
	if err != nil {
		return l, err
	}
	logDiscarded("lesson death_condition unmarshal", json.Unmarshal(dcRaw, &l.DeathCondition))
	if expiredAt.Valid {
		t := expiredAt.Time
		l.ExpiredAt = &t
	}
	return l, nil
}

// TargetLearningFilter selects target learnings for operator history.
type TargetLearningFilter struct {
	TaskID    int64
	CompanyID int64
	ProgramID int64
	ScopeKind string
	Status    string
	Host      string
}

// ListTargetLearnings lists target learnings across scopes for operator views.
func (d *DB) ListTargetLearnings(ctx context.Context, f TargetLearningFilter, limit int) ([]TargetLearning, error) {
	out, _, err := d.ListTargetLearningsPage(ctx, f, limit, 0)
	return out, err
}

// ListTargetLearningsPage is the operator pagination form: newest first with a
// keyset cursor applied in SQL (id < beforeID) and hasMore from a limit+1 fetch
// (F-L11). ListTargetLearnings keeps its existing call signature and ordering.
func (d *DB) ListTargetLearningsPage(ctx context.Context, f TargetLearningFilter, limit int, beforeID int64) ([]TargetLearning, bool, error) {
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
	add := func(clause string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if f.TaskID > 0 {
		add("task_id=$%d", f.TaskID)
	}
	if f.CompanyID > 0 {
		add("company_id=$%d", f.CompanyID)
	}
	if f.ProgramID > 0 {
		add("program_id=$%d", f.ProgramID)
	}
	if s := strings.TrimSpace(f.ScopeKind); s != "" {
		if s != LearningScopeTask && s != LearningScopeCompany && s != LearningScopeProgram {
			return nil, false, fmt.Errorf("%w: unknown scope_kind %q", ErrTargetLearningLifecycle, s)
		}
		add("scope_kind=$%d", s)
	}
	if s := strings.TrimSpace(f.Status); s != "" {
		if s != "active" && s != "expired" {
			return nil, false, fmt.Errorf("%w: unknown status %q", ErrTargetLearningLifecycle, s)
		}
		add("status=$%d", s)
	}
	if h := strings.ToLower(strings.TrimSpace(f.Host)); h != "" {
		add("host=$%d", h)
	}
	if beforeID > 0 {
		add("id < $%d", beforeID)
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+targetLearningCols+` FROM target_learnings WHERE %s ORDER BY id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []TargetLearning{}
	for rows.Next() {
		l, err := scanTargetLearning(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// SetTargetLearningScope narrows/assigns a learning's scope with audit. Task
// scope clears program/company selection (company remains provenance from the
// owning task); company/program scopes require the referenced ids to exist.
func (d *DB) SetTargetLearningScope(ctx context.Context, id int64, scopeKind string, companyID, programID int64, actor, reason string) (TargetLearning, error) {
	if d == nil {
		return TargetLearning{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scopeKind = strings.ToLower(strings.TrimSpace(scopeKind))
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > memoryReasonMax {
		return TargetLearning{}, fmt.Errorf("%w: reason too long", ErrTargetLearningLifecycle)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return TargetLearning{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	old, err := scanTargetLearning(tx.QueryRowContext(ctx, `SELECT `+targetLearningCols+` FROM target_learnings WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return TargetLearning{}, fmt.Errorf("%w: target learning %d not found", ErrTargetLearningLifecycle, id)
	}
	if err != nil {
		return TargetLearning{}, err
	}
	var newCompany, newProgram int64
	switch scopeKind {
	case LearningScopeTask:
		_ = tx.QueryRowContext(ctx, `SELECT company_id FROM tasks WHERE id=$1`, old.TaskID).Scan(&newCompany)
	case LearningScopeCompany:
		if companyID <= 0 {
			return TargetLearning{}, fmt.Errorf("%w: company scope requires company_id", ErrTargetLearningLifecycle)
		}
		var exists int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM companies WHERE id=$1`, companyID).Scan(&exists); err != nil {
			return TargetLearning{}, fmt.Errorf("%w: company %d not found", ErrTargetLearningLifecycle, companyID)
		}
		newCompany = companyID
	case LearningScopeProgram:
		if programID <= 0 {
			return TargetLearning{}, fmt.Errorf("%w: program scope requires program_id", ErrTargetLearningLifecycle)
		}
		var exists int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM bounty_programs WHERE id=$1`, programID).Scan(&exists); err != nil {
			return TargetLearning{}, fmt.Errorf("%w: program %d not found", ErrTargetLearningLifecycle, programID)
		}
		newProgram = programID
	default:
		return TargetLearning{}, fmt.Errorf("%w: unknown scope_kind %q", ErrTargetLearningLifecycle, scopeKind)
	}
	// F11: learnings must not transfer across companies/programs. Existing
	// company/program learnings may only keep their scope; a task learning may
	// move to a company/program already authorized by its task_scope.
	taskCompaniesTx := func(taskID int64) (map[int64]bool, error) {
		out := map[int64]bool{}
		rows, qerr := tx.QueryContext(ctx, `SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL`, taskID)
		if qerr != nil {
			return nil, qerr
		}
		defer rows.Close()
		for rows.Next() {
			var cid int64
			if err := rows.Scan(&cid); err != nil {
				return nil, err
			}
			out[cid] = true
		}
		return out, rows.Err()
	}
	programCompany := func(programID int64) int64 {
		var cid int64
		_ = tx.QueryRowContext(ctx, `SELECT company_id FROM bounty_programs WHERE id=$1`, programID).Scan(&cid)
		return cid
	}
	switch old.ScopeKind {
	case LearningScopeTask:
		if scopeKind != LearningScopeTask {
			allowed, terr := taskCompaniesTx(old.TaskID)
			if terr != nil {
				return TargetLearning{}, terr
			}
			if scopeKind == LearningScopeCompany && !allowed[newCompany] {
				return TargetLearning{}, fmt.Errorf("%w: task learning cannot transfer to company %d outside its task_scope", ErrTargetLearningLifecycle, newCompany)
			}
			if scopeKind == LearningScopeProgram {
				pc := programCompany(newProgram)
				if pc <= 0 || !allowed[pc] {
					return TargetLearning{}, fmt.Errorf("%w: task learning cannot transfer to program %d outside its task_scope companies", ErrTargetLearningLifecycle, newProgram)
				}
			}
		}
	case LearningScopeCompany:
		if scopeKind != LearningScopeCompany || newCompany != old.CompanyID {
			return TargetLearning{}, fmt.Errorf("%w: company learning %d cannot be transferred to another company or program", ErrTargetLearningLifecycle, id)
		}
	case LearningScopeProgram:
		if scopeKind != LearningScopeProgram || newProgram != old.ProgramID {
			return TargetLearning{}, fmt.Errorf("%w: program learning %d cannot be transferred to another program or company", ErrTargetLearningLifecycle, id)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE target_learnings SET scope_kind=$2, company_id=NULLIF($3,0), program_id=NULLIF($4,0) WHERE id=$1`,
		id, scopeKind, newCompany, newProgram); err != nil {
		return TargetLearning{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "target_learning.scope_set", ObjectKind: "target_learning", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
		Before: map[string]any{"scope_kind": old.ScopeKind, "company_id": old.CompanyID, "program_id": old.ProgramID},
		After:  map[string]any{"scope_kind": scopeKind, "company_id": newCompany, "program_id": newProgram},
	}); err != nil {
		return TargetLearning{}, err
	}
	updated, err := scanTargetLearning(tx.QueryRowContext(ctx, `SELECT `+targetLearningCols+` FROM target_learnings WHERE id=$1`, id))
	if err != nil {
		return TargetLearning{}, err
	}
	if err := tx.Commit(); err != nil {
		return TargetLearning{}, err
	}
	return updated, nil
}

// ExpireTargetLearningByOperator expires an active learning with actor/reason
// and audit (operator action; distinct from traffic-driven death conditions).
func (d *DB) ExpireTargetLearningByOperator(ctx context.Context, id int64, actor, reason string) (TargetLearning, error) {
	if d == nil {
		return TargetLearning{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "expired by operator"
	}
	if utf8.RuneCountInString(reason) > memoryReasonMax {
		return TargetLearning{}, fmt.Errorf("%w: reason too long", ErrTargetLearningLifecycle)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return TargetLearning{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	old, err := scanTargetLearning(tx.QueryRowContext(ctx, `SELECT `+targetLearningCols+` FROM target_learnings WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return TargetLearning{}, fmt.Errorf("%w: target learning %d not found", ErrTargetLearningLifecycle, id)
	}
	if err != nil {
		return TargetLearning{}, err
	}
	if old.Status != "active" {
		return TargetLearning{}, fmt.Errorf("%w: target learning %d is already %s", ErrTargetLearningLifecycle, id, old.Status)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE target_learnings SET status='expired', expired_reason=$2, expired_by_exchange_id='', expired_at=now() WHERE id=$1`, id, reason); err != nil {
		return TargetLearning{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "target_learning.expire", ObjectKind: "target_learning", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
		Before: map[string]any{"status": "active"}, After: map[string]any{"status": "expired"},
	}); err != nil {
		return TargetLearning{}, err
	}
	updated, err := scanTargetLearning(tx.QueryRowContext(ctx, `SELECT `+targetLearningCols+` FROM target_learnings WHERE id=$1`, id))
	if err != nil {
		return TargetLearning{}, err
	}
	if err := tx.Commit(); err != nil {
		return TargetLearning{}, err
	}
	return updated, nil
}

// GetTargetLearningForTest returns one target learning by id (operator/test read).
func (d *DB) GetTargetLearningForTest(ctx context.Context, id int64) (*TargetLearning, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	l, err := scanTargetLearning(d.QueryRowContext(ctx, `SELECT `+targetLearningCols+` FROM target_learnings WHERE id=$1`, id))
	if err != nil {
		return nil, err
	}
	return &l, nil
}
