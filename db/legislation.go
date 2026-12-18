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

// Legislation proposals (schema v52, P6 from the sapper-v2 gap analysis):
// automated proposals to amend the experiential KB, generated from
// hunt-memory clusters by the server-side generator. A proposal is a draft
// KB entry plus its evidence basis (cluster stats); nothing reaches the KB
// until an agent or operator applies it (status pending -> applied), which
// creates the KB entry and stamps applied_kb_id. Dismissed proposals are
// terminal. Applying is deliberately a separate, reviewed step: the
// generator proposes, a human-facing agent decides.

type LegislationProposal struct {
	ID             int64          `json:"id"`
	Kind           string         `json:"kind"`
	Title          string         `json:"title"`
	Description    string         `json:"description"`
	Detail         string         `json:"detail,omitempty"`
	Commands       []string       `json:"commands,omitempty"`
	Tags           []string       `json:"tags,omitempty"`
	Basis          map[string]any `json:"basis,omitempty"`
	Status         string         `json:"status"`
	AppliedKBID    int64          `json:"applied_kb_id,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	ExpiresAt      *time.Time     `json:"expires_at,omitempty"`
	AppliedAt      *time.Time     `json:"applied_at,omitempty"`
	AppliedBy      string         `json:"applied_by,omitempty"`
	DismissedAt    *time.Time     `json:"dismissed_at,omitempty"`
	DismissedBy    string         `json:"dismissed_by,omitempty"`
	DismissReason  string         `json:"dismiss_reason,omitempty"`
	RolledBackAt   *time.Time     `json:"rolled_back_at,omitempty"`
	RolledBackBy   string         `json:"rolled_back_by,omitempty"`
	RollbackReason string         `json:"rollback_reason,omitempty"`
	UpdatedAt      *time.Time     `json:"updated_at,omitempty"`
}

const (
	legislationStatusPending    = "pending"
	legislationStatusApplied    = "applied"
	legislationStatusDismissed  = "dismissed"
	legislationStatusExpired    = "expired"
	legislationStatusRolledBack = "rolled_back"

	legislationKindKB        = "kb"
	legislationListDefault   = 20
	legislationListMax       = 100
	legislationLastNoteChars = 200
)

// validateLegislationProposal enforces the same shape limits as a KB entry,
// because applying a proposal creates that KB entry verbatim: a proposal
// that cannot become a KB entry must not be stored.
func validateLegislationProposal(p LegislationProposal) error {
	if strings.TrimSpace(p.Title) == "" {
		return errors.New("legislation: title is required")
	}
	if p.Kind != "" && p.Kind != legislationKindKB {
		return fmt.Errorf("legislation: unsupported kind %q (only %q in this pass)", p.Kind, legislationKindKB)
	}
	return validateKBEntry(KBEntry{
		Title: p.Title, Description: p.Description, Detail: p.Detail,
		Commands: p.Commands, Tags: p.Tags,
	})
}

const legislationCols = `id, kind, title, description, detail, commands, tags, basis, status, applied_kb_id, created_at,
COALESCE(expires_at, NULL), applied_at, applied_by, dismissed_at, dismissed_by, dismiss_reason, rolled_back_at, rolled_back_by, rollback_reason, updated_at`

func scanLegislationProposal(s interface{ Scan(...any) error }) (LegislationProposal, error) {
	var p LegislationProposal
	var commandsRaw, tagsRaw, basisRaw []byte
	var expires, appliedAt, dismissedAt, rolledBackAt, updatedAt sql.NullTime
	err := s.Scan(&p.ID, &p.Kind, &p.Title, &p.Description, &p.Detail, &commandsRaw, &tagsRaw, &basisRaw, &p.Status, &p.AppliedKBID, &p.CreatedAt,
		&expires, &appliedAt, &p.AppliedBy, &dismissedAt, &p.DismissedBy, &p.DismissReason, &rolledBackAt, &p.RolledBackBy, &p.RollbackReason, &updatedAt)
	if err != nil {
		return LegislationProposal{}, err
	}
	if expires.Valid {
		t := expires.Time
		p.ExpiresAt = &t
	}
	if appliedAt.Valid {
		t := appliedAt.Time
		p.AppliedAt = &t
	}
	if dismissedAt.Valid {
		t := dismissedAt.Time
		p.DismissedAt = &t
	}
	if rolledBackAt.Valid {
		t := rolledBackAt.Time
		p.RolledBackAt = &t
	}
	if updatedAt.Valid {
		t := updatedAt.Time
		p.UpdatedAt = &t
	}
	logDiscarded("scanLegislationProposal commands", json.Unmarshal(commandsRaw, &p.Commands))
	logDiscarded("scanLegislationProposal tags", json.Unmarshal(tagsRaw, &p.Tags))
	if len(basisRaw) > 0 {
		logDiscarded("scanLegislationProposal basis", json.Unmarshal(basisRaw, &p.Basis))
	}
	return p, nil
}

func marshalLegislationJSON(v any, empty string) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return empty
	}
	return string(raw)
}

// InsertLegislationProposal stores a new pending proposal. Dedupe is by
// pending title (the partial unique index uq_legislation_pending_title):
// when an identical title is already pending, nothing is inserted and the
// existing row's id is returned with inserted=false. A title that was
// applied or dismissed earlier may be proposed again.
func (d *DB) InsertLegislationProposal(ctx context.Context, p LegislationProposal) (int64, bool, error) {
	if err := validateLegislationProposal(p); err != nil {
		return 0, false, err
	}
	kind := p.Kind
	if kind == "" {
		kind = legislationKindKB
	}
	commands := marshalLegislationJSON(p.Commands, "[]")
	if p.Commands == nil {
		commands = "[]"
	}
	tags := marshalLegislationJSON(p.Tags, "[]")
	if p.Tags == nil {
		tags = "[]"
	}
	basis := marshalLegislationJSON(p.Basis, "{}")
	if p.Basis == nil {
		basis = "{}"
	}
	title := strings.TrimSpace(p.Title)
	var id int64
	err := d.QueryRowContext(ctx, `INSERT INTO legislation_proposals(kind,title,description,detail,commands,tags,basis,status,expires_at)
		VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb,'pending',$8)
		ON CONFLICT (title) WHERE status = 'pending' DO NOTHING RETURNING id`,
		kind, title, p.Description, p.Detail, commands, tags, basis, p.ExpiresAt).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		// An identical title is already pending: report that row.
		var existing int64
		if qerr := d.QueryRowContext(ctx,
			`SELECT id FROM legislation_proposals WHERE title=$1 AND status='pending'`, title).Scan(&existing); qerr != nil {
			return 0, false, fmt.Errorf("legislation: dedupe lookup for %q: %w", title, qerr)
		}
		return existing, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// ListLegislationProposals returns proposals newest-filtered by status
// (oldest first within the filter, so a review queue drains FIFO). An empty
// status lists every status.
func (d *DB) ListLegislationProposals(ctx context.Context, status string, limit int) ([]LegislationProposal, error) {
	status = strings.TrimSpace(status)
	switch status {
	case "", legislationStatusPending, legislationStatusApplied, legislationStatusDismissed, legislationStatusExpired, legislationStatusRolledBack:
	default:
		return nil, fmt.Errorf("legislation: unknown status %q", status)
	}
	if _, err := d.ExpireLegislationProposals(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = legislationListDefault
	}
	if limit > legislationListMax {
		limit = legislationListMax
	}
	rows, err := d.QueryContext(ctx, `SELECT `+legislationCols+` FROM legislation_proposals
		WHERE ($1 = '' OR status = $1) ORDER BY id ASC LIMIT $2`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LegislationProposal{}
	for rows.Next() {
		p, err := scanLegislationProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListLegislationProposalsPage is the operator pagination form: newest first,
// keyset cursor beforeID (return rows with id < beforeID), and hasMore reported
// from a limit+1 SQL fetch. The cursor is applied in SQL so an older page is
// never emptied by a post-LIMIT filter (F-L11).
func (d *DB) ListLegislationProposalsPage(ctx context.Context, status string, limit int, beforeID int64) ([]LegislationProposal, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	status = strings.TrimSpace(status)
	switch status {
	case "", legislationStatusPending, legislationStatusApplied, legislationStatusDismissed, legislationStatusExpired, legislationStatusRolledBack:
	default:
		return nil, false, fmt.Errorf("legislation: unknown status %q", status)
	}
	if _, err := d.ExpireLegislationProposals(ctx); err != nil {
		return nil, false, err
	}
	if limit <= 0 {
		limit = legislationListDefault
	}
	if limit > legislationListMax {
		limit = legislationListMax
	}
	args := []any{status, beforeID, limit + 1}
	rows, err := d.QueryContext(ctx, `SELECT `+legislationCols+` FROM legislation_proposals
		WHERE ($1 = '' OR status = $1) AND ($2 = 0 OR id < $2) ORDER BY id DESC LIMIT $3`, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []LegislationProposal{}
	for rows.Next() {
		p, err := scanLegislationProposal(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, p)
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

// GetLegislationProposal returns one proposal, or (nil, nil) when absent.
func (d *DB) GetLegislationProposal(ctx context.Context, id int64) (*LegislationProposal, error) {
	if _, err := d.ExpireLegislationProposals(ctx); err != nil {
		return nil, err
	}
	p, err := scanLegislationProposal(d.QueryRowContext(ctx, `SELECT `+legislationCols+` FROM legislation_proposals WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// MarkLegislationApplied transitions a pending proposal to applied and
// records the KB entry it created. It fails when the proposal is not
// pending (already applied, dismissed, or missing), so a double-apply can
// never silently stamp a second KB id over the first.
func (d *DB) MarkLegislationApplied(ctx context.Context, id, kbID int64) error {
	return d.MarkLegislationAppliedBy(ctx, id, kbID, "agent")
}

// MarkLegislationAppliedBy transitions a pending proposal to applied with an
// actor (empty defaults to "agent") and stamps applied_at.
func (d *DB) MarkLegislationAppliedBy(ctx context.Context, id, kbID int64, actor string) error {
	if kbID <= 0 {
		return errors.New("legislation: applied kb id must be positive")
	}
	if _, err := d.ExpireLegislationProposals(ctx); err != nil {
		return err
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "agent"
	}
	res, err := d.ExecContext(ctx, `UPDATE legislation_proposals SET status='applied', applied_kb_id=$2, applied_at=now(), applied_by=$3
		WHERE id=$1 AND status='pending'`, id, kbID, actor)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("legislation: proposal %d is not pending (already applied, dismissed, or missing)", id)
	}
	return nil
}

// TrimLegislationLastNote bounds a hunt-memory last-note for inclusion in a
// proposal detail: single-line, whitespace-collapsed, capped. Exported
// because the generator (server package) builds proposal text from it.
func TrimLegislationLastNote(note string) string {
	note = strings.Join(strings.Fields(strings.TrimSpace(note)), " ")
	if len(note) > legislationLastNoteChars {
		note = note[:legislationLastNoteChars]
	}
	return note
}
