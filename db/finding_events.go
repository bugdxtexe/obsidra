package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrFindingTransitionRefused is returned when a status change would publish an
// unverified or unreported finding as a result. The findings row is the projection
// of a sequence of gated transitions; this error is that gate.
var ErrFindingTransitionRefused = errors.New("finding transition refused")

// FindingEvent is one append-only finding mutation record.
type FindingEvent struct {
	ID         int64     `json:"id"`
	FindingID  int64     `json:"finding_id"`
	Kind       string    `json:"kind"`  // status_change | triage | field_change | report | verification
	Actor      string    `json:"actor"` // worker | triager | planner | api | system
	FromStatus string    `json:"from_status,omitempty"`
	ToStatus   string    `json:"to_status,omitempty"`
	Field      string    `json:"field,omitempty"`
	OldValue   string    `json:"old_value,omitempty"`
	NewValue   string    `json:"new_value,omitempty"`
	Note       string    `json:"note,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

const findingEventCols = `id,finding_id,kind,actor,from_status,to_status,field,old_value,new_value,note,created_at`

// appendFindingEventTx appends one event inside the caller's transaction.
func appendFindingEventTx(ctx context.Context, tx *sql.Tx, e FindingEvent) error {
	if e.FindingID <= 0 {
		return fmt.Errorf("%w: finding id is required", ErrFindingTransitionRefused)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO findings_events(finding_id,kind,actor,from_status,to_status,field,old_value,new_value,note)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		e.FindingID, e.Kind, e.Actor, e.FromStatus, e.ToStatus, e.Field, e.OldValue, e.NewValue, e.Note)
	return err
}

// AppendFindingEvent records one event outside a caller transaction.
func (d *DB) AppendFindingEvent(e FindingEvent) error {
	if e.Actor == "" {
		e.Actor = "system"
	}
	_, err := d.Exec(`INSERT INTO findings_events(finding_id,kind,actor,from_status,to_status,field,old_value,new_value,note)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		e.FindingID, e.Kind, e.Actor, e.FromStatus, e.ToStatus, e.Field, e.OldValue, e.NewValue, e.Note)
	return err
}

// FindingEvents returns a finding's audit trail, newest first.
func (d *DB) FindingEvents(findingID int64, limit int) ([]FindingEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+findingEventCols+` FROM findings_events WHERE finding_id=$1 ORDER BY id DESC LIMIT $2`, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingEvent
	for rows.Next() {
		var e FindingEvent
		if err := rows.Scan(&e.ID, &e.FindingID, &e.Kind, &e.Actor, &e.FromStatus, &e.ToStatus, &e.Field, &e.OldValue, &e.NewValue, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// validateFindingTransition is the result gate: confirmed means the finding is
// accepted evidence, so it requires a verified verification state and a
// non-empty report. Fixed is a post-acceptance lifecycle state (operator action
// or a completed retest); retestFixedPromotable controls which prior states may
// be promoted, so it is intentionally not gated here.
func validateFindingTransition(status, verificationStatus, report string) error {
	switch status {
	case FindingConfirmed:
		if !strings.EqualFold(strings.TrimSpace(verificationStatus), VerificationVerified) {
			return fmt.Errorf("%w: confirmed requires verification_status=verified (have %q)", ErrFindingTransitionRefused, verificationStatus)
		}
		if strings.TrimSpace(report) == "" {
			return fmt.Errorf("%w: confirmed requires a non-empty report", ErrFindingTransitionRefused)
		}
	}
	return nil
}
