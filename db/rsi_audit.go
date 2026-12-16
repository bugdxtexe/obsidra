package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Shared RSI operator audit log (schema v62). Every operator control action in
// the RSI evolution plane writes an append-only row in the same transaction as
// the action itself. Callers pass allowlisted structural summaries (ids,
// statuses, counts, thresholds, digests, mode names) — never secrets, raw
// headers/cookies, full reports/artifacts, or target PII.

const (
	rsiAuditActorMax        = 120
	rsiAuditActionMax       = 120
	rsiAuditObjectKindMax   = 80
	rsiAuditObjectIDMax     = 200
	rsiAuditReasonMax       = 2000
	rsiAuditPayloadMaxBytes = 16 << 10
)

// RSIAuditEntry is one validated operator-audit record to append.
type RSIAuditEntry struct {
	Actor      string
	Action     string
	ObjectKind string
	ObjectID   string
	Reason     string
	Before     any
	After      any
}

// RSIAuditFilter selects audit rows for ListRSIAudit. Zero values mean no
// filter. BeforeID pages strictly older rows (id < BeforeID).
type RSIAuditFilter struct {
	Actor      string
	Action     string
	ObjectKind string
	ObjectID   string
	Since      time.Time
	Limit      int
	BeforeID   int64
}

// RSIAuditRow is one stored append-only operator audit row.
type RSIAuditRow struct {
	ID         int64           `json:"id"`
	Actor      string          `json:"actor"`
	Action     string          `json:"action"`
	ObjectKind string          `json:"object_kind"`
	ObjectID   string          `json:"object_id"`
	Reason     string          `json:"reason"`
	Before     json.RawMessage `json:"before"`
	After      json.RawMessage `json:"after"`
	CreatedAt  time.Time       `json:"created_at"`
}

// rsiAuditQuerier is satisfied by both *DB and *sql.Tx so callers can append
// audit rows inside the same transaction as the action they audit.
type rsiAuditQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// AppendRSIAudit validates and appends one operator-audit row. Passing a nil
// DB/Tx fails cleanly with a "no database" error; the DB trigger rejects any
// later UPDATE/DELETE/TRUNCATE.
func AppendRSIAudit(ctx context.Context, q rsiAuditQuerier, e RSIAuditEntry) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if q == nil {
		return 0, fmt.Errorf("no database")
	}
	switch v := q.(type) {
	case *DB:
		if v == nil {
			return 0, fmt.Errorf("no database")
		}
	case *sql.Tx:
		if v == nil {
			return 0, fmt.Errorf("no database")
		}
	}
	e.Actor = strings.TrimSpace(e.Actor)
	e.Action = strings.TrimSpace(e.Action)
	e.ObjectKind = strings.TrimSpace(e.ObjectKind)
	e.ObjectID = strings.TrimSpace(e.ObjectID)
	e.Reason = strings.TrimSpace(e.Reason)
	if e.Actor == "" || utf8.RuneCountInString(e.Actor) > rsiAuditActorMax {
		return 0, fmt.Errorf("audit actor must be 1..%d characters", rsiAuditActorMax)
	}
	if e.Action == "" || utf8.RuneCountInString(e.Action) > rsiAuditActionMax {
		return 0, fmt.Errorf("audit action must be 1..%d characters", rsiAuditActionMax)
	}
	if e.ObjectKind == "" || utf8.RuneCountInString(e.ObjectKind) > rsiAuditObjectKindMax {
		return 0, fmt.Errorf("audit object_kind must be 1..%d characters", rsiAuditObjectKindMax)
	}
	if utf8.RuneCountInString(e.ObjectID) > rsiAuditObjectIDMax {
		return 0, fmt.Errorf("audit object_id must be at most %d characters", rsiAuditObjectIDMax)
	}
	if utf8.RuneCountInString(e.Reason) > rsiAuditReasonMax {
		return 0, fmt.Errorf("audit reason must be at most %d characters", rsiAuditReasonMax)
	}
	before, err := rsiAuditJSON(e.Before)
	if err != nil {
		return 0, fmt.Errorf("audit before: %w", err)
	}
	after, err := rsiAuditJSON(e.After)
	if err != nil {
		return 0, fmt.Errorf("audit after: %w", err)
	}
	var id int64
	if err := q.QueryRowContext(ctx, `
INSERT INTO rsi_audit_log(actor, action, object_kind, object_id, reason, before, after)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		e.Actor, e.Action, e.ObjectKind, e.ObjectID, e.Reason, before, after).Scan(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func rsiAuditJSON(v any) (string, error) {
	if v == nil {
		return "{}", nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("payload is not JSON-serializable")
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "{}", nil
	}
	if len(raw) > rsiAuditPayloadMaxBytes {
		return "", fmt.Errorf("payload exceeds %d bytes", rsiAuditPayloadMaxBytes)
	}
	return trimmed, nil
}

// ListRSIAudit returns audit rows newest first with optional filters and
// before-id pagination. It reports hasMore=true when an additional older row
// exists beyond the page.
func (d *DB) ListRSIAudit(ctx context.Context, f RSIAuditFilter) ([]RSIAuditRow, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	add := func(clause string, arg any) {
		args = append(args, arg)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if v := strings.TrimSpace(f.Actor); v != "" {
		add("actor=$%d", v)
	}
	if v := strings.TrimSpace(f.Action); v != "" {
		add("action=$%d", v)
	}
	if v := strings.TrimSpace(f.ObjectKind); v != "" {
		add("object_kind=$%d", v)
	}
	if v := strings.TrimSpace(f.ObjectID); v != "" {
		add("object_id=$%d", v)
	}
	if !f.Since.IsZero() {
		add("created_at >= $%d", f.Since.UTC())
	}
	if f.BeforeID > 0 {
		add("id < $%d", f.BeforeID)
	}
	args = append(args, limit+1)
	query := fmt.Sprintf(`SELECT id, actor, action, object_kind, object_id, reason, before, after, created_at
FROM rsi_audit_log WHERE %s ORDER BY created_at DESC, id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args))
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []RSIAuditRow{}
	for rows.Next() {
		var r RSIAuditRow
		var before, after []byte
		if err := rows.Scan(&r.ID, &r.Actor, &r.Action, &r.ObjectKind, &r.ObjectID, &r.Reason, &before, &after, &r.CreatedAt); err != nil {
			return nil, false, err
		}
		r.Before = json.RawMessage(before)
		r.After = json.RawMessage(after)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := false
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
	}
	return out, hasMore, nil
}
