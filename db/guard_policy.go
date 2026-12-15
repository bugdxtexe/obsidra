package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// GuardPolicyRevisionSetting is the settings key holding the monotonic global
// revision of the effective intercept policy. Every legitimate rule/judge/tool/
// asset-rule mutation bumps it; a per-task snapshot whose digest differs from
// the current effective policy while this revision is unchanged is treated as
// tampering and fails closed.
const GuardPolicyRevisionSetting = "guard_policy_revision"

// GuardPolicyRecord is one write-once sealed snapshot row.
type GuardPolicyRecord struct {
	TaskID         int64
	Revision       int64
	GlobalRevision int64
	Digest         string
	Snapshot       []byte
	Source         string
	SealedAt       time.Time
}

// GuardPolicyGlobalRevision reads the current global policy revision (0 if no
// mutation has been recorded yet).
func (d *DB) GuardPolicyGlobalRevision(ctx context.Context) (int64, error) {
	var raw string
	err := d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, GuardPolicyRevisionSetting).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var n int64
	if _, err := fmtSscanInt(raw, &n); err != nil {
		return 0, nil
	}
	return n, nil
}

// BumpGuardPolicyGlobalRevision atomically advances the global revision and
// returns the new value.
func (d *DB) BumpGuardPolicyGlobalRevision(ctx context.Context) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var n int64
	err := d.QueryRowContext(ctx, `INSERT INTO settings(key,value) VALUES($1,'1')
		ON CONFLICT(key) DO UPDATE SET value=((settings.value)::bigint + 1)::text
		RETURNING value::bigint`, GuardPolicyRevisionSetting).Scan(&n)
	return n, err
}

func (d *DB) bumpGuardPolicyRevision() {
	_, _ = d.BumpGuardPolicyGlobalRevision(context.Background())
}

func fmtSscanInt(raw string, out *int64) (int, error) {
	var n int64
	neg := false
	i := 0
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
		i++
	}
	if i < len(raw) && raw[i] == '-' {
		neg = true
		i++
	}
	start := i
	for i < len(raw) && raw[i] >= '0' && raw[i] <= '9' {
		n = n*10 + int64(raw[i]-'0')
		i++
	}
	if i == start {
		return 0, errors.New("not an integer")
	}
	if neg {
		n = -n
	}
	*out = n
	return i, nil
}

// LatestTaskGuardPolicy returns the newest sealed policy for a task, or nil.
func (d *DB) LatestTaskGuardPolicy(ctx context.Context, taskID int64) (*GuardPolicyRecord, error) {
	var r GuardPolicyRecord
	err := d.QueryRowContext(ctx, `SELECT task_id,revision,global_revision,digest,snapshot,source,sealed_at
		FROM task_guard_policy WHERE task_id=$1 ORDER BY revision DESC LIMIT 1`, taskID).
		Scan(&r.TaskID, &r.Revision, &r.GlobalRevision, &r.Digest, &r.Snapshot, &r.Source, &r.SealedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// InsertTaskGuardPolicy inserts a write-once revision row.
func (d *DB) InsertTaskGuardPolicy(ctx context.Context, r GuardPolicyRecord) error {
	if r.SealedAt.IsZero() {
		r.SealedAt = time.Now().UTC()
	}
	_, err := d.ExecContext(ctx, `INSERT INTO task_guard_policy(task_id,revision,global_revision,digest,snapshot,source,sealed_at)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, r.TaskID, r.Revision, r.GlobalRevision, r.Digest, r.Snapshot, r.Source, r.SealedAt)
	return err
}
