package db

import (
	"context"
	"errors"
	"time"
)

// PruneLLMRecords deletes up to limit rows older than olderThan. It deletes in
// batches so a large llm_records table (full request/response bodies can be
// hundreds of KB per row) does not hold one long transaction or huge WAL spike.
func (d *DB) PruneLLMRecords(ctx context.Context, olderThan time.Duration, limit int) (int64, error) {
	if olderThan <= 0 {
		return 0, errors.New("llm record retention must be positive")
	}
	if limit <= 0 {
		limit = 500
	}
	res, err := d.ExecContext(ctx, `
DELETE FROM llm_records WHERE id IN (
    SELECT id FROM llm_records
    WHERE ts < now() - make_interval(secs => $1)
    ORDER BY ts ASC, id ASC
    LIMIT $2
)`, olderThan.Seconds(), limit)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneLLMRecordsToLimit keeps the newest maxRows rows and deletes up to limit
// older rows beyond that cap. llm_records has no natural bound (one row per LLM
// call, each holding full bodies), so a row cap is the hard disk-growth guard.
func (d *DB) PruneLLMRecordsToLimit(ctx context.Context, maxRows, limit int) (int64, error) {
	if maxRows < 0 {
		return 0, errors.New("llm record row limit must not be negative")
	}
	if limit <= 0 {
		limit = 500
	}
	res, err := d.ExecContext(ctx, `
DELETE FROM llm_records WHERE id IN (
    SELECT id FROM llm_records
    ORDER BY ts ASC, id ASC
    OFFSET $1 LIMIT $2
)`, maxRows, limit)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LLMRecordStats reports the row count, age range and physical table size
// (including indexes/TOAST) for diagnostics and the settings endpoint.
func (d *DB) LLMRecordStats(ctx context.Context) (rows int, oldest, newest time.Time, bytes int64, err error) {
	err = d.QueryRowContext(ctx, `
SELECT COUNT(*)::int,
       COALESCE(to_timestamp(min(extract(epoch FROM ts))), to_timestamp(0)),
       COALESCE(to_timestamp(max(extract(epoch FROM ts))), to_timestamp(0)),
       pg_total_relation_size('llm_records')
FROM llm_records`).Scan(&rows, &oldest, &newest, &bytes)
	return rows, oldest, newest, bytes, err
}
