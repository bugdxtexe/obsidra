package db

import (
	"fmt"
	"strings"
	"time"
)

// ---------- scheduler_events (SV-4 outbox) ----------

// SchedulerEvent is one pending row of the scheduler outbox
// (scheduler_events, schema v49): a producer enqueues it by key, a consumer
// drains PendingSchedulerEvents and then marks it fired (or deletes it).
type SchedulerEvent struct {
	Key       string
	Kind      string
	Payload   string
	CreatedAt time.Time
}

// EnqueueSchedulerEvent inserts one outbox event, deduplicated on key:
// INSERT ... ON CONFLICT (key) DO NOTHING. It reports whether the row was
// actually inserted — (false, nil) means an event with this key already
// exists (pending or fired), so a producer retry or a second replica
// enqueuing the same event is a harmless no-op instead of a double-fire.
// An empty/blank key is rejected before touching the DB.
func (d *DB) EnqueueSchedulerEvent(key, kind, payload string) (bool, error) {
	if strings.TrimSpace(key) == "" {
		return false, fmt.Errorf("enqueue scheduler event: key is required")
	}
	res, err := d.Exec(`INSERT INTO scheduler_events(key,kind,payload) VALUES ($1,$2,$3)
ON CONFLICT (key) DO NOTHING`, key, kind, payload)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// PendingSchedulerEvents returns unfired outbox events (fired_at IS NULL)
// oldest-first (created_at, then key as a deterministic tie-break for rows
// stamped in the same transaction) up to limit. limit <= 0 means
// schedEventBatchLimit (1000, the same drain bound the scheduler watermark
// queries use): a large backlog drains over successive polls.
func (d *DB) PendingSchedulerEvents(limit int) ([]SchedulerEvent, error) {
	if limit <= 0 {
		limit = schedEventBatchLimit
	}
	rows, err := d.Query(`SELECT key, kind, payload, created_at FROM scheduler_events
WHERE fired_at IS NULL ORDER BY created_at, key LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SchedulerEvent
	for rows.Next() {
		var e SchedulerEvent
		if err := rows.Scan(&e.Key, &e.Kind, &e.Payload, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// MarkSchedulerEventFired stamps fired_at=now() on one outbox event so it
// leaves PendingSchedulerEvents. Marking an already-fired event re-stamps
// it. It returns an error when no event with the key exists, so a mistyped
// or already-deleted key cannot pass silently.
func (d *DB) MarkSchedulerEventFired(key string) error {
	res, err := d.Exec(`UPDATE scheduler_events SET fired_at=now() WHERE key=$1`, key)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("mark scheduler event fired: key %q not found", key)
	}
	return nil
}

// DeleteSchedulerEvent removes one outbox event outright. It returns an
// error when no event with the key exists (see MarkSchedulerEventFired).
func (d *DB) DeleteSchedulerEvent(key string) error {
	res, err := d.Exec(`DELETE FROM scheduler_events WHERE key=$1`, key)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("delete scheduler event: key %q not found", key)
	}
	return nil
}

// deleteFiredSchedulerEventsQuery is the SV-4 GC sweep: fired rows only,
// strictly older than the cutoff.
const deleteFiredSchedulerEventsQuery = `DELETE FROM scheduler_events
WHERE fired_at IS NOT NULL AND fired_at < $1`

// DeleteFiredSchedulerEvents garbage-collects the outbox (SV-4): it
// deletes every fired event whose fired_at is strictly before before
// and returns how many rows were removed. Pending events (fired_at IS
// NULL) and recently fired events are kept, so a consumer can sweep
// aged-out history without disturbing rows still in flight. A repeat
// call at the same cutoff deletes nothing.
func (d *DB) DeleteFiredSchedulerEvents(before time.Time) (int64, error) {
	res, err := d.Exec(deleteFiredSchedulerEventsQuery, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
