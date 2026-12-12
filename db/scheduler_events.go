package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ---------- scheduler_events (SV-4 outbox) ----------

// defaultSchedulerClaimLease is the claim lease applied when
// ClaimSchedulerEvent is called with a non-positive lease (SV-4, schema
// v50). It matches the 60-second stale-claim window in
// pendingSchedulerEventsQuery, so a default-claimed row reappears in
// pending exactly when its lease lapses.
const defaultSchedulerClaimLease = 60 * time.Second

// schedulerClaimLease resolves a caller-supplied lease: non-positive
// means the default.
func schedulerClaimLease(lease time.Duration) time.Duration {
	if lease <= 0 {
		return defaultSchedulerClaimLease
	}
	return lease
}

// claimSchedulerEventQuery atomically claims one unfired event: it stamps
// claimed_at=now() only when the row is unclaimed or its previous claim's
// lease has expired, so exactly one competing consumer wins (SV-4).
const claimSchedulerEventQuery = `UPDATE scheduler_events SET claimed_at=now()
WHERE key=$1 AND fired_at IS NULL AND (claimed_at IS NULL OR claimed_at < now() - $2::interval)`

// pendingSchedulerEventsQuery drains unfired, unclaimed-or-stale events
// oldest-first: a fresh claim hides its row from other consumers until
// the 60-second lease lapses (SV-4). fired_at is selected (always NULL
// under its predicate) so the shared scan populates FiredAt uniformly.
const pendingSchedulerEventsQuery = `SELECT key, kind, payload, created_at, fired_at FROM scheduler_events
WHERE fired_at IS NULL AND (claimed_at IS NULL OR claimed_at < now() - interval '60 seconds')
ORDER BY created_at, key LIMIT $1`

// getSchedulerEventQuery fetches one outbox row by key, fired-retained
// rows included, so a consumer can tell "already fired" (FiredAt set)
// apart from "absent" (no row) within the GC retention window (SV-4).
const getSchedulerEventQuery = `SELECT key, kind, payload, created_at, fired_at FROM scheduler_events
WHERE key=$1`

// markSchedulerEventFiredQuery stamps both fired_at (the GC and pending
// semantics) and claimed_at (the firing consumer's claim, SV-4).
const markSchedulerEventFiredQuery = `UPDATE scheduler_events SET fired_at=now(), claimed_at=now() WHERE key=$1`

// SchedulerEvent is one row of the scheduler outbox (scheduler_events,
// schema v49; claimed_at added in v50): a producer enqueues it by key,
// a consumer drains PendingSchedulerEvents and then marks it fired (or
// deletes it). FiredAt is nil while the event is pending and stamped
// once fired; a fired row retained until GC carries it via
// GetSchedulerEvent.
type SchedulerEvent struct {
	Key       string
	Kind      string
	Payload   string
	CreatedAt time.Time
	FiredAt   *time.Time
}

// scanSchedulerEvent scans one scheduler_events row (key, kind, payload,
// created_at, fired_at) shared by PendingSchedulerEvents and
// GetSchedulerEvent: a NULL fired_at maps to a nil FiredAt.
func scanSchedulerEvent(sc interface{ Scan(...any) error }) (*SchedulerEvent, error) {
	var e SchedulerEvent
	var fired sql.NullTime
	if err := sc.Scan(&e.Key, &e.Kind, &e.Payload, &e.CreatedAt, &fired); err != nil {
		return nil, err
	}
	if fired.Valid {
		t := fired.Time
		e.FiredAt = &t
	}
	return &e, nil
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

// ClaimSchedulerEvent atomically claims one unfired outbox event for
// lease (default 60s when lease <= 0) by stamping claimed_at=now() —
// but only when the event is unclaimed or its previous claim has expired.
// It reports whether this caller won the claim: (false, nil) means
// another consumer holds a fresh lease, the event already fired, or no
// such key exists. The single UPDATE makes the win/lose decision atomic
// across replicas, closing the double-fire window where two consumers
// both drain the same pending row (SV-4).
func (d *DB) ClaimSchedulerEvent(key string, lease time.Duration) (bool, error) {
	res, err := d.Exec(claimSchedulerEventQuery, key, schedulerClaimLease(lease).String())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// PendingSchedulerEvents returns unfired, unclaimed-or-stale outbox
// events oldest-first (created_at, then key as a deterministic tie-break
// for rows stamped in the same transaction) up to limit: fired rows and
// rows under a fresh claim lease are excluded. limit <= 0 means
// schedEventBatchLimit (1000, the same drain bound the scheduler watermark
// queries use): a large backlog drains over successive polls.
func (d *DB) PendingSchedulerEvents(limit int) ([]SchedulerEvent, error) {
	if limit <= 0 {
		limit = schedEventBatchLimit
	}
	rows, err := d.Query(pendingSchedulerEventsQuery, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SchedulerEvent
	for rows.Next() {
		e, err := scanSchedulerEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// GetSchedulerEvent returns the outbox event with key, or (nil, nil)
// when no such event exists. Unlike PendingSchedulerEvents it also
// returns fired rows retained until GC (FiredAt set), so a consumer
// switching its retire path from delete-on-fire to mark-on-fire can
// distinguish "already fired" from "absent" across restarts within
// the retention window — EnqueueSchedulerEvent dedups against the
// retained row in the meantime.
func (d *DB) GetSchedulerEvent(key string) (*SchedulerEvent, error) {
	e, err := scanSchedulerEvent(d.QueryRow(getSchedulerEventQuery, key))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return e, err
}

// MarkSchedulerEventFired stamps fired_at=now() (and claimed_at=now(), so
// the firing consumer's claim is on record) on one outbox event so it
// leaves PendingSchedulerEvents. Marking an already-fired event re-stamps
// it. It returns an error when no event with the key exists, so a mistyped
// or already-deleted key cannot pass silently.
func (d *DB) MarkSchedulerEventFired(key string) error {
	res, err := d.Exec(markSchedulerEventFiredQuery, key)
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
