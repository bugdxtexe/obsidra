package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"obsidra/notify"
)

// This file is the channel-config and event layer of IM push. Delivery claiming and state
// transitions live in db/notification_delivery.go.
//
// Two invariants; keep them when touching this file:
//
//  1. The finding-writing transaction (RecordFindingTx) only calls InsertNotificationEventTx for one
//     blind insert; it reads no notification table and matches no filter. Any read introduced here
//     can pollute or even abort the finding write because of a user's misconfigured filter.
//  2. Filter matching never errors: malformed config counts as "matched" (see notify.Match). Better
//     to over-push than to miss a push.

// ErrNotificationChannelNotFound: the channel does not exist.
var ErrNotificationChannelNotFound = errors.New("notification channel not found")

// Delivery states.
const (
	NotifyStatePending = "pending" // to send
	NotifyStateSending = "sending" // claimed by a dispatcher, lease not expired
	NotifyStateSent    = "sent"    // delivered
	NotifyStateFailed  = "failed"  // retries exhausted or permanently failed; can be resent manually
	NotifyStateSkipped = "skipped" // channel disabled, no longer sent
)

// Push modes.
const (
	NotifyModeRealtime = "realtime"
	NotifyModeDigest   = "digest"
)

// ValidNotifyMode whitelist-checks the push mode (same reasoning as findings.status: no DB CHECK,
// easy to extend later).
func ValidNotifyMode(m string) bool {
	return m == NotifyModeRealtime || m == NotifyModeDigest
}

// NotificationChannel is one channel instance config. Config and Filter stay raw JSON; parsing is
// left to the notify package — the db layer does not understand their fields.
type NotificationChannel struct {
	ID     int64           `json:"id"`
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Mode   string          `json:"mode"`
	Config json.RawMessage `json:"config"`
	Filter json.RawMessage `json:"filter"`
	// Enabled is a pointer to tell "field not passed" apart from "explicitly false" —
	// the UI switch control only submits the fields that changed.
	Enabled    *bool     `json:"enabled,omitempty"`
	RatePerMin int       `json:"rate_per_min"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// IsEnabled reports whether the channel is enabled; a nil Enabled (not loaded) counts as enabled.
func (c *NotificationChannel) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

// NotificationEvent is one event fact. FindingID is 0 for bounty program events, which have no finding.
type NotificationEvent struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	FindingID int64           `json:"finding_id"`
	Snapshot  json.RawMessage `json:"snapshot"`
	CreatedAt time.Time       `json:"created_at"`
}

const notificationChannelCols = `id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at`

func scanNotificationChannel(sc interface{ Scan(...any) error }) (*NotificationChannel, error) {
	var c NotificationChannel
	var enabled bool
	if err := sc.Scan(&c.ID, &c.Name, &c.Kind, &enabled, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Enabled = &enabled
	return &c, nil
}

// ListNotificationChannels returns every channel instance, enabled ones first, by id within a group.
// The ordering lives in SQL so the UI and the dispatcher see the same stable order.
func (d *DB) ListNotificationChannels(ctx context.Context) ([]*NotificationChannel, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels
ORDER BY enabled DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		c, err := scanNotificationChannel(rows)
		if err != nil {
			return nil, err
		}
		if c.Config, err = d.openJSON(c.Config); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NotificationChannelByID fetches a single channel.
func (d *DB) NotificationChannelByID(ctx context.Context, id int64) (*NotificationChannel, error) {
	row := d.QueryRowContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE id=$1`, id)
	c, err := scanNotificationChannel(row)
	if err == sql.ErrNoRows {
		return nil, ErrNotificationChannelNotFound
	}
	if err != nil {
		return nil, err
	}
	if c.Config, err = d.openJSON(c.Config); err != nil {
		return nil, err
	}
	return c, nil
}

// SaveNotificationChannel creates or updates a channel.
//
// An update overwrites only the fields the caller actually provided (non-nil / non-empty), so the UI
// can submit a partially edited drawer form without echoing back the config fields it does not show —
// echoing them is exactly what causes "the masked value overwrites the real secret".
func (d *DB) SaveNotificationChannel(ctx context.Context, c *NotificationChannel) (int64, error) {
	if c.Mode == "" {
		c.Mode = NotifyModeRealtime
	}
	// 0 is deliberately left alone here: 0 is a valid setting meaning "no rate limit".
	//
	// This used to read `if c.RatePerMin <= 0 { c.RatePerMin = default }`, meant to supply a safe
	// default when unspecified, but it also swallowed an explicit 0 — the docs, the UI hint, and
	// takeTokens all treat 0 as unlimited, yet here it was quietly changed to 20 (DingTalk/WeCom/
	// Telegram) or 100 (Feishu), so the operator believed the limit was lifted while actually being
	// capped at 20/min with no hint anywhere.
	//
	// Only the caller knows "unspecified" from "explicit 0" (field absent in the body vs. 0 passed),
	// so the server layer fills the default when the field is absent; see notifyCreateChannel.
	if c.RatePerMin < 0 {
		return 0, errors.New("rate limit must not be negative")
	}
	if c.Config == nil {
		c.Config = json.RawMessage(`{}`)
	}
	if c.Filter == nil {
		c.Filter = json.RawMessage(`{}`)
	}
	enabled := c.IsEnabled()
	configJSON, err := d.sealJSON(c.Config)
	if err != nil {
		return 0, err
	}

	if c.ID == 0 {
		var id int64
		err := d.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			c.Name, c.Kind, enabled, string(configJSON), c.Mode, string(c.Filter), c.RatePerMin).Scan(&id)
		return id, err
	}
	res, err := d.ExecContext(ctx, `UPDATE notification_channels
SET name=$2, kind=$3, enabled=$4, config=$5, mode=$6, filter=$7, rate_per_min=$8
WHERE id=$1`,
		c.ID, c.Name, c.Kind, enabled, string(configJSON), c.Mode, string(c.Filter), c.RatePerMin)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotificationChannelNotFound
	}
	return c.ID, nil
}

// SetNotificationChannelEnabled toggles enable/disable.
//
// Disabling a channel also marks its not-yet-sent deliveries as skipped: otherwise re-enabling it
// would suddenly deliver a batch of old findings that piled up while it was off — stale, and easily
func (d *DB) SetNotificationChannelEnabled(ctx context.Context, id int64, enabled bool) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE notification_channels SET enabled=$2 WHERE id=$1`, id, enabled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotificationChannelNotFound
		}
		if !enabled {
			if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$2, last_error=$3
WHERE channel_id=$1 AND state IN ($4,$5)`,
				id, NotifyStateSkipped, "channel disabled", NotifyStatePending, NotifyStateSending); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteNotificationChannel removes a channel. Its delivery history is cascade-deleted by the
// foreign key (with the channel config gone, the history means nothing).
func (d *DB) DeleteNotificationChannel(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotificationChannelNotFound
	}
	return nil
}

// RecordNotificationEventTx **best-effort** writes one push event inside the caller's transaction.
//
// This is the only notification-related change on the finding write path: a single INSERT that reads
// no table, knows no channel, and runs no filter. Committing the transaction guarantees "finding
// saved" and "push job exists" are atomically consistent, with no window where the commit succeeds
// but nothing was queued and the message is lost forever.
//
// Two key design points, neither of them casual:
//
//  1. **Why a SAVEPOINT**: in PostgreSQL any failing statement inside a transaction puts the whole
//     transaction into the aborted state, after which every statement (COMMIT included) fails. So
//     "ignore this INSERT's error and let the caller commit" is impossible in PG — unless a
//     savepoint isolates the error to that one statement. Without a savepoint the only option left
//     is rolling back the whole thing.
//  2. **Why a full rollback would be wrong**: push is a convenience; the finding record is the
//     product. A problem in the notification table (unmigrated old database, transient disk
//     failure) must not stop a high-severity finding from being stored. So the error is isolated,
//     logged, and false returned, letting the finding write commit as usual — at the cost of losing
//     this one push. Returning bool rather than error is deliberate: the caller must not treat it as
//     an error that decides whether the write succeeded.
func RecordNotificationEventTx(ctx context.Context, tx *sql.Tx, kind string, findingID int64, snap notify.Snapshot) bool {
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[notify] failed to marshal push event finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT notify_event`); err != nil {
		log.Printf("[notify] failed to create savepoint finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3)`,
		kind, findingID, string(raw)); err != nil {
		log.Printf("[notify] failed to write push event finding=%d (the finding record is unaffected): %v", findingID, err)
		// Roll back to the savepoint to rescue the transaction from the aborted state.
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT notify_event`); rbErr != nil {
			log.Printf("[notify] failed to roll back to the savepoint finding=%d: %v", findingID, rbErr)
		}
		return false
	}
	// Release the savepoint so a long transaction does not accumulate useless savepoints.
	_, relErr := tx.ExecContext(ctx, `RELEASE SAVEPOINT notify_event`)
	logDiscarded(fmt.Sprintf("RecordNotificationEventTx RELEASE SAVEPOINT notify_event finding=%d", findingID), relErr)
	return true
}

// AddNotificationEvent is the standalone-transaction version of InsertNotificationEventTx, for call
// sites outside an existing transaction (such as a channel's "send test message", which has no real
// finding).
func (d *DB) AddNotificationEvent(ctx context.Context, kind string, findingID int64, snap notify.Snapshot) (int64, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0, fmt.Errorf("failed to marshal the notification event snapshot: %w", err)
	}
	var id int64
	err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3) RETURNING id`,
		kind, findingID, string(raw)).Scan(&id)
	return id, err
}

// FanOutPendingEvents expands undispatched events (findings and bounty program alerts) into delivery
// jobs per currently enabled channel, returning how many events were processed and how many
// deliveries were created this round.
//
// The whole round runs in one transaction: events are claimed with FOR UPDATE SKIP LOCKED, so several
// processes running at once each get different rows (the project's archive queue claims the same way,
// see completeNextArchiveJob in db/task_archives.go).
//
// Filter matching is deliberately done in Go rather than SQL: a channel's filter is JSONB with a set
// of optional fields, and expressing six combinations of matching in SQL would be hard to maintain,
// while channels are "a handful configured by hand" — loading them all and comparing in memory is
// both faster and easier to test.
//
// Events matching no channel are still marked fanned_out — otherwise they would sit in the
// undispatched set forever and be rescanned every tick.
func (d *DB) FanOutPendingEvents(ctx context.Context, limit int) (eventCount, deliveryCount int, err error) {
	if limit <= 0 {
		limit = 200
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful commit

	channels, err := listEnabledNotificationChannelsTx(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, finding_id, snapshot FROM notification_events
WHERE NOT fanned_out ORDER BY id FOR UPDATE SKIP LOCKED LIMIT $1`, limit)
	if err != nil {
		return 0, 0, err
	}
	var (
		events      []NotificationEvent
		parsedSnaps []notify.Snapshot
	)
	dec := decodeDiscarder{op: "FanOutPendingEvents snapshot"}
	for rows.Next() {
		var ev NotificationEvent
		if err := rows.Scan(&ev.ID, &ev.Kind, &ev.FindingID, &ev.Snapshot); err != nil {
			rows.Close()
			return 0, 0, err
		}
		var snap notify.Snapshot
		// The snapshot is ours, so in theory it must parse; a parse failure does not stop the delivery
		// flow, but this event then has every field empty and is skipped by all channels with filters —
		// better to push one fewer than to let one bad row jam the whole queue.
		dec.note(json.Unmarshal(ev.Snapshot, &snap))
		// kind comes from the row: the copy in the snapshot is for rendering and may have been written
		// by an older version.
		snap.Kind = ev.Kind
		events = append(events, ev)
		parsedSnaps = append(parsedSnaps, snap)
	}
	dec.flush()
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if len(events) == 0 {
		return 0, 0, tx.Commit()
	}

	type pending struct {
		eventID   int64
		channelID int64
	}
	var toInsert []pending
	for i, snap := range parsedSnaps {
		for _, ch := range channels {
			if !notify.Match(notify.ParseFilter(ch.Filter), snap) {
				continue
			}
			toInsert = append(toInsert, pending{eventID: events[i].ID, channelID: ch.ID})
		}
	}
	if len(toInsert) > 0 {
		var (
			vals []string
			args []any
		)
		for _, p := range toInsert {
			vals = append(vals, fmt.Sprintf("($%d,$%d)", len(args)+1, len(args)+2))
			args = append(args, p.eventID, p.channelID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_deliveries(event_id,channel_id) VALUES `+strings.Join(vals, ","), args...); err != nil {
			return 0, 0, err
		}
	}

	// Mark this round's events as dispatched. Events matching no channel are marked too (see the
	// function comment).
	ids := make([]string, 0, len(events))
	markArgs := make([]any, 0, len(events))
	for _, ev := range events {
		markArgs = append(markArgs, ev.ID)
		ids = append(ids, fmt.Sprintf("$%d", len(markArgs)))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_events SET fanned_out=true WHERE id IN (`+strings.Join(ids, ",")+`)`, markArgs...); err != nil {
		return 0, 0, err
	}
	return len(events), len(toInsert), tx.Commit()
}

// listEnabledNotificationChannelsTx fetches the enabled channels inside the transaction. There are
// very few, so neither paging nor caching is used — a cache would add the timing question of "when
// do config changes take effect".
func listEnabledNotificationChannelsTx(ctx context.Context, tx *sql.Tx) ([]*NotificationChannel, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, kind, config, mode, filter, rate_per_min
FROM notification_channels WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		var c NotificationChannel
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// NotificationAssetNames resolves asset ids into short display names for push messages.
//
// The order matches the input, and the length may be shorter (missing ids are skipped). Keeping the
// input order keeps the asset order stable across repeated deliveries of the same finding — otherwise
// the order in a retried message would change and read as "the assets changed".
func (d *DB) NotificationAssetNames(ctx context.Context, ids []int64) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph, args := placeholders(1, ids)
	rows, err := d.QueryContext(ctx, `SELECT id, type, domain, ip, url, app_name, bundle_id FROM assets WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	labels := map[int64]string{}
	for rows.Next() {
		var (
			id                int64
			typ               string
			domain, ip, url   sql.NullString
			appName, bundleID sql.NullString
		)
		if err := rows.Scan(&id, &typ, &domain, &ip, &url, &appName, &bundleID); err != nil {
			return nil, err
		}
		labels[id] = assetDisplayName(typ, domain.String, ip.String, url.String, appName.String, bundleID.String)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if label, ok := labels[id]; ok && label != "" {
			out = append(out, label)
		}
	}
	return out, nil
}

// assetDisplayName picks the most recognizable identifier for each asset type.
// It falls back to an empty string and leaves it to the caller how to present "an asset with no name
// found" — this function invents no placeholder, or noise like "asset #42" would end up in push
// messages and readers would take it for a real domain.
func assetDisplayName(typ, domain, ip, url, appName, bundleID string) string {
	pick := func(vals ...string) string {
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	switch typ {
	case "root_domain", "subdomain":
		return domain
	case "ip":
		return ip
	case "app":
		return pick(appName, bundleID)
	case "service", "endpoint":
		return pick(url, domain, ip)
	default:
		return pick(domain, ip, url, appName)
	}
}

// SetFindingStatusWithNotify updates a finding's triage status and records a status-change push
// event in the same transaction.
//
// Returns from=the status before the change; found=whether the finding exists; notified=whether the
//
// Three deliberate behaviors:
//   - Record no event when the status did not actually change. A drawer submitting the same value
//     twice, or an idempotent replay by a script, should not produce push noise.
//   - When the finding does not exist, return found=false and write nothing; the caller turns that
//     into a 404.
//   - A failure to record the event does not affect the status update (see the savepoint notes on
//     RecordNotificationEventTx), so when notified=false the status has already changed and the
//     caller must not report an error for it.
func (d *DB) SetFindingStatusWithNotify(ctx context.Context, id int64, status string) (from string, found bool, notified bool, err error) {
	var changed bool
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		from, found, changed, notified, txErr = SetFindingStatusTx(ctx, tx, id, status)
		return txErr
	})
	if err == nil && changed {
		// T082: notifying status changes associate with injected lessons after
		// commit (best-effort; the status change is already durable).
		if outcome := findingStatusLessonOutcome(status); outcome != "" {
			ref := id
			d.associateFindingLessonOutcome(ctx, id, outcome, "finding_status", &ref, "system", false)
		}
	}
	return from, found, notified, err
}

// SetFindingStatusTx updates the finding status and records a status-change push event **inside the
// caller's transaction**.
//
// It was split into a transaction-level function so every status-changing path shares one set of
// semantics — previously only patchFinding used the notifying version, while **a retest verdict of
// "fixed"** (the `UPDATE findings SET status=...` in finding_retests) wrote straight to the database,
// so channels configured with `on_status_change` received no push for those transitions at all: the
// status changed quietly in the UI and ops only found out by opening the platform.
//
// Returns from=the status before the change, found=whether the finding exists, changed=whether the
// status actually changed, notified=whether the event was recorded (a failed recording does not
// affect the status update; see RecordNotificationEventTx).
func SetFindingStatusTx(ctx context.Context, tx *sql.Tx, id int64, status string) (from string, found bool, changed bool, notified bool, err error) {
	var (
		vulnclass, name, severity, summary, verification, report string
		taskID                                                   sql.NullInt64
		assetIDs                                                 []byte
	)
	scanErr := tx.QueryRowContext(ctx, `SELECT vulnclass, name, severity, summary, task_id, asset_ids, status,
COALESCE(verification_status,''), COALESCE(report,'')
FROM findings WHERE id=$1 FOR UPDATE`, id).
		Scan(&vulnclass, &name, &severity, &summary, &taskID, &assetIDs, &from, &verification, &report)
	if scanErr == sql.ErrNoRows {
		return "", false, false, false, nil
	}
	if scanErr != nil {
		return "", false, false, false, scanErr
	}
	found = true
	if !ValidFindingStatus(status) {
		return from, true, false, false, fmt.Errorf("invalid finding status %q", status)
	}
	if from == status {
		// Record no event when the status did not really change: resubmitting the same value or an
		// idempotent replay should not create push noise.
		return from, true, false, false, nil
	}
	if err := validateFindingTransition(status, verification, report); err != nil {
		return from, true, false, false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status=$2 WHERE id=$1`, id, status); err != nil {
		return from, true, false, false, err
	}
	// T101: status is part of the cold-review packet; a status change clears any
	// prior acceptance binding with event+audit in this same transaction.
	if _, err := invalidateColdBindingTx(ctx, tx, id, "finding status changed", "system"); err != nil {
		return from, true, false, false, err
	}
	// Loop-B lesson extraction shares the transaction with the status change:
	// a failure rolls the disposition back rather than leaving stale lessons.
	if err := syncLessonsForFindingTx(ctx, tx, id); err != nil {
		return from, true, false, false, fmt.Errorf("finding lesson sync: %w", err)
	}
	// The status_change event is the audit trail for this transition: it must
	// commit with the status it describes. Returning the error rolls the whole
	// transaction back — a refused transition is honest; a status change with
	// no audit row is not. (Before this check the failed insert merely poisoned
	// the tx and surfaced later as an opaque commit-rollback error.)
	if err := appendFindingEventTx(ctx, tx, FindingEvent{
		FindingID: id, Kind: "status_change", Actor: "system", FromStatus: from, ToStatus: status,
	}); err != nil {
		return from, true, false, false, fmt.Errorf("finding status audit event: %w", err)
	}
	var assets []int64
	logDiscarded(fmt.Sprintf("SetFindingStatusTx asset_ids finding_id=%d", id), json.Unmarshal(assetIDs, &assets))
	notified = RecordNotificationEventTx(ctx, tx, notify.EventFindingStatusChanged, id, notify.Snapshot{
		Kind:       notify.EventFindingStatusChanged,
		FindingID:  id,
		TaskID:     taskID.Int64,
		VulnClass:  vulnclass,
		Name:       name,
		Severity:   severity,
		Summary:    summary,
		AssetIDs:   assets,
		FromStatus: from,
		ToStatus:   status,
	})
	return from, true, true, notified, nil
}

// NotificationStats is the overview counters at the top of the notifications page.
type NotificationStats struct {
	Channels     int   `json:"channels"`
	ChannelsOn   int   `json:"channels_on"`
	Pending      int   `json:"pending"`
	Failed       int   `json:"failed"`
	SentToday    int   `json:"sent_today"`
	BacklogAgeMS int64 `json:"backlog_age_ms"` // age in milliseconds of the oldest pending delivery
}

// NotificationStatsSnapshot summarizes the health of the notification system.
// BacklogAgeMS is the most direct indicator of "is push stuck?" — far more useful than the pending
// count, because 3 items in the backlog can mean anything from 3 seconds to 3 hours.
func (d *DB) NotificationStatsSnapshot(ctx context.Context) (*NotificationStats, error) {
	var s NotificationStats
	if err := d.QueryRowContext(ctx, `SELECT
    (SELECT count(*) FROM notification_channels),
    (SELECT count(*) FROM notification_channels WHERE enabled),
    (SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)),
    (SELECT count(*) FROM notification_deliveries WHERE state=$3),
    (SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at >= date_trunc('day', now())),
    COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=$1), 0)::bigint`,
		NotifyStatePending, NotifyStateSending, NotifyStateFailed, NotifyStateSent).
		Scan(&s.Channels, &s.ChannelsOn, &s.Pending, &s.Failed, &s.SentToday, &s.BacklogAgeMS); err != nil {
		return nil, err
	}
	return &s, nil
}
