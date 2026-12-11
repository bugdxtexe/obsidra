package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"obsidra/notify"
	"obsidra/programs"
)

// ProgramEventInput is one history event written with a poll.
type ProgramEventInput struct {
	Kind    string
	Summary string
	Payload json.RawMessage
	// Dedupe makes a repeated poll that re-derives the same event a no-op.
	Dedupe string
	// Baseline events anchor the history and are not news.
	Baseline bool
}

// ProgramNotificationInput is a push notification queued atomically with the poll that
// caused it.
type ProgramNotificationInput struct {
	Kind     string
	Snapshot notify.Snapshot
	// DedupeKey makes a repeat of the same alert a no-op (see notification_events.dedupe_key).
	DedupeKey string
}

// ProgramPollCommit is everything one read of a program writes. It is applied in a
// single transaction so the stored scope, its change log, the history, the queued
// notifications and scopes_synced_at can never disagree: a read that stored its
// baseline but failed to mark the program synced would make the next read a baseline
// again, and a real new asset in between would never be reported.
type ProgramPollCommit struct {
	ProgramID int64
	Update    ProgramPollUpdate
	// Plan is nil when this read did not include the scope.
	Plan          *programs.ScopePlan
	Events        []ProgramEventInput
	Notifications []ProgramNotificationInput
	// Now is the time of the read; zero means time.Now.
	Now time.Time
}

// ProgramPollCommitResult reports what a commit wrote.
type ProgramPollCommitResult struct {
	EventsWritten int
	// InsertedIDs maps a scope key to the id of the row created for it.
	InsertedIDs map[string]int64
}

// CommitProgramPoll applies one program read atomically.
func (d *DB) CommitProgramPoll(ctx context.Context, c ProgramPollCommit) (ProgramPollCommitResult, error) {
	res := ProgramPollCommitResult{InsertedIDs: map[string]int64{}}
	now := c.Now
	if now.IsZero() {
		now = time.Now()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful commit

	if c.Plan != nil {
		ids, err := applyScopePlanTx(ctx, tx, c.ProgramID, *c.Plan, now)
		if err != nil {
			return res, err
		}
		res.InsertedIDs = ids
	}

	for _, ev := range c.Events {
		r, err := tx.ExecContext(ctx, `INSERT INTO program_events (program_id, kind, summary, payload, dedupe, baseline)
			VALUES ($1, $2, $3, NULLIF($4,'')::jsonb, $5, $6)
			ON CONFLICT (program_id, dedupe) DO NOTHING`,
			c.ProgramID, ev.Kind, ev.Summary, stringBytes(ev.Payload), ev.Dedupe, ev.Baseline)
		if err != nil {
			return res, fmt.Errorf("recording %s event: %w", ev.Kind, err)
		}
		if n, rerr := r.RowsAffected(); rerr == nil && n > 0 {
			res.EventsWritten++
		}
	}

	if err := execUpdateProgramAfterPoll(ctx, tx, c.ProgramID, c.Update); err != nil {
		return res, fmt.Errorf("saving program: %w", err)
	}

	// Last, and savepoint-isolated: a problem in the notification tables must never
	// roll back the read itself (the same rule the findings transaction follows).
	for _, n := range c.Notifications {
		recordProgramNotificationTx(ctx, tx, n)
	}
	return res, tx.Commit()
}

// recordProgramNotificationTx queues one bounty program alert inside the poll's own
// transaction, so an asset can never be stored without its alert or alerted without
// being stored. It never fails the transaction: a problem in the notification table
// costs one alert, not the read.
func recordProgramNotificationTx(ctx context.Context, tx *sql.Tx, n ProgramNotificationInput) {
	snap := n.Snapshot
	snap.Kind = n.Kind
	snap.FindingID = 0
	if len(snap.ProgramAssets) > notify.MaxProgramAssets {
		snap.ProgramAssets = append([]notify.ProgramAsset(nil), snap.ProgramAssets[:notify.MaxProgramAssets]...)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[notify] failed to marshal program alert %s: %v", n.Kind, err)
		return
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT program_notify`); err != nil {
		log.Printf("[notify] failed to create savepoint for program alert: %v", err)
		return
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind, finding_id, snapshot, dedupe_key)
		VALUES ($1, 0, $2, NULLIF($3, '')) ON CONFLICT DO NOTHING`, n.Kind, string(raw), strings.TrimSpace(n.DedupeKey)); err != nil {
		log.Printf("[notify] failed to queue program alert %s (the poll is unaffected): %v", n.Kind, err)
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT program_notify`); rbErr != nil {
			log.Printf("[notify] failed to roll back to the savepoint: %v", rbErr)
		}
		return
	}
	_, relErr := tx.ExecContext(ctx, `RELEASE SAVEPOINT program_notify`)
	logDiscarded(fmt.Sprintf("recordProgramNotificationTx RELEASE SAVEPOINT program_notify kind=%s", n.Kind), relErr)
}

// scopeAttrs is the attribute snapshot stored around a scope change.
type scopeAttrs struct {
	EligibleForBounty     bool   `json:"eligible_for_bounty"`
	EligibleForSubmission bool   `json:"eligible_for_submission"`
	MaxSeverity           string `json:"max_severity,omitempty"`
	Instruction           string `json:"instruction,omitempty"`
}

func attrsOf(it programs.ScopeItem) scopeAttrs {
	return scopeAttrs{
		EligibleForBounty:     it.EligibleForBounty,
		EligibleForSubmission: it.EligibleForSubmission,
		MaxSeverity:           strings.TrimSpace(it.MaxSeverity),
		Instruction:           strings.TrimSpace(it.Instruction),
	}
}

func jsonOf(v any) any {
	if v == nil {
		return nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return string(raw)
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// insertChunk keeps a multi-row insert well under PostgreSQL's 65535 parameter limit.
const insertChunk = 400

func scopeKey(assetType, identifier string) string {
	return programs.ScopeItem{AssetType: assetType, Identifier: identifier}.Key()
}

// applyScopePlanTx executes a scope plan inside tx and returns the ids of the rows it
// created, keyed by scope key.
func applyScopePlanTx(ctx context.Context, tx *sql.Tx, programID int64, plan programs.ScopePlan, now time.Time) (map[string]int64, error) {
	keyToID := make(map[string]int64, len(plan.Inserts))

	for start := 0; start < len(plan.Inserts); start += insertChunk {
		end := min(start+insertChunk, len(plan.Inserts))
		var (
			vals []string
			args []any
		)
		for _, in := range plan.Inserts[start:end] {
			base := len(args)
			vals = append(vals, fmt.Sprintf("($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d)",
				base+1, base+2, base+3, base+4, base+5, base+6, base+7, base+8, base+9, base+10, base+11, base+12))
			var addedAt any
			if in.AddedAt != nil {
				addedAt = *in.AddedAt
			}
			args = append(args, programID, in.Item.ExternalID, in.Item.AssetType, in.Item.Identifier,
				in.Item.EligibleForBounty, in.Item.EligibleForSubmission, in.Item.MaxSeverity, in.Item.Instruction,
				nullTime(in.Item.CreatedAt), nullTime(in.Item.UpdatedAt), addedAt, in.AddedSource)
		}
		rows, err := tx.QueryContext(ctx, `INSERT INTO program_scope (program_id, external_id, asset_type, identifier,
			eligible_for_bounty, eligible_for_submission, max_severity, instruction, platform_created_at,
			platform_updated_at, added_at, added_source) VALUES `+strings.Join(vals, ",")+`
			ON CONFLICT (program_id, asset_type, identifier) DO NOTHING
			RETURNING id, asset_type, identifier`, args...)
		if err != nil {
			return nil, fmt.Errorf("inserting scope: %w", err)
		}
		for rows.Next() {
			var id int64
			var assetType, identifier string
			if err := rows.Scan(&id, &assetType, &identifier); err != nil {
				rows.Close()
				return nil, err
			}
			keyToID[scopeKey(assetType, identifier)] = id
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	for _, r := range plan.Readds {
		if _, err := tx.ExecContext(ctx, `UPDATE program_scope SET removed_at = NULL, missing_count = 0,
			last_seen_at = now(), added_at = $2, added_source = 'readded',
			eligible_for_bounty = $3, eligible_for_submission = $4, max_severity = $5, instruction = $6,
			platform_created_at = COALESCE($7, platform_created_at), platform_updated_at = COALESCE($8, platform_updated_at)
			WHERE id = $1`, r.ID, r.AddedAt, r.Item.EligibleForBounty, r.Item.EligibleForSubmission,
			r.Item.MaxSeverity, r.Item.Instruction, nullTime(r.Item.CreatedAt), nullTime(r.Item.UpdatedAt)); err != nil {
			return nil, fmt.Errorf("reviving scope entry: %w", err)
		}
		keyToID[r.Item.Key()] = r.ID
	}
	for _, e := range plan.Edits {
		if _, err := tx.ExecContext(ctx, `UPDATE program_scope SET missing_count = 0, last_seen_at = now(),
			eligible_for_bounty = $2, eligible_for_submission = $3, max_severity = $4, instruction = $5,
			platform_updated_at = COALESCE($6, platform_updated_at)
			WHERE id = $1`, e.ID, e.Item.EligibleForBounty, e.Item.EligibleForSubmission,
			e.Item.MaxSeverity, e.Item.Instruction, nullTime(e.Item.UpdatedAt)); err != nil {
			return nil, fmt.Errorf("updating scope entry: %w", err)
		}
		keyToID[e.Item.Key()] = e.ID
	}
	for _, u := range plan.Upgrades {
		if _, err := tx.ExecContext(ctx, `UPDATE program_scope SET added_at = $2, added_source = $3
			WHERE id = $1 AND added_source = 'baseline' AND added_at IS NULL`, u.ID, u.AddedAt, u.AddedSource); err != nil {
			return nil, fmt.Errorf("dating scope entry: %w", err)
		}
	}
	if len(plan.SeenIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE program_scope SET last_seen_at = now(), missing_count = 0
			WHERE id = ANY($1) AND (missing_count <> 0 OR last_seen_at < now() - interval '10 minutes')`, plan.SeenIDs); err != nil {
			return nil, fmt.Errorf("touching scope entries: %w", err)
		}
	}
	if len(plan.MissIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE program_scope SET missing_count = missing_count + 1
			WHERE id = ANY($1)`, plan.MissIDs); err != nil {
			return nil, fmt.Errorf("counting missing scope entries: %w", err)
		}
	}
	if len(plan.RemoveIDs) > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE program_scope SET removed_at = $2, missing_count = missing_count + 1
			WHERE id = ANY($1)`, plan.RemoveIDs, now); err != nil {
			return nil, fmt.Errorf("removing scope entries: %w", err)
		}
	}
	for _, r := range plan.Removes {
		keyToID[r.Item.Key()] = r.ID
	}

	if err := insertScopeLogTx(ctx, tx, programID, plan.Changes, keyToID, now); err != nil {
		return nil, err
	}
	return keyToID, nil
}

var scopeLogKinds = map[programs.ScopeChangeKind]string{
	programs.ScopeAdded:   "added",
	programs.ScopeReadded: "readded",
	programs.ScopeRemoved: "removed",
	programs.ScopeEdited:  "edited",
}

// insertScopeLogTx records every confirmed change with the attribute values around it.
func insertScopeLogTx(ctx context.Context, tx *sql.Tx, programID int64, changes []programs.ScopeChange, ids map[string]int64, now time.Time) error {
	for start := 0; start < len(changes); start += insertChunk {
		end := min(start+insertChunk, len(changes))
		var (
			vals []string
			args []any
		)
		for _, ch := range changes[start:end] {
			kind, ok := scopeLogKinds[ch.Kind]
			if !ok {
				continue
			}
			var scopeID any
			if id, found := ids[ch.Key]; found {
				scopeID = id
			}
			var before, after, fields any
			var platformAt any
			switch ch.Kind {
			case programs.ScopeAdded, programs.ScopeReadded:
				after = jsonOf(attrsOf(ch.Item))
				platformAt = nullTime(ch.Item.CreatedAt)
			case programs.ScopeRemoved:
				before = jsonOf(attrsOf(ch.Item))
			case programs.ScopeEdited:
				if ch.Previous != nil {
					before = jsonOf(attrsOf(*ch.Previous))
				}
				after = jsonOf(attrsOf(ch.Item))
				fields = jsonOf(ch.Fields)
				platformAt = nullTime(ch.Item.UpdatedAt)
			}
			base := len(args)
			vals = append(vals, fmt.Sprintf("($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d::jsonb,$%d::jsonb,$%d::jsonb)",
				base+1, base+2, base+3, base+4, base+5, base+6, base+7, base+8, base+9, base+10))
			args = append(args, programID, scopeID, ch.Item.AssetType, ch.Item.Identifier, kind, now, platformAt, before, after, fields)
		}
		if len(vals) == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO program_scope_log
			(program_id, scope_id, asset_type, identifier, change, occurred_at, platform_at, before_attrs, after_attrs, fields)
			VALUES `+strings.Join(vals, ","), args...); err != nil {
			return fmt.Errorf("logging scope changes: %w", err)
		}
	}
	return nil
}

// Stored converts a stored row to the shape the scope planner works on.
func (r ProgramScopeRow) Stored() programs.StoredScope {
	item := programs.ScopeItem{
		ExternalID:            r.ExternalID,
		AssetType:             r.AssetType,
		Identifier:            r.Identifier,
		EligibleForBounty:     r.EligibleForBounty,
		EligibleForSubmission: r.EligibleForSubmission,
		MaxSeverity:           r.MaxSeverity,
		Instruction:           r.Instruction,
	}
	if r.PlatformCreatedAt != nil {
		item.CreatedAt = *r.PlatformCreatedAt
	}
	if r.PlatformUpdatedAt != nil {
		item.UpdatedAt = *r.PlatformUpdatedAt
	}
	return programs.StoredScope{
		ID:           r.ID,
		Item:         item,
		AddedAt:      r.AddedAt,
		AddedSource:  r.AddedSource,
		RemovedAt:    r.RemovedAt,
		MissingCount: r.MissingCount,
	}
}
