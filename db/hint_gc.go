package db

import (
	"context"
	"time"
)

// DefaultHintTTL is the deterministic lifetime of an active strategic hint.
// Hints are transient context, not records: a hint that is not reconfirmed by
// newer evidence within one planner window is stale enough to retire. The GC
// marks it consumed (the exploration state check already allows consumed), and
// ListByKind stops returning consumed hints to prompts.
const DefaultHintTTL = 30 * time.Minute

// ExpireStaleHints retires expired active hint nodes for one exploration.
func (s *ExplorationStore) ExpireStaleHints(ctx context.Context, reason string) (int64, error) {
	if reason == "" {
		reason = "hint_ttl_expired"
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE exploration_nodes
SET state='consumed', delete_reason=$2, updated_at=now()
WHERE exploration_id=$1 AND kind='hint' AND state='active'
  AND expires_at IS NOT NULL AND expires_at <= now()`, s.expID, reason)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ExpireStaleHintsAll retires expired active hints across every exploration.
// The server runs this on a short cadence; stale hints are also invisible to
// ListByKind as soon as expires_at passes even before the sweep runs.
func (d *DB) ExpireStaleHintsAll(ctx context.Context) (int64, error) {
	res, err := d.ExecContext(ctx, `
UPDATE exploration_nodes
SET state='consumed', delete_reason='hint_ttl_expired', updated_at=now()
WHERE kind='hint' AND state='active' AND expires_at IS NOT NULL AND expires_at <= now()`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
