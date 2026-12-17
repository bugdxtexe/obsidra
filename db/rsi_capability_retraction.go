package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// retractCapabilitiesForFindingTx annotates capability facts whose proof or
// lineage points at a retracted/downgraded finding: verified=false, retracted=true
// plus reason/provenance, and records an audit row per node. Capability nodes are
// advisory graph records (never deleted); callers add a findings_event summary.
func retractCapabilitiesForFindingTx(ctx context.Context, tx *sql.Tx, findingID int64, reason, actor string) (int, error) {
	if findingID <= 0 {
		return 0, nil
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 500 {
		reason = string([]rune(reason)[:500])
	}
	var nodeID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT node_id FROM findings WHERE id=$1`, findingID).Scan(&nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	if !nodeID.Valid || nodeID.Int64 <= 0 {
		return 0, nil
	}
	rows, err := tx.QueryContext(ctx, `
SELECT n.id, n.payload FROM exploration_nodes n
WHERE n.kind='fact' AND n.payload->>'subtype'=$2 AND (
  EXISTS (
    SELECT 1 FROM jsonb_array_elements_text(COALESCE(n.payload->'proving_ids','[]'::jsonb)) pid
    WHERE pid ~ '^[0-9]+$' AND pid::bigint=$1
  )
  OR EXISTS (SELECT 1 FROM exploration_edges e WHERE e.src_id=$1 AND e.dst_id=n.id AND e.rel=$3)
)
FOR UPDATE`, nodeID.Int64, FactSubtypeCapability, RelDerivedFrom)
	if err != nil {
		return 0, err
	}
	type capRow struct {
		id      int64
		payload []byte
	}
	var caps []capRow
	for rows.Next() {
		var c capRow
		if err := rows.Scan(&c.id, &c.payload); err != nil {
			rows.Close()
			return 0, err
		}
		caps = append(caps, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	retracted := 0
	for _, c := range caps {
		p := map[string]any{}
		if uerr := json.Unmarshal(c.payload, &p); uerr != nil {
			continue
		}
		if ret, _ := p["retracted"].(bool); ret {
			continue
		}
		wasVerified := p["verified"]
		p["verified"] = false
		p["retracted"] = true
		p["retracted_reason"] = reason
		p["retracted_by_finding_id"] = findingID
		p["retracted_at"] = now
		encoded, merr := json.Marshal(p)
		if merr != nil {
			return retracted, merr
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=$2::jsonb, content_version=content_version+1 WHERE id=$1`, c.id, string(encoded)); err != nil {
			return retracted, err
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: actor, Action: "capability.retracted", ObjectKind: "exploration_node", ObjectID: fmt.Sprintf("%d", c.id), Reason: reason,
			Before: map[string]any{"capability_verified": wasVerified, "finding_id": findingID},
			After:  map[string]any{"capability_verified": false, "retracted": true, "retracted_by_finding_id": findingID},
		}); err != nil {
			return retracted, err
		}
		retracted++
	}
	return retracted, nil
}
