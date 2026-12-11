package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

// ParseMissingEvidence extracts the missing-evidence bullet list that the triage tool used to
// append to the verdict reason. The old shape was:
//
//	<verdict rationale>\n\nMissing evidence:\n- item one\n- item two
//
// and the UI string-parsed it back out of the same column that holds the verdict text. The
// backfill below runs it once over existing rows so the structured column starts populated;
// new writes carry the list directly.
func ParseMissingEvidence(reason string) []string {
	marker := "Missing evidence:"
	at := strings.Index(reason, marker)
	if at < 0 {
		return nil
	}
	body := reason[at+len(marker):]
	out := make([]string, 0, 4)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "-*+•"))
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// BackfillTriageVerdicts populates the structured verdict columns from data that already
// exists: missing_evidence from the legacy reason text, and triage_actor/triage_at from the
// triage event the triager already appended. It is idempotent: only rows that still carry the
// default empty values are touched.
func BackfillTriageVerdicts(ctx context.Context, conn *sql.Conn) (int64, error) {
	var missingUpdated int64
	// DB-6: batched drain. Each batch updates rows out of the selection
	// (missing_evidence leaves '[]'), so re-querying without OFFSET walks the
	// backlog in bounded chunks instead of loading every legacy row at once.
	const batchSize = 500
	const maxBatches = 10000 // safety bound: 5M rows
	for batch := 0; batch < maxBatches; batch++ {
		rows, err := conn.QueryContext(ctx, `
SELECT id, COALESCE(acceptance_reason,'') FROM findings
WHERE missing_evidence = '[]'::jsonb AND acceptance_reason LIKE '%Missing evidence:%'
ORDER BY id LIMIT $1`, batchSize)
		if err != nil {
			return missingUpdated, err
		}
		type item struct {
			id     int64
			reason string
		}
		var todo []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.reason); err != nil {
				rows.Close()
				return missingUpdated, err
			}
			todo = append(todo, it)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return missingUpdated, err
		}
		rows.Close()
		if len(todo) == 0 {
			break
		}
		updatedThisBatch := int64(0)
		for _, it := range todo {
			parsed := ParseMissingEvidence(it.reason)
			if len(parsed) == 0 {
				continue
			}
			payload, mErr := json.Marshal(parsed)
			if mErr != nil {
				continue
			}
			if _, err := conn.ExecContext(ctx,
				`UPDATE findings SET missing_evidence=$1::jsonb WHERE id=$2 AND missing_evidence='[]'::jsonb`,
				string(payload), it.id); err != nil {
				return missingUpdated, err
			}
			updatedThisBatch++
		}
		missingUpdated += updatedThisBatch
		if len(todo) < batchSize || updatedThisBatch == 0 {
			break
		}
	}

	// Who/when: the triage event already records the actor and the moment the verdict was
	// written; copy the newest one onto the row so the UI can say "by triager, at ...".
	var actorUpdated int64
	res, err := conn.ExecContext(ctx, `
UPDATE findings f SET triage_actor=e.actor, triage_at=e.created_at
FROM (
  SELECT DISTINCT ON (finding_id) finding_id, actor, created_at
  FROM findings_events WHERE kind='triage' ORDER BY finding_id, id DESC
) e
WHERE f.id=e.finding_id AND f.triage_actor=''`)
	if err != nil {
		return missingUpdated, err
	}
	if n, err := res.RowsAffected(); err == nil {
		actorUpdated = n
	}
	return missingUpdated + actorUpdated, nil
}
