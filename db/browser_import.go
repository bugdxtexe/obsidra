package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
)

// BrowserImportOrigin marks reasoning-graph nodes that were created from an
// exchange a hunter supplied manually, as opposed to anything the platform
// observed or retested itself. Readers use it to keep imported leads distinct
// from verified facts.
const BrowserImportOrigin = "browser_import"

// browserImportLockNamespace namespaces the advisory lock that serializes one
// imported traffic id, so two concurrent imports cannot both observe an absent
// hint and create duplicates. It is distinct from the test and schema locks.
const browserImportLockNamespace int32 = 7337741

// BrowserImport records the exploration trail for one imported exchange: a hint
// node that states the provenance, and optionally a priority-10 intent linked
// derived_from to the exploration root. It is idempotent per traffic id, so
// importing the same bytes twice returns the first ids instead of growing the
// graph. The hint is intentionally kept even when no intent is requested: it is
// where the planner reads the imported lead.
func (s *ExplorationStore) BrowserImport(trafficID, method, url string, assetID int64, createIntent bool) (hintID, intentID int64, err error) {
	if s == nil || s.db == nil {
		return 0, 0, errors.New("exploration store is not initialized")
	}
	trafficID = strings.TrimSpace(trafficID)
	if trafficID == "" {
		return 0, 0, errors.New("traffic id is required")
	}
	url = strings.TrimSpace(url)
	if url == "" {
		return 0, 0, errors.New("url is required")
	}
	method = strings.TrimSpace(method)
	if method == "" {
		return 0, 0, errors.New("method is required")
	}
	release, err := s.lockBrowserImport(trafficID)
	if err != nil {
		return 0, 0, err
	}
	defer release()

	hintID, err = s.browserImportNodeID(KindHint, trafficID)
	if err != nil {
		return 0, 0, err
	}
	if hintID == 0 {
		payload := map[string]any{
			"text":       fmt.Sprintf("Browser-imported exchange supplied by the hunter from their own browser: %s %s. Obsidra did not observe or retest it; identity headers or the response body may be missing, so treat it as a lead, not as evidence.", method, url),
			"traffic_id": trafficID,
			"traffic_refs": []TrafficRef{{
				TrafficID: trafficID,
				Role:      "supporting",
			}},
		}
		hintID, err = s.AddNode(KindHint, payload, 0, "active", BrowserImportOrigin, browserImportAnchors(assetID))
		if err != nil {
			return 0, 0, err
		}
	}

	if createIntent {
		intentID, err = s.browserImportNodeID(KindIntent, trafficID)
		if err != nil {
			return hintID, 0, err
		}
		if intentID == 0 {
			payload := map[string]any{
				"summary":    fmt.Sprintf("Review the browser-imported exchange %s %s. Read it with traffic_get (traffic_id=%s). Obsidra never sent or retested it, so a missing identity header or response body is not evidence about the target.", method, url, trafficID),
				"traffic_id": trafficID,
			}
			if assetID > 0 {
				payload["asset_ids"] = []int64{assetID}
			}
			intentID, err = s.AddIntent(payload, 10, browserImportAnchors(assetID), BrowserImportOrigin)
			if err != nil {
				return hintID, 0, err
			}
		}
		// Retried on every call so a previous partial failure (intent created, edge
		// missing) heals on the next import; Link is idempotent.
		originID, err := s.OriginFactID()
		if err != nil {
			return hintID, 0, err
		}
		if originID > 0 {
			if err := s.Link(originID, RelDerivedFrom, intentID); err != nil {
				return hintID, 0, err
			}
		}
	}
	return hintID, intentID, nil
}

// browserImportNodeID finds the node this import already created for one traffic
// id, or 0 when there is none. The origin check keeps the lookup from matching a
// node another feature happened to tag with the same traffic id.
func (s *ExplorationStore) browserImportNodeID(kind, trafficID string) (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND origin=$3 AND payload->>'traffic_id'=$4
ORDER BY id LIMIT 1`, s.expID, kind, BrowserImportOrigin, trafficID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return id, nil
}

// lockBrowserImport pins a session-level advisory lock for the duration of one
// import. The node helpers each run their own transaction, so a transaction-level
// lock could not span the check-then-create sequence; the checked-out connection
// is the only place that can hold it across them.
func (s *ExplorationStore) lockBrowserImport(trafficID string) (func(), error) {
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(trafficID))
	key := int32(h.Sum32())
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1,$2)`, browserImportLockNamespace, key); err != nil {
		conn.Close()
		return nil, err
	}
	return func() {
		_, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1,$2)`, browserImportLockNamespace, key)
		logDiscarded(fmt.Sprintf("lockBrowserImport pg_advisory_unlock traffic_id=%s", trafficID), err)
		_ = conn.Close()
	}, nil
}

func browserImportAnchors(assetID int64) []int64 {
	if assetID <= 0 {
		return nil
	}
	return []int64{assetID}
}
