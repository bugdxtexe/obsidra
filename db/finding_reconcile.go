package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// FindingEvidenceProvenance is the read-only provenance input for report/triage
// evidence reconciliation. It contains only explicitly persisted links:
//   - the hint node recorded on the finding at filing time,
//   - capability facts whose proving_ids explicitly cite the finding node,
//   - existing traffic bindings.
//
// Unlinked hints, prose, worker traces and traffic search history are never
// queried here; the pure reconciler in package evidence decides what can be
// restored and what must be disclosed as stripped/ambiguous.
type FindingEvidenceProvenance struct {
	FindingID             int64
	TaskID                int64
	ExplorationID         int64
	FindingNodeID         int64
	EvidenceHintNodeID    int64
	EvidenceVersion       int64
	ReportEvidenceVersion int64
	ReportPresent         bool
	Bound                 []FindingBoundProvenance
	Hint                  *FindingHintProvenance
	Capabilities          []FindingCapabilityProvenance
}

type FindingBoundProvenance struct {
	BindingID       int64
	SnapshotID      string
	SourceTrafficID string
	Role            string
	Note            string
	Position        int
}

type FindingHintProvenance struct {
	NodeID int64
	Refs   []TrafficRef
}

type FindingCapabilityProvenance struct {
	NodeID     int64
	Summary    string
	ProvingIDs []int64
	Refs       []string
}

// FindingEvidenceProvenance loads the durable, explicitly-linked provenance of
// one finding. It is read-only and does not touch evidence_version or bindings.
func (d *DB) FindingEvidenceProvenance(ctx context.Context, findingID int64) (*FindingEvidenceProvenance, error) {
	out := &FindingEvidenceProvenance{FindingID: findingID, Bound: []FindingBoundProvenance{}, Capabilities: []FindingCapabilityProvenance{}}
	err := d.QueryRowContext(ctx, `SELECT f.id, COALESCE(f.task_id,0), COALESCE(n.exploration_id,t.exploration_id,0),
		COALESCE(f.node_id,0), COALESCE(f.evidence_hint_node_id,0), f.evidence_version, f.report_evidence_version,
		COALESCE(f.report,'') <> ''
		FROM findings f
		LEFT JOIN exploration_nodes n ON n.id=f.node_id
		LEFT JOIN tasks t ON t.id=f.task_id
		WHERE f.id=$1`, findingID).Scan(
		&out.FindingID, &out.TaskID, &out.ExplorationID, &out.FindingNodeID, &out.EvidenceHintNodeID,
		&out.EvidenceVersion, &out.ReportEvidenceVersion, &out.ReportPresent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}

	brows, err := d.QueryContext(ctx, `SELECT b.id,b.snapshot_id,COALESCE(s.source_traffic_id,''),b.role,b.note,b.position
		FROM finding_traffic_bindings b
		LEFT JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id
		WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
	if err != nil {
		return nil, err
	}
	for brows.Next() {
		var b FindingBoundProvenance
		if err := brows.Scan(&b.BindingID, &b.SnapshotID, &b.SourceTrafficID, &b.Role, &b.Note, &b.Position); err != nil {
			brows.Close()
			return nil, err
		}
		out.Bound = append(out.Bound, b)
	}
	if err := brows.Close(); err != nil {
		return nil, err
	}
	if err := brows.Err(); err != nil {
		return nil, err
	}

	if out.EvidenceHintNodeID > 0 && out.ExplorationID > 0 {
		var payload []byte
		err := d.QueryRowContext(ctx, `SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='hint'`,
			out.EvidenceHintNodeID, out.ExplorationID).Scan(&payload)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			var h struct {
				Refs []TrafficRef `json:"traffic_refs"`
			}
			if json.Unmarshal(payload, &h) == nil {
				out.Hint = &FindingHintProvenance{NodeID: out.EvidenceHintNodeID, Refs: h.Refs}
			}
		}
	}

	if out.ExplorationID > 0 && out.FindingNodeID > 0 {
		crows, err := d.QueryContext(ctx, `SELECT id,payload FROM exploration_nodes
			WHERE exploration_id=$1 AND kind='fact'
			  AND payload->>'subtype'='capability'
			  AND payload->'proving_ids' @> to_jsonb($2::bigint)
			ORDER BY id`, out.ExplorationID, out.FindingNodeID)
		if err != nil {
			return nil, err
		}
		for crows.Next() {
			var id int64
			var payload []byte
			if err := crows.Scan(&id, &payload); err != nil {
				crows.Close()
				return nil, err
			}
			var p struct {
				Summary    string   `json:"summary"`
				ProvingIDs []int64  `json:"proving_ids"`
				Refs       []string `json:"traffic_refs"`
			}
			if json.Unmarshal(payload, &p) != nil {
				continue
			}
			out.Capabilities = append(out.Capabilities, FindingCapabilityProvenance{
				NodeID: id, Summary: p.Summary, ProvingIDs: p.ProvingIDs, Refs: p.Refs,
			})
		}
		if err := crows.Close(); err != nil {
			return nil, err
		}
		if err := crows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetTrafficEvidenceSnapshot loads one durable evidence snapshot by id.
func (d *DB) GetTrafficEvidenceSnapshot(ctx context.Context, id string) (*TrafficEvidenceSnapshot, error) {
	var raw []byte
	err := d.QueryRowContext(ctx, `SELECT to_jsonb(s) FROM traffic_evidence_snapshots s WHERE s.id=$1`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}
	var out TrafficEvidenceSnapshot
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
