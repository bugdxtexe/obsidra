package server

import (
	"context"
	"strings"

	"obsidra/db"
	"obsidra/evidence"
	"obsidra/traffic"
)

// trafficEvidenceRefResolver is the read-only RefResolver for reconciliation.
// It uses traffic.ReadEvidence only to prove the exchange and both bodies still
// exist; it never prepares/copies evidence and never mutates bindings.
type trafficEvidenceRefResolver struct {
	traffic *traffic.Traffic
}

func (r trafficEvidenceRefResolver) CheckRef(ctx context.Context, trafficID string) (evidence.RefCheck, error) {
	if r.traffic == nil {
		return evidence.RefCheck{}, errTrafficUnavailable
	}
	found, bodies := false, false
	err := r.traffic.ReadEvidence(ctx, []string{trafficID}, func(e traffic.EvidenceExchange) error {
		found = true
		bodies = e.Request != nil && e.Response != nil
		return nil
	})
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "no captured record with this id"):
			return evidence.RefCheck{Found: false}, nil
		case strings.Contains(msg, "has no stored request/response body"):
			return evidence.RefCheck{Found: true, BodyPresent: false, Detail: msg}, nil
		default:
			return evidence.RefCheck{}, err
		}
	}
	return evidence.RefCheck{Found: found, BodyPresent: found && bodies}, nil
}

type reconcileErr string

func (e reconcileErr) Error() string { return string(e) }

const errTrafficUnavailable = reconcileErr("traffic recording storage is unavailable")

// boundEvidenceSnapshotChecker verifies the content-addressed bodies of an
// already-bound snapshot remain readable; failure strips only this projection.
type boundEvidenceSnapshotChecker struct {
	s *Server
}

func (c boundEvidenceSnapshotChecker) CheckSnapshot(ctx context.Context, snapshotID string) error {
	if c.s == nil || c.s.m == nil || c.s.m.pg == nil {
		return reconcileErr("evidence snapshot store is unavailable")
	}
	snap, err := c.s.m.pg.GetTrafficEvidenceSnapshot(ctx, snapshotID)
	if err != nil {
		return err
	}
	store := c.s.evidenceStore()
	for _, side := range []string{"request", "response"} {
		f, _, err := store.OpenBody(*snap, side)
		if err != nil {
			return err
		}
		_ = f.Close()
	}
	return nil
}

// reconcileFindingEvidence projects a finding's evidence references from
// explicit durable provenance (hint node + capability proving_ids + bindings).
// It is read-only: no binding, evidence_version, POE or verification changes.
func (s *Server) reconcileFindingEvidence(ctx context.Context, findingID int64) (evidence.ReconcileResult, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return evidence.ReconcileResult{}, reconcileErr("database is unavailable")
	}
	prov, err := s.m.pg.FindingEvidenceProvenance(ctx, findingID)
	if err != nil {
		return evidence.ReconcileResult{}, err
	}
	src := evidence.FindingEvidenceSource{
		FindingID:             prov.FindingID,
		TaskID:                prov.TaskID,
		ExplorationID:         prov.ExplorationID,
		FindingNodeID:         prov.FindingNodeID,
		EvidenceHintNodeID:    prov.EvidenceHintNodeID,
		EvidenceVersion:       prov.EvidenceVersion,
		ReportEvidenceVersion: prov.ReportEvidenceVersion,
		ReportPresent:         prov.ReportPresent,
		Bound:                 make([]evidence.BoundRef, 0, len(prov.Bound)),
		Capabilities:          make([]evidence.CapabilityProvenance, 0, len(prov.Capabilities)),
	}
	for _, b := range prov.Bound {
		src.Bound = append(src.Bound, evidence.BoundRef{
			BindingID: b.BindingID, SnapshotID: b.SnapshotID, SourceTrafficID: b.SourceTrafficID,
			Role: b.Role, Note: b.Note, Position: b.Position,
		})
	}
	if prov.Hint != nil {
		refs := make([]evidence.HintRef, 0, len(prov.Hint.Refs))
		for _, r := range prov.Hint.Refs {
			refs = append(refs, evidence.HintRef{TrafficID: r.TrafficID, Role: r.Role, Note: r.Note})
		}
		src.Hint = &evidence.HintProvenance{NodeID: prov.Hint.NodeID, Refs: refs}
	}
	for _, c := range prov.Capabilities {
		src.Capabilities = append(src.Capabilities, evidence.CapabilityProvenance{
			NodeID: c.NodeID, Summary: c.Summary, ProvingIDs: c.ProvingIDs, Refs: c.Refs,
		})
	}
	var resolver evidence.RefResolver
	if s.m.traffic != nil {
		resolver = trafficEvidenceRefResolver{traffic: s.m.traffic}
	}
	var snapshots evidence.SnapshotChecker
	if s.m.dir != "" {
		snapshots = boundEvidenceSnapshotChecker{s: s}
	}
	return evidence.Reconcile(ctx, src, resolver, snapshots), nil
}

type findingTrafficWithReconciliation struct {
	*db.FindingTraffic
	Reconciliation      *evidence.ReconcileResult `json:"reconciliation,omitempty"`
	ReconciliationError string                    `json:"reconciliation_error,omitempty"`
}
