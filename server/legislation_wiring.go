package server

import (
	"context"
	"time"

	"obsidra/agent"
	"obsidra/db"
)

// Legislation wiring: the kbStore adapter (kb_wiring.go) gains the
// proposal methods here, so one adapter value satisfies both agent.KBStore
// and agent.LegislationStore (the latter embeds the former, because
// applying a proposal creates its KB entry through the same store).

var _ agent.LegislationStore = kbStore{}

func (k kbStore) ListLegislationProposals(ctx context.Context, status string, limit int) ([]db.LegislationProposal, error) {
	return k.pg.ListLegislationProposals(ctx, status, limit)
}

func (k kbStore) GetLegislationProposal(ctx context.Context, id int64) (*db.LegislationProposal, error) {
	return k.pg.GetLegislationProposal(ctx, id)
}

func (k kbStore) MarkLegislationApplied(ctx context.Context, id, kbID int64) error {
	return k.pg.MarkLegislationApplied(ctx, id, kbID)
}

// ApplyLegislationProposal routes the agent legislation_apply tool through
// the single-transaction DB apply (lock + recheck pending/expiry + KB insert
// with task/source attribution + applied stamp + legislation.apply audit).
func (k kbStore) ApplyLegislationProposal(ctx context.Context, id int64, actor string, expiresAt *time.Time, opts ...db.LegislationApplyOptions) (db.LegislationProposal, error) {
	return k.pg.ApplyLegislationProposal(ctx, id, actor, expiresAt, opts...)
}

// legislationStore returns the legislation proposal store for agents, or
// nil without a database (same contract as kbStore).
func (s *Server) legislationStore() agent.LegislationStore {
	pg := s.programsDB()
	if pg == nil {
		return nil
	}
	return kbStore{pg: pg}
}
