package server

import (
	"context"

	"obsidra/agent"
	"obsidra/db"
)

// Legislation wiring: the kbStore adapter (kb_wiring.go) gains the
// proposal methods here, so one adapter value satisfies both agent.KBStore
// and agent.LegislationStore (the latter embeds the former, because
// applying a proposal creates its KB entry through the same store).

func (k kbStore) ListLegislationProposals(ctx context.Context, status string, limit int) ([]db.LegislationProposal, error) {
	return k.pg.ListLegislationProposals(ctx, status, limit)
}

func (k kbStore) GetLegislationProposal(ctx context.Context, id int64) (*db.LegislationProposal, error) {
	return k.pg.GetLegislationProposal(ctx, id)
}

func (k kbStore) MarkLegislationApplied(ctx context.Context, id, kbID int64) error {
	return k.pg.MarkLegislationApplied(ctx, id, kbID)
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
