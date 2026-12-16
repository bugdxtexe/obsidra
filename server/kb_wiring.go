package server

import (
	"context"

	"obsidra/agent"
	"obsidra/db"
)

// kbStore adapts the database to the agent-side KBStore interface (same
// pattern as huntMemoryStore, so agent tools never import the server).
type kbStore struct{ pg *db.DB }

func (k kbStore) SearchKBEntries(ctx context.Context, query, tag string, limit int) ([]db.KBBrief, error) {
	return k.pg.SearchKBEntries(ctx, query, tag, limit)
}

func (k kbStore) GetKBEntry(ctx context.Context, id int64) (*db.KBEntry, error) {
	return k.pg.GetKBEntry(ctx, id)
}

func (k kbStore) RecordKBUsage(ctx context.Context, u db.KBUsage) (db.KBUsage, error) {
	return k.pg.RecordKBUsage(ctx, u)
}

func (k kbStore) AddKBEntry(ctx context.Context, e db.KBEntry) (int64, error) {
	return k.pg.AddKBEntry(ctx, e)
}

// kbStore returns the experiential KB store for agents, or nil without a database.
func (s *Server) kbStore() agent.KBStore {
	pg := s.programsDB()
	if pg == nil {
		return nil
	}
	return kbStore{pg: pg}
}
