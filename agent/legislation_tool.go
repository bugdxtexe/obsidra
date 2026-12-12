package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"

	"obsidra/db"
)

// Legislation tools (P6): automated "legislation" proposals on top of the
// KB. The server-side generator mines hunt-memory clusters and drafts KB
// entries as pending proposals (db.LegislationProposal); an agent reviews
// the queue with legislation_list and promotes a draft with
// legislation_apply, which creates the KB entry and marks the proposal
// applied. Nothing is auto-applied: the apply step is the reviewed gate.
//
// Storage note (Pass-7 integration seam): ToolSet/Planner/Worker have no
// legislation field yet — that struct edit belongs to the lead's
// integration step (tools.go/planner.go/worker.go are outside this lane).
// Until then the store rides the existing kb slot: LegislationStore embeds
// KBStore, so one adapter satisfies both, and SetLegislation must be
// called AFTER SetKB (it overwrites the slot with the superset adapter).
// legislationTools() asserts the slot back to LegislationStore, so a
// KB-only wiring simply offers no legislation tools. When the lead adds a
// dedicated field, replace the kb-slot assignments in this file and delete
// the Worker/Planner setters below if field-based ones were added instead.

// LegislationStore is the proposal store a ToolSet can use. It embeds
// KBStore because applying a proposal creates a KB entry through the same
// adapter the kb tools already use.
type LegislationStore interface {
	KBStore
	ListLegislationProposals(ctx context.Context, status string, limit int) ([]db.LegislationProposal, error)
	GetLegislationProposal(ctx context.Context, id int64) (*db.LegislationProposal, error)
	MarkLegislationApplied(ctx context.Context, id, kbID int64) error
}

// SetLegislation wires the legislation proposal store. A nil store is a
// no-op (it must never clear a previously wired KB). See the storage note
// above: call after SetKB.
func (t *ToolSet) SetLegislation(s LegislationStore) {
	if s == nil {
		return
	}
	t.kb = s
}

// SetLegislation wires the legislation proposal store into the worker
// (propagated to its ToolSet through the existing SetKB path). A nil store
// is a no-op. Integration seam: see the storage note on LegislationStore.
func (w *Worker) SetLegislation(s LegislationStore) {
	if s == nil {
		return
	}
	w.kb = s
}

// SetLegislation wires the legislation proposal store into the planner
// (propagated to its ToolSet through the existing SetKB path). A nil store
// is a no-op. Integration seam: see the storage note on LegislationStore.
func (p *Planner) SetLegislation(s LegislationStore) {
	if s == nil {
		return
	}
	p.kb = s
}

// legislationStoreOf returns the wired legislation store, or nil when the
// kb slot holds a KB-only adapter (or nothing).
func (t *ToolSet) legislationStoreOf() LegislationStore {
	if t.kb == nil {
		return nil
	}
	s, _ := t.kb.(LegislationStore)
	return s
}

// legislationTools returns nil when legislation is not wired.
func (t *ToolSet) legislationTools() []actool.CoreTool {
	if t.legislationStoreOf() == nil || t.ts == nil {
		return nil
	}
	return []actool.CoreTool{t.legislationListTool(), t.legislationApplyTool()}
}

func (t *ToolSet) legislationListTool() actool.CoreTool {
	return t.readExpTool("legislation_list",
		"List automated KB legislation proposals: draft playbook entries the server mined from repeated hunt-memory outcomes (dead-end clusters to avoid, winning techniques to reuse). Returns briefs only (id, title, one-line description, status) — use legislation_apply to promote a pending draft into the KB. Default status is pending, the review queue.",
		obj(map[string]any{
			"status": str("optional status filter: pending (default), applied, dismissed, or empty for all"),
			"limit":  intp("maximum briefs, default 20, max 100"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status string `json:"status"`
				Limit  int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			store := t.legislationStoreOf()
			if store == nil {
				return actool.Text(`{"error":"legislation store is not wired"}`), nil
			}
			status := strings.TrimSpace(a.Status)
			if status == "" {
				status = "pending"
			}
			proposals, err := store.ListLegislationProposals(ctx, status, a.Limit)
			if err != nil {
				return actool.Text(`{"error":` + jsonString(err.Error()) + `}`), nil
			}
			briefs := make([]map[string]any, 0, len(proposals))
			for _, p := range proposals {
				briefs = append(briefs, map[string]any{
					"id": p.ID, "kind": p.Kind, "title": p.Title,
					"description": p.Description, "status": p.Status,
					"applied_kb_id": p.AppliedKBID,
					"created_at":    p.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
				})
			}
			out := map[string]any{"status": status, "count": len(briefs), "proposals": briefs}
			if len(briefs) == 0 {
				out["note"] = "no legislation proposals in this status; the generator runs daily over hunt-memory clusters"
			}
			raw, _ := json.Marshal(out)
			return actool.Text(string(raw)), nil
		})
}

func (t *ToolSet) legislationApplyTool() actool.CoreTool {
	return t.writeExpTool("legislation_apply",
		"Apply one pending legislation proposal: create its KB entry (title/description/detail/commands/tags) in the experiential playbook and mark the proposal applied. Read the briefs with legislation_list first; apply only drafts whose cluster-scale evidence (repeated dead ends or repeated wins across hosts) generalizes beyond one target. Applying an already-applied proposal is refused.",
		obj(map[string]any{
			"id": intp("legislation proposal id from legislation_list (required)"),
		}, "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			if a.ID <= 0 {
				return actool.Text(`{"error":"id is required"}`), nil
			}
			store := t.legislationStoreOf()
			if store == nil {
				return actool.Text(`{"error":"legislation store is not wired"}`), nil
			}
			p, err := store.GetLegislationProposal(ctx, a.ID)
			if err != nil {
				return actool.Text(`{"error":` + jsonString(err.Error()) + `}`), nil
			}
			if p == nil {
				return actool.Text(`{"error":"legislation proposal not found"}`), nil
			}
			if p.Status != "pending" {
				return actool.Text(`{"error":` + jsonString(fmt.Sprintf("proposal %d is already %s (not pending); refusing to apply again", p.ID, p.Status)) + `}`), nil
			}
			source := "legislation"
			if strings.TrimSpace(p.Kind) != "" {
				source = "legislation:" + strings.TrimSpace(p.Kind)
			}
			kbID, err := store.AddKBEntry(ctx, db.KBEntry{
				Title: p.Title, Description: p.Description, Detail: p.Detail,
				Commands: p.Commands, Tags: p.Tags, Source: source, TaskID: t.taskID,
			})
			if err != nil {
				return actool.Text(`{"error":` + jsonString(err.Error()) + `}`), nil
			}
			if err := store.MarkLegislationApplied(ctx, p.ID, kbID); err != nil {
				return actool.Text(`{"error":` + jsonString(fmt.Sprintf("kb entry %d created but marking proposal %d applied failed: %v", kbID, p.ID, err)) + `}`), nil
			}
			raw, _ := json.Marshal(map[string]any{
				"applied": true, "proposal_id": p.ID, "kb_id": kbID, "title": p.Title,
			})
			return actool.Text(string(raw)), nil
		})
}
