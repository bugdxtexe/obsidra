package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// PG-gated lifecycle for legislation_proposals (schema v52): insert →
// dedupe by pending title → list/get → mark applied (and double-apply
// rejection). Skips cleanly without a database.
func TestLegislationProposalsPG(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database: %v", err)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	ctx := context.Background()
	title := fmt.Sprintf("legislation pg lifecycle %d", time.Now().UnixNano())
	defer func() {
		_, _ = d.Exec(`DELETE FROM legislation_proposals WHERE title=$1`, title)
		_ = d.Close()
	}()

	id, inserted, err := d.InsertLegislationProposal(ctx, LegislationProposal{
		Title:       title,
		Description: "lifecycle probe",
		Detail:      "detail body",
		Tags:        []string{"legislation"},
		Basis:       map[string]any{"cluster": "sqli/time-based", "attempts": 4},
	})
	if err != nil || !inserted || id == 0 {
		t.Fatalf("first insert id=%d inserted=%v err=%v, want id>0/true/nil", id, inserted, err)
	}

	// Same pending title dedupes: same id, inserted=false, still one row.
	id2, inserted2, err := d.InsertLegislationProposal(ctx, LegislationProposal{Title: title, Description: "again"})
	if err != nil || inserted2 || id2 != id {
		t.Fatalf("dedupe insert id=%d inserted=%v err=%v, want %d/false/nil", id2, inserted2, err, id)
	}

	// Invalid shape is rejected before any SQL.
	if _, _, err := d.InsertLegislationProposal(ctx, LegislationProposal{Title: "  "}); err == nil {
		t.Fatal("blank title insert accepted, want error")
	}

	got, err := d.GetLegislationProposal(ctx, id)
	if err != nil || got == nil {
		t.Fatalf("get = %+v err=%v", got, err)
	}
	if got.Status != "pending" || got.Title != title || got.Basis["cluster"] != "sqli/time-based" {
		t.Fatalf("stored proposal malformed: %+v", got)
	}
	if got.Basis["attempts"] != float64(4) {
		t.Fatalf("basis attempts = %v (%T), want 4", got.Basis["attempts"], got.Basis["attempts"])
	}

	// Shared test DBs accumulate pending proposals from other tests'
	// generator runs; use a wide limit and match by id.
	pending, err := d.ListLegislationProposals(ctx, "pending", 500)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range pending {
		if p.ID == id {
			found = true
		}
	}
	if !found {
		t.Fatalf("pending list missing inserted proposal (first entries: %+v)", pending)
	}
	if _, err := d.ListLegislationProposals(ctx, "bogus", 5); err == nil {
		t.Fatal("invalid status accepted, want error")
	}

	// Mark applied once; a second mark must fail (not pending anymore).
	if err := d.MarkLegislationApplied(ctx, id, 777); err != nil {
		t.Fatalf("mark applied: %v", err)
	}
	if err := d.MarkLegislationApplied(ctx, id, 778); err == nil {
		t.Fatal("double-apply accepted, want error")
	}
	if err := d.MarkLegislationApplied(ctx, 999999999, 1); err == nil {
		t.Fatal("marking a missing proposal accepted, want error")
	}

	applied, err := d.GetLegislationProposal(ctx, id)
	if err != nil || applied == nil || applied.Status != "applied" || applied.AppliedKBID != 777 {
		t.Fatalf("applied proposal = %+v err=%v", applied, err)
	}

	// After apply, the title is free again: a fresh pending proposal with
	// the same title inserts as a new row (partial index scope).
	id3, inserted3, err := d.InsertLegislationProposal(ctx, LegislationProposal{Title: title, Description: "re-proposed"})
	if err != nil || !inserted3 || id3 == id {
		t.Fatalf("re-proposal after apply id=%d inserted=%v err=%v, want new row", id3, inserted3, err)
	}
	_, _ = d.Exec(`DELETE FROM legislation_proposals WHERE id=$1`, id3)

	missing, err := d.GetLegislationProposal(ctx, 999999999)
	if err != nil || missing != nil {
		t.Fatalf("missing get = %+v err=%v, want nil/nil", missing, err)
	}
}
