package db

import (
	"context"
	"testing"
)

func TestAppResearchStateMergesAcrossTasks(t *testing.T) {
	d := costDB(t)
	ctx := context.Background()
	key := "app:test-merge"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM app_research_states WHERE app_key=$1`, key) })
	if err := d.UpsertAppResearchState(ctx, &AppResearchState{
		AppKey: key, ProgramIdentity: "program:test", AppFingerprint: "console|react",
		TargetRevision: "epoch:1", KnownRoutes: []string{"GET /a"},
		DeadEnds: []string{"dead-1"}, VerifiedPrimitives: []string{"prim-1"}, Frontier: []string{"next-1"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetAppResearchState(ctx, key)
	if err != nil || got == nil {
		t.Fatalf("GetAppResearchState: %+v err=%v", got, err)
	}
	if got.ProgramIdentity != "program:test" || len(got.KnownRoutes) != 1 || len(got.DeadEnds) != 1 {
		t.Fatalf("initial state = %+v", got)
	}
	if err := d.UpsertAppResearchState(ctx, &AppResearchState{
		AppKey: key, TargetRevision: "epoch:2",
		KnownRoutes: []string{"GET /a", "POST /b"}, FailedEscalations: []string{"esc-fail"},
		Frontier: []string{"next-2"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetAppResearchState(ctx, key)
	if err != nil || got == nil {
		t.Fatal(err)
	}
	if got.TargetRevision != "epoch:2" || len(got.KnownRoutes) != 2 || len(got.DeadEnds) != 1 ||
		len(got.VerifiedPrimitives) != 1 || len(got.FailedEscalations) != 1 ||
		len(got.Frontier) != 1 || got.Frontier[0] != "next-2" {
		t.Fatalf("merged state = %+v", got)
	}
	// A whitespace-padded key must update the same row, not wipe its history.
	if err := d.UpsertAppResearchState(ctx, &AppResearchState{
		AppKey: " " + key + " ", Notes: []string{"padded key note"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetAppResearchState(ctx, key)
	if err != nil || got == nil || len(got.KnownRoutes) != 2 || len(got.DeadEnds) != 1 || len(got.Notes) != 1 {
		t.Fatalf("padded-key update wiped state: %+v err=%v", got, err)
	}
}
