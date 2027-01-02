package server

import (
	"context"
	"strings"
	"testing"

	"obsidra/db"
)

func TestColdReviewPacketIncludesStructuredClaim(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask(t.Name(), "claim packet task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ctx := context.Background()
	st := d.Exploration(task.ExplorationID)
	rec, err := st.RecordFinding(ctx, db.RecordFindingInput{
		TaskID: task.ID, ExplorationID: st.ID(), VulnClass: "idor", Name: "IDOR at GET /api/orders/{id}",
		Severity: "high", Summary: "account B reads account A's order", Evidence: "GET /api/orders/42 -> 200",
		Worker:     "work#7",
		Conditions: "epoch 3; accounts A/B different tenants", Controls: "baseline traffic t1; anonymous 403",
		Observed: "account B received account A's order JSON", Inference: "missing object-level authorization",
		Unknowns: "other verbs not tested", NewInformation: "fresh replay with a second tenant after the ownership fix",
	})
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(rec.FindingID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	s := &Server{m: &Manager{pg: d, dir: t.TempDir()}}
	packet := s.buildColdReviewPacket(ctx, f)
	for _, want := range []string{
		"Structured claim", "conditions: epoch 3; accounts A/B different tenants",
		"controls: baseline traffic t1; anonymous 403", "observed: account B received account A's order JSON",
		"inference: missing object-level authorization", "unknowns: other verbs not tested",
		"new_information: fresh replay with a second tenant after the ownership fix",
	} {
		if !strings.Contains(packet, want) {
			t.Fatalf("cold review packet missing %q:\n%s", want, packet)
		}
	}
}
