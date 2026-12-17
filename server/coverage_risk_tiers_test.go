package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"obsidra/db"
)

// T098: the task coverage read path carries the shared advisory risk-tier
// projection (definitions + counts) when coverage is enabled; it is additive
// and does not alter coverage math or scope/egress decisions.
func TestTaskCoverageIncludesAdvisoryRiskTiers(t *testing.T) {
	pg := rsiTestOpenDB(t)
	ctx := context.Background()
	task, err := pg.CreateTaskWithOptions("coverage risk tiers", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "coverage risk finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })
	if _, _, err := pg.SetFindingRiskTier(ctx, fid, db.RiskTierR3, "coverage risk projection test", "operator"); err != nil {
		t.Fatal(err)
	}
	tid := fmt.Sprint(task.ID)
	s := &Server{m: &Manager{
		pg:     pg,
		assets: pg.Assets(),
		tasks: map[string]*Task{
			tid: {ID: tid, ExpID: task.ExplorationID, CoverageEnabled: true},
		},
	}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+tid+"/coverage", nil)
	req.SetPathValue("id", tid)
	s.taskCoverage(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("coverage status=%d body=%s", rec.Code, rec.Body.String())
	}
	var cov db.Coverage
	if err := json.Unmarshal(rec.Body.Bytes(), &cov); err != nil {
		t.Fatalf("decode coverage: %v body=%.200s", err, rec.Body.String())
	}
	if !cov.Enabled {
		t.Fatal("coverage should be enabled")
	}
	if cov.RiskTiers == nil || !cov.RiskTiers.AdvisoryOnly || len(cov.RiskTiers.Tiers) != 5 {
		t.Fatalf("risk tiers projection missing/invalid: %+v", cov.RiskTiers)
	}
	// Counts are the shared global projection (not task-scoped); the classified
	// finding must be reflected (>=1) without requiring an exact total in a shared DB.
	if cov.RiskTiers.Counts["R3"] < 1 {
		t.Fatalf("risk tier counts = %+v, want at least one R3", cov.RiskTiers.Counts)
	}
}
