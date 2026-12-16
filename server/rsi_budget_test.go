package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"obsidra/db"
)

func TestRSIExperimentBudgetHandlersValidateBeforeDB(t *testing.T) {
	s := &Server{}
	if rec := rsiMemoryCall(s.rsiTaskBudgetGet, http.MethodGet, "/api/tasks/abc/budget", "", map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("budget get bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiTaskBudgetGet, http.MethodGet, "/api/tasks/5/budget", "", map[string]string{"id": "5"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("budget get no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiTaskBudgetPut, http.MethodPut, "/api/tasks/5/budget", ``, map[string]string{"id": "5"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("budget put empty body = %d", rec.Code)
	}
	for _, body := range []string{
		`{`,
		`{"unknown_field":1}`,
		`{"max_intents":-1}`,
		`{"max_cost_usd":-0.1}`,
		`{"max_intents":1.5}`,
		`{"max_tool_calls":"many"}`,
		`{"max_wall_seconds":1.2}`,
		`{"max_cost_usd":null}`,
		`{"max_intents":1,"max_intents":2}`,
		`{"max_intents":1} {"extra":1}`,
		`{"max_tool_calls":2}`,
		`{"max_wall_seconds":30}`,
	} {
		if rec := rsiMemoryCall(s.rsiTaskBudgetPut, http.MethodPut, "/api/tasks/5/budget", body, map[string]string{"id": "5"}); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad budget body %s = %d, want 400", body, rec.Code)
		}
	}
	if rec := rsiMemoryCall(s.rsiTaskBudgetPut, http.MethodPut, "/api/tasks/5/budget", `{"max_intents":5}`, map[string]string{"id": "5"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("budget put no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiExperimentsList, http.MethodGet, "/api/rsi/experiments?task_id=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("experiments bad task = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiExperimentsList, http.MethodGet, "/api/rsi/experiments?status=bogus", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("experiments bad status = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiExperimentsList, http.MethodGet, "/api/rsi/experiments?before_id=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("experiments bad before = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiExperimentsList, http.MethodGet, "/api/rsi/experiments", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("experiments no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiExperimentGet, http.MethodGet, "/api/rsi/experiments/abc", "", map[string]string{"intent_id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("experiment get bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiExperimentGet, http.MethodGet, "/api/rsi/experiments/7", "", map[string]string{"intent_id": "7"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("experiment get no DB = %d", rec.Code)
	}
}

func rsiServerStructuredPayload(summary string, competing []int64) map[string]any {
	return map[string]any{
		"summary": summary, "vuln_class": "idor", "expected_payout_usd": 1000.0, "likelihood": 0.2, "cost_units": 1.0,
		"experiment": map[string]any{
			"expected_outcome": "cross-tenant diff", "value_estimate_usd": 1000.0,
			"uncertainty_rationale": "tenant boundary unclear", "falsifiers": []any{"403"},
			"competing_hypothesis_ids": competing, "uncertainty": 0.5, "cost_estimate_usd": 0.5,
		},
	}
}

func TestRSIExperimentBudgetEndpointsWithDB(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	task1, err := pg.CreateTask("budget endpoint task one", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task1.ID) })
	task2, err := pg.CreateTask("budget endpoint task two", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task2.ID) })

	// GET absent budget: null budget, effective zeros, usage present.
	rec := rsiMemoryCall(s.rsiTaskBudgetGet, http.MethodGet, fmt.Sprintf("/api/tasks/%d/budget", task1.ID), "", map[string]string{"id": fmt.Sprint(task1.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"budget":null`) || !strings.Contains(rec.Body.String(), `"usage"`) || !strings.Contains(rec.Body.String(), `"effective"`) {
		t.Fatalf("get absent budget = %d body=%s", rec.Code, rec.Body.String())
	}
	// Unknown task -> 404; invalid paths reject.
	rec = rsiMemoryCall(s.rsiTaskBudgetGet, http.MethodGet, "/api/tasks/99999999/budget", "", map[string]string{"id": "99999999"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown task budget = %d", rec.Code)
	}
	rec = rsiMemoryCall(s.rsiTaskBudgetPut, http.MethodPut, "/api/tasks/99999999/budget", `{"max_intents":1}`, map[string]string{"id": "99999999"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown task budget put = %d body=%s", rec.Code, rec.Body.String())
	}
	// PUT budget; audited.
	rec = rsiMemoryCall(s.rsiTaskBudgetPut, http.MethodPut, fmt.Sprintf("/api/tasks/%d/budget", task1.ID),
		`{"max_intents":5,"reason":"fixture budget SENTINEL_BUDGET_SECRET"}`, map[string]string{"id": fmt.Sprint(task1.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"max_intents":5`) || !strings.Contains(rec.Body.String(), `"max_cost_usd":0`) {
		t.Fatalf("put budget = %d body=%s", rec.Code, rec.Body.String())
	}
	rsiAssertNoSentinel(t, rec.Body.String(), "SENTINEL_BUDGET_SECRET")
	auditRows, _, err := pg.ListRSIAudit(ctx, db.RSIAuditFilter{ObjectKind: "task", ObjectID: fmt.Sprint(task1.ID)})
	if err != nil {
		t.Fatal(err)
	}
	foundBudgetAudit := false
	for _, r := range auditRows {
		if r.Action == "task_budget.set" && r.Actor == "obsidra" {
			foundBudgetAudit = true
		}
	}
	if !foundBudgetAudit {
		t.Fatalf("budget audit missing: %+v", auditRows)
	}
	rec = rsiMemoryCall(s.rsiTaskBudgetGet, http.MethodGet, fmt.Sprintf("/api/tasks/%d/budget", task1.ID), "", map[string]string{"id": fmt.Sprint(task1.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"max_intents":5`) || !strings.Contains(rec.Body.String(), `"max_wall_seconds":0`) {
		t.Fatalf("get budget = %d body=%s", rec.Code, rec.Body.String())
	}

	// Create structured + legacy intents in task1.
	store1 := pg.Exploration(task1.ExplorationID)
	structuredID, err := store1.AddIntent(rsiServerStructuredPayload("structured experiment intent", []int64{1, 2}), 5, nil, "planner")
	if err != nil {
		t.Fatalf("add structured intent: %v", err)
	}
	legacyID, err := store1.AddIntent(map[string]any{"summary": "legacy intent without experiment", "vuln_class": "xss"}, 5, nil, "worker")
	if err != nil {
		t.Fatalf("add legacy intent: %v", err)
	}
	if err := store1.SetNodeState(structuredID, "done"); err != nil {
		t.Fatal(err)
	}
	// Task1 list includes both; legacy is flagged; structured has outcome.
	rec = rsiMemoryCall(s.rsiExperimentsList, http.MethodGet, fmt.Sprintf("/api/rsi/experiments?task_id=%d", task1.ID), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "structured experiment intent") || !strings.Contains(rec.Body.String(), `"legacy_unstructured":true`) || !strings.Contains(rec.Body.String(), `"outcome"`) {
		t.Fatalf("experiments list = %d body=%s", rec.Code, rec.Body.String())
	}
	var listOut struct {
		Experiments []db.ExperimentIntentView `json:"experiments"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatal(err)
	}
	if len(listOut.Experiments) != 2 {
		t.Fatalf("task1 experiments = %d, want 2", len(listOut.Experiments))
	}
	// Status filter settled/pending.
	rec = rsiMemoryCall(s.rsiExperimentsList, http.MethodGet, fmt.Sprintf("/api/rsi/experiments?task_id=%d&status=settled", task1.ID), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "structured experiment intent") || strings.Contains(rec.Body.String(), "legacy intent without experiment") {
		t.Fatalf("settled experiments = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiExperimentsList, http.MethodGet, fmt.Sprintf("/api/rsi/experiments?task_id=%d&status=pending", task1.ID), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "legacy intent without experiment") {
		t.Fatalf("pending experiments = %d body=%s", rec.Code, rec.Body.String())
	}
	// Detail includes experiment + outcome.
	rec = rsiMemoryCall(s.rsiExperimentGet, http.MethodGet, fmt.Sprintf("/api/rsi/experiments/%d", structuredID), "", map[string]string{"intent_id": fmt.Sprint(structuredID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"expected_outcome":"cross-tenant diff"`) || !strings.Contains(rec.Body.String(), `"status":"settled"`) {
		t.Fatalf("experiment detail = %d body=%s", rec.Code, rec.Body.String())
	}
	// Task2 list is isolated (does not contain task1 intents).
	rec = rsiMemoryCall(s.rsiExperimentsList, http.MethodGet, fmt.Sprintf("/api/rsi/experiments?task_id=%d", task2.ID), "", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "structured experiment intent") {
		t.Fatalf("task2 experiments leaked task1: %d body=%s", rec.Code, rec.Body.String())
	}
	// Missing intent detail -> 404.
	rec = rsiMemoryCall(s.rsiExperimentGet, http.MethodGet, "/api/rsi/experiments/99999999", "", map[string]string{"intent_id": "99999999"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing experiment detail = %d", rec.Code)
	}
	_ = legacyID

	// Budget usage reflects attached reservations and unbacked intents; replacement
	// budget clears old caps and shows exhaustion when below current usage.
	rec = rsiMemoryCall(s.rsiTaskBudgetGet, http.MethodGet, fmt.Sprintf("/api/tasks/%d/budget", task1.ID), "", map[string]string{"id": fmt.Sprint(task1.ID)})
	var budgetView struct {
		Usage map[string]any `json:"usage"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &budgetView)
	if rec.Code != http.StatusOK || budgetView.Usage["used_intents"] != float64(2) || budgetView.Usage["intents_reserved"] != float64(1) {
		t.Fatalf("budget usage = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiTaskBudgetPut, http.MethodPut, fmt.Sprintf("/api/tasks/%d/budget", task1.ID), `{"max_intents":1,"reason":"tighten"}`, map[string]string{"id": fmt.Sprint(task1.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"exhausted":true`) || !strings.Contains(rec.Body.String(), `"max_cost_usd":0`) {
		t.Fatalf("replacement budget = %d body=%s", rec.Code, rec.Body.String())
	}
}
