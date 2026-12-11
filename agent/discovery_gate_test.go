package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// discoveryToolSet builds a task-bound ToolSet over a fresh task.
func discoveryToolSet(t *testing.T) (*ToolSet, *db.DB, int64) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("discovery gate test", "Map all API routes on api.lab.local", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	return ts, d, task.ID
}

// TestRecordCoverageRequiresFiveCheckDiscoveryArtifactBeforeRouteExhaustion: an
// exhaustion claim for a route-discovery risk area is refused until a complete
// 5-check artifact is recorded; a non-route risk area needs no artifact.
func TestRecordCoverageRequiresFiveCheckDiscoveryArtifactBeforeRouteExhaustion(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	cov := ts.recordCoverage()

	// 1. A normal per-class entry needs no artifact.
	res, err := cov.Call(context.Background(), json.RawMessage(`{"surface":"https://api.lab.local/api/v1/contacts","risk_area":"idor","outcome":"no_issue_found","evidence":"cross-tenant GET returned 403"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("non-route record_coverage must succeed without an artifact: %v %s", err, res.Flatten())
	}

	// 2. Declaring route discovery exhausted with no artifact is refused.
	res, err = cov.Call(context.Background(), json.RawMessage(`{"surface":"https://api.lab.local/","risk_area":"route_discovery","outcome":"no_issue_found","evidence":"404 sweep"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "discovery_artifact") {
		t.Fatalf("route exhaustion without an artifact must be refused, got err=%v res=%s", err, res.Flatten())
	}

	// 3. A partial artifact names the missing checks.
	res, err = cov.Call(context.Background(), json.RawMessage(`{
		"surface": "https://api.lab.local/",
		"risk_area": "route_discovery",
		"outcome": "no_issue_found",
		"discovery_artifact": {
			"wordlist_run": {"wordlist": "skills/api-recon/wordlists/api.txt", "entries_tested": 120, "traffic_ids": ["tx-wordlist-1"]},
			"nested_paths": []
		}
	}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "(b)") {
		t.Fatalf("partial artifact must name the missing check (b), got err=%v res=%s", err, res.Flatten())
	}

	// 4. A complete artifact is accepted and becomes the exhaustion evidence.
	res, err = cov.Call(context.Background(), json.RawMessage(`{
		"surface": "https://api.lab.local/",
		"risk_area": "route_discovery",
		"outcome": "no_issue_found",
		"discovery_artifact": {
			"wordlist_run": {"wordlist": "skills/api-recon/wordlists/api.txt", "entries_tested": 500, "discovered": ["/api/v1/contacts"], "traffic_ids": ["tx-wordlist-1", "tx-wordlist-2"]},
			"nested_paths": ["/api/v1/contacts/{id}", "/api/v1/contacts/{id}/notes"],
			"parameters_tested": ["id", "q", "limit"],
			"method_matrix": ["GET", "POST", "PUT", "DELETE"],
			"static_docs_js_reviewed": ["/openapi.json", "/static/app.js"]
		}
	}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("complete artifact must be accepted, got err=%v res=%s", err, res.Flatten())
	}

	// 5. After the complete artifact, a route-exhaustion hypothesis may be closed.
	hyp := ts.upsertHypothesis()
	res, err = hyp.Call(context.Background(), json.RawMessage(`{"hypothesis":"Discover API routes","status":"closed","close_reason":"route space exhausted after wordlist sweep"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("closing the exhaustion hypothesis after a complete artifact must succeed: %v %s", err, res.Flatten())
	}
}

// TestUpsertHypothesisBlocksShallowRouteExhaustion: the gate is also enforced on the
// hypothesis ledger itself, before any coverage exists.
func TestUpsertHypothesisBlocksShallowRouteExhaustion(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	hyp := ts.upsertHypothesis()
	res, err := hyp.Call(context.Background(), json.RawMessage(`{"hypothesis":"Discover API routes","status":"closed","close_reason":"route space exhausted after 404 on 10 root nouns"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "discovery_artifact") {
		t.Fatalf("shallow exhaustion must be refused, got err=%v res=%s", err, res.Flatten())
	}
	// Closing a hypothesis with an ordinary (non-exhaustion) reason is allowed.
	res, err = hyp.Call(context.Background(), json.RawMessage(`{"hypothesis":"Check SSRF on webhook URL","status":"closed","close_reason":"server rejects private CIDR ranges"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ordinary hypothesis close must succeed: %v %s", err, res.Flatten())
	}
}

// TestRecordCoverageDerivesTaskContextFromStore: the planner's ToolSet is built per
// run; before this fix a call with no explicit taskID fell through to "requires a
// task context" (observed 16/22 failures on a live task).
func TestRecordCoverageDerivesTaskContextFromStore(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("coverage ctx", "Map routes on api.lab.local", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	// Deliberately no SetTaskID and no SetAssetStore.
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	res, err := ts.recordCoverage().Call(context.Background(), json.RawMessage(`{"surface":"https://api.lab.local/api/v1/contacts","risk_area":"idor","outcome":"no_issue_found","evidence":"cross-tenant GET 403"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_coverage must derive its task context from the store: %v %s", err, res.Flatten())
	}
}

// TestRecordCoverageIsExplorationOnly: the tool must be filtered out of the
// taskless server-level registry. Before this it was advertised to agents with no
// task and every such call failed with "requires a task context" (seen in live
// traffic on task 1980).
func TestRecordCoverageIsExplorationOnly(t *testing.T) {
	ts := NewToolSet(nil, "planner")
	_ = ts.recordCoverage() // the constructor is what marks the name exploration-only
	if !ts.RequiresExploration("record_coverage") {
		t.Fatal("record_coverage must be exploration-only so a taskless registry does not offer it")
	}
	// A taskless ToolSet refuses it with the actionable message instead of panicking.
	taskless := NewToolSet(nil, "planner")
	res, err := taskless.recordCoverage().Call(context.Background(), json.RawMessage(`{"surface":"h/x","risk_area":"idor","outcome":"no_issue_found","evidence":"x"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "task context") {
		t.Fatalf("taskless call = err=%v res=%s, want a task-context refusal", err, res.Flatten())
	}
}
