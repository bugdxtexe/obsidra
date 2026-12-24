package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func TestCanonicalSurfaceAndHypothesisToolsRegisteredAndNilSafe(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	workerTools := ts.WorkerTools()
	plannerTools := ts.PlannerTools()

	for _, name := range []string{"canonical_surface_matrix", "propose_hypothesis"} {
		if findTool(workerTools, name) == nil {
			t.Fatalf("WorkerTools() missing %q", name)
		}
		if findTool(plannerTools, name) == nil {
			t.Fatalf("PlannerTools() missing %q", name)
		}
		if !ts.RequiresExploration(name) {
			t.Fatalf("RequiresExploration(%q) = false, want true", name)
		}
	}

	// Nil-store execution must return a clean task-context tool error without panicking.
	prop := findTool(workerTools, "propose_hypothesis")
	res, err := prop.Call(context.Background(), json.RawMessage(`{"vuln_class":"idor","claim_summary":"cross-tenant invoice read"}`), nil)
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "needs task context") {
		t.Fatalf("expected task-context refusal on nil store, got IsError=%v %q", res.IsError, res.Flatten())
	}
}

func TestIsDuplicateActiveIntentBlocksSameClassAndAssets(t *testing.T) {
	active := []*db.Node{
		{
			ID:      501,
			Kind:    db.KindIntent,
			State:   "open",
			Anchors: []int64{10, 20},
			Payload: json.RawMessage(`{"summary":"Test IDOR on /api/v1/orders","vuln_class":"idor","asset_ids":[20,10]}`),
		},
		{
			ID:      502,
			Kind:    db.KindIntent,
			State:   "done",
			Anchors: []int64{30},
			Payload: json.RawMessage(`{"summary":"Test SQLi on /api/v1/search","vuln_class":"sqli","asset_ids":[30]}`),
		},
	}

	// Same class ("idor") and same asset set ([10, 20]) as open intent #501 must be flagged as duplicate.
	if dupID, isDup := isDuplicateActiveIntent("idor", "Probe /api/v1/orders for object ID swap", []int64{10, 20}, 0, 0, active); !isDup || dupID != 501 {
		t.Fatalf("same class + same assets on open intent: got (%d, %v), want (501, true)", dupID, isDup)
	}

	// Different class ("sqli") on the same asset set ([10, 20]) is NOT a duplicate.
	if _, isDup := isDuplicateActiveIntent("sqli", "Probe /api/v1/orders for SQLi", []int64{10, 20}, 0, 0, active); isDup {
		t.Fatal("different vuln_class on same assets should not be blocked as duplicate")
	}

	// Same class ("sqli") and same asset ([30]) as already-finished ("done") intent #502 is NOT an active duplicate.
	if _, isDup := isDuplicateActiveIntent("sqli", "Re-test SQLi with time-based payload", []int64{30}, 0, 0, active); isDup {
		t.Fatal("settled ('done') intent should not trigger active duplicate block")
	}
}

func TestExtractObservationFromFactParsesStructuredAndURLPatterns(t *testing.T) {
	obs, ok := extractObservationFromFact(1955, 2154, 701, 801, "worker-1",
		"Probed transfer endpoint",
		"host=api.example.com method=POST template=/v2/transfer status=200",
		12)
	if !ok {
		t.Fatal("expected structured host/method/template fact to produce an ObservationRow")
	}
	if obs.Host != "api.example.com" || obs.Method != "POST" || obs.URLTemplate != "/v2/transfer" || obs.Status != 200 || obs.StatusClass != "2xx" || obs.AssetID != 12 || obs.FactNodeID != 801 {
		t.Fatalf("unexpected observation row: %+v", obs)
	}

	obs2, ok2 := extractObservationFromFact(1955, 2154, 702, 802, "worker-1",
		"GET https://api.example.com/v1/users/12345 returned HTTP 403",
		"tested direct access",
		0)
	if !ok2 {
		t.Fatal("expected HTTP method + URL in fact to produce an ObservationRow")
	}
	if obs2.Host != "api.example.com" || obs2.Method != "GET" || obs2.URLTemplate != "/v1/users/{id}" || obs2.Status != 403 || obs2.StatusClass != "4xx" {
		t.Fatalf("unexpected URL-extracted observation row: %+v", obs2)
	}
}

func TestRenderIntentTaskInjectsCompiledClassMethodologyContract(t *testing.T) {
	node := &db.Node{
		ID:      901,
		Kind:    db.KindIntent,
		Payload: json.RawMessage(`{"summary":"Test cross-tenant invoice read on /api/v2/invoices/{id}","vuln_class":"idor"}`),
	}
	rendered := renderIntentTask(node)
	for _, want := range []string{
		"Methodology contract",
		"baseline",
		"negative control",
		"obsidra_test_account",
	} {
		if !strings.Contains(strings.ToLower(rendered), strings.ToLower(want)) {
			t.Fatalf("renderIntentTask for idor missing %q:\n%s", want, rendered)
		}
	}
}

func TestBuildCanonicalSurfaceBacklogSummarizesHighValueInputsAndHypotheses(t *testing.T) {
	routes := []db.CanonicalRoute{
		{ID: 1, TaskID: 1962, Authority: "training.espc.com", Method: "POST", PathTemplate: "/users/new-register"},
		{ID: 2, TaskID: 1962, Authority: "t-creator.espc.com", Method: "PATCH", PathTemplate: "/api/v2/orgs/{uuid}/members/{id}"},
	}
	inputs := []db.CanonicalInput{
		{ID: 10, RouteID: 2, Location: "path", ParamName: "orgs.{uuid}", InferredType: "uuid", IsObjectID: true},
		{ID: 11, RouteID: 2, Location: "json_path", ParamName: "member.role", InferredType: "string"},
		{ID: 12, RouteID: 1, Location: "form", ParamName: "__RequestVerificationToken", InferredType: "string", IsStateToken: true},
	}
	hyps := []db.Hypothesis{
		{ID: 5, TaskID: 1962, VulnClass: "idor", ClaimSummary: "Test cross-org member role update", State: "proposed", Confidence: 0.85},
	}

	backlog := buildCanonicalSurfaceBacklog(routes, inputs, hyps)
	if backlog == nil {
		t.Fatal("buildCanonicalSurfaceBacklog returned nil for non-empty canonical surface")
	}
	if backlog["routes_total"] != 2 || backlog["inputs_total"] != 3 {
		t.Fatalf("unexpected backlog counts: %+v", backlog)
	}
	openHyps, ok := backlog["open_hypotheses"].([]db.Hypothesis)
	if !ok || len(openHyps) != 1 || openHyps[0].ID != 5 {
		t.Fatalf("expected 1 open hypothesis in backlog, got %+v", backlog["open_hypotheses"])
	}
}

// Regression for task 114 (12:58:45): on a single-asset target the planner's
// triage-feedback follow-up "Delivery-vector hunt for finding 353"
// (info-disclosure, follow_up_finding_id=353) was refused as a duplicate of
// #29962 "Post-mutation consumer sweep" (info-disclosure, same asset), leaving
// the triage feedback open. Follow-ups are bounded, mechanism-specific
// dispatches and must be exempt from the coarse class+anchor dedupe, like
// escalation intents.
func TestIsDuplicateActiveIntentExemptsTriageFollowUp(t *testing.T) {
	active := []*db.Node{{
		ID:      29962,
		Kind:    db.KindIntent,
		State:   "running",
		Anchors: []int64{563536},
		Payload: json.RawMessage(`{"summary":"Post-mutation consumer sweep on the host: after the XSW safeguarding import, re-read /api/v1/notifications and export bundles","vuln_class":"info-disclosure","asset_ids":[563536]}`),
	}}
	// Without the follow-up marker the same class+asset is still a duplicate.
	if dupID, isDup := isDuplicateActiveIntent("info-disclosure", "Delivery-vector hunt for finding 353", []int64{563536}, 0, 0, active); !isDup || dupID != 29962 {
		t.Fatalf("plain same-class same-asset candidate: got (%d,%v), want (29962,true)", dupID, isDup)
	}
	// A triage-feedback follow-up is exempt from the class+anchor rule.
	if dupID, isDup := isDuplicateActiveIntent("info-disclosure", "Delivery-vector hunt for finding 353", []int64{563536}, 0, 353, active); isDup {
		t.Fatalf("triage follow-up wrongly refused as duplicate of #%d", dupID)
	}
	// Exact same summary is still a duplicate even for a follow-up.
	if dupID, isDup := isDuplicateActiveIntent("info-disclosure", "Post-mutation consumer sweep on the host: after the XSW safeguarding import, re-read /api/v1/notifications and export bundles", []int64{563536}, 0, 353, active); !isDup || dupID != 29962 {
		t.Fatalf("exact-summary duplicate must still be caught: got (%d,%v)", dupID, isDup)
	}
	// An existing follow-up intent does not block a different same-class direction.
	activeFollowUp := []*db.Node{{
		ID: 29961, Kind: db.KindIntent, State: "running", Anchors: []int64{563536},
		Payload: json.RawMessage(`{"summary":"XSW depth on finding 349","vuln_class":"info-disclosure","asset_ids":[563536],"follow_up_finding_id":349}`),
	}}
	if dupID, isDup := isDuplicateActiveIntent("info-disclosure", "Post-mutation consumer sweep", []int64{563536}, 0, 0, activeFollowUp); isDup {
		t.Fatalf("existing follow-up intent wrongly matched as duplicate of #%d", dupID)
	}
}
