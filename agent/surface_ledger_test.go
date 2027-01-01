package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func TestSurfaceThreatLedgerLinksCoverageAndFindings(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	// Create the model row first so the surface link can be validated.
	res, err := ts.recordThreatModel().Call(ctx, json.RawMessage(`{"section":"flow","key":"flow:login","statement":"login flow","evidence":"traffic","status":"verified"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_threat_model: %v %s", err, res.Flatten())
	}
	// A tested coverage status without a note must be refused.
	res, err = ts.upsertSurfaceEntryTool().Call(ctx, json.RawMessage(`{"key":"http:POST:/api/login","method":"POST","path":"/api/login","params":[{"name":"email","location":"body"}],"elements":["flow:login"],"coverage_status":"tested"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "coverage_note") {
		t.Fatalf("tested coverage without note must fail: %v %s", err, res.Flatten())
	}
	// Untested entry with params, auth and model link.
	res, err = ts.upsertSurfaceEntryTool().Call(ctx, json.RawMessage(`{"key":"http:POST:/api/login","method":"POST","path":"/api/login","params":[{"name":"email","location":"body"}],"auth":"unknown","tags":["login"],"elements":["flow:login"],"notes":"observed from client bundle"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("upsert_surface_entry: %v %s", err, res.Flatten())
	}
	// Unknown model reference is rejected.
	res, err = ts.upsertSurfaceEntryTool().Call(ctx, json.RawMessage(`{"key":"http:GET:/api/nope","method":"GET","path":"/api/nope","elements":["flow:missing"]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "does not exist in threat_model") {
		t.Fatalf("unknown model element must fail: %v %s", err, res.Flatten())
	}
	// Coverage update requires a note and persists it.
	res, err = ts.setCoverageTool().Call(ctx, json.RawMessage(`{"key":"http:POST:/api/login","status":"tested"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "coverage_note") {
		t.Fatalf("set_coverage without note must fail: %v %s", err, res.Flatten())
	}
	res, err = ts.setCoverageTool().Call(ctx, json.RawMessage(`{"key":"http:POST:/api/login","status":"tested","note":"POST tested with invalid and valid credentials"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("set_coverage: %v %s", err, res.Flatten())
	}
	// STRIDE threat linked to the flow and surface.
	res, err = ts.upsertThreatTool().Call(ctx, json.RawMessage(`{"key":"threat:session-fixation","title":"Session fixation on login","stride":["spoofing","elevation_of_privilege"],"target_kind":"flow","target":"flow:login","likelihood":"high","impact":"high","surface_refs":["http:POST:/api/login"]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("upsert_threat: %v %s", err, res.Flatten())
	}
	// Link a real task-scoped finding to the surface.
	fid, err := d.AddFinding(taskID, 0, "idor", "Cross-tenant login session", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err = ts.linkSurfaceEntryTool().Call(ctx, json.RawMessage(`{"key":"http:POST:/api/login","threats":["threat:session-fixation"],"findings":[`+surfaceJSONInt(fid)+`]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("link_surface_entry: %v %s", err, res.Flatten())
	}
	// Threat status requires a note and records history.
	res, err = ts.setThreatStatusTool().Call(ctx, json.RawMessage(`{"key":"threat:session-fixation","status":"tested"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("set_threat_status without note must fail: %v %s", err, res.Flatten())
	}
	res, err = ts.setThreatStatusTool().Call(ctx, json.RawMessage(`{"key":"threat:session-fixation","status":"tested","note":"tested fixed session id; rejected"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("set_threat_status: %v %s", err, res.Flatten())
	}
	// Read back: surface links + coverage, threat status/history, finding link.
	res, err = ts.getSurfaceEntryTool().Call(ctx, json.RawMessage(`{"key":"http:POST:/api/login"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("get_surface_entry: %v %s", err, res.Flatten())
	}
	var out struct {
		Entry struct {
			CoverageStatus string   `json:"coverage_status"`
			CoverageNote   string   `json:"coverage_note"`
			Threats        []string `json:"threats"`
			Findings       []int64  `json:"findings"`
			Elements       []string `json:"elements"`
		} `json:"entry"`
		LinkedThreats []struct {
			Key     string           `json:"key"`
			Status  string           `json:"status"`
			History []map[string]any `json:"history"`
		} `json:"linked_threats"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode get_surface_entry: %v (%s)", err, res.Flatten())
	}
	if out.Entry.CoverageStatus != "tested" || out.Entry.CoverageNote == "" || len(out.Entry.Threats) != 1 || len(out.Entry.Findings) != 1 || len(out.Entry.Elements) != 1 {
		t.Fatalf("surface links/coverage not persisted: %+v", out.Entry)
	}
	if len(out.LinkedThreats) != 1 || out.LinkedThreats[0].Status != "tested" || len(out.LinkedThreats[0].History) < 2 {
		t.Fatalf("linked threat status/history = %+v", out.LinkedThreats)
	}
	// List reads see the same rows.
	res, err = ts.listSurfaceTool().Call(ctx, json.RawMessage(`{"coverage_status":"tested","finding_id":`+surfaceJSONInt(fid)+`}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "http:post:/api/login") {
		t.Fatalf("list_surface: %v %s", err, res.Flatten())
	}
	res, err = ts.listThreatsTool().Call(ctx, json.RawMessage(`{"status":"tested","surface":"http:POST:/api/login"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "threat:session-fixation") {
		t.Fatalf("list_threats: %v %s", err, res.Flatten())
	}
	// Foreign-task finding link is rejected.
	other, err := d.CreateTask("other surface task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })
	foreign, err := d.AddFinding(other.ID, 0, "idor", "Foreign", "high", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err = ts.linkSurfaceEntryTool().Call(ctx, json.RawMessage(`{"key":"http:POST:/api/login","findings":[`+surfaceJSONInt(foreign)+`]}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "does not belong to this task") {
		t.Fatalf("foreign finding link must fail: %v %s", err, res.Flatten())
	}
}

func surfaceJSONInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestRolePresetsInjectContractsAndAliases(t *testing.T) {
	for alias, want := range map[string]string{
		"surface-mapper":  RoleSurfaceMapping,
		"threat_modeling": RoleThreatModeling,
		"code-auditor":    RoleCodeAudit,
		"dynamic-tester":  RoleDynamicTesting,
		"verifier":        RoleCandidateVerification,
	} {
		if got := normalizeIntentRole(alias); got != want {
			t.Errorf("normalizeIntentRole(%q)=%q, want %q", alias, got, want)
		}
	}
	for _, role := range []string{RoleSurfaceMapping, RoleThreatModeling, RoleCodeAudit, RoleDynamicTesting, RoleCandidateVerification} {
		g := rolePresetGuidance(role)
		if !strings.Contains(g, "Role: "+role) || !strings.Contains(g, "record_fact") || !strings.Contains(g, "set_coverage") {
			t.Errorf("role %q guidance missing mandatory contract: %q", role, g)
		}
	}
	if rolePresetGuidance("") != "" || rolePresetGuidance("bogus") != "" {
		t.Error("unknown/empty role must not inject guidance")
	}
	n := &db.Node{Payload: json.RawMessage(`{"role":"candidate-verification"}`)}
	if got := intentRole(n); got != RoleCandidateVerification {
		t.Fatalf("intentRole=%q, want %q", got, RoleCandidateVerification)
	}
	workerPrompt := workerSystem("127.0.0.1:8788", "", "/data", "/data/tasks/1/i2")
	if !strings.Contains(workerPrompt, "previously_dismissed") || !strings.Contains(workerPrompt, "flow_id") {
		t.Fatal("worker ledger guidance missing review/flow-id contract")
	}
	ts, _, _ := discoveryToolSet(t)
	id := callAddIntent(t, ts, map[string]any{"summary": "Map the login surface", "vuln_class": "idor", "role": "surface-mapper"})
	created, err := ts.ts.GetNode(id)
	if err != nil || created == nil {
		t.Fatalf("load intent: %v", err)
	}
	if got := intentRole(created); got != RoleSurfaceMapping {
		t.Fatalf("stored intent role=%q, want %q (payload=%s)", got, RoleSurfaceMapping, created.Payload)
	}
}

func TestReportFindingPreviouslyDismissedGateAndReviewerFeedback(t *testing.T) {
	ts, d, _ := discoveryToolSet(t)
	ctx := context.Background()
	body := func(extra string) json.RawMessage {
		return json.RawMessage(`{"vulnclass":"idor","name":"Cross-tenant order read","severity":"high","summary":"GET https://api.lab.local/api/orders/7 as account B returned account A order","description":"missing ownership check","impact":"account B reads account A order","remediation":"enforce ownership","conditions":"accounts A/B","controls":"owner baseline","observed":"order JSON returned","inference":"broken object authorization","unknowns":"other ids untested"` + extra + `}`)
	}
	res, err := ts.addFinding().Call(ctx, body(""), nil)
	if err != nil || res.IsError || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
		t.Fatalf("initial report: %v %s", err, res.Flatten())
	}
	var first db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &first); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='false_positive', acceptance_reason='owner baseline contradicted the claim' WHERE id=$1`, first.FindingID); err != nil {
		t.Fatal(err)
	}
	// Re-report without new_information: refused as previously_dismissed.
	res, err = ts.addFinding().Call(ctx, body(""), nil)
	if err != nil || res.IsError {
		t.Fatalf("dismissed re-report call: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"previously_dismissed":true`) || !strings.Contains(res.Flatten(), "owner baseline contradicted the claim") {
		t.Fatalf("expected previously_dismissed gate, got: %s", res.Flatten())
	}
	// New information unlocks a fresh filing and is stored in the claim.
	res, err = ts.addFinding().Call(ctx, body(`,"new_information":"replayed with account B after the owner fix; response now returns account B's own order and the owner baseline no longer applies"`), nil)
	if err != nil || res.IsError || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
		t.Fatalf("new_information re-report: %v %s", err, res.Flatten())
	}
	var second db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &second); err != nil {
		t.Fatal(err)
	}
	if second.FindingID <= 0 || second.FindingID == first.FindingID {
		t.Fatalf("new_information did not create a fresh finding: first=%d second=%+v", first.FindingID, second)
	}
	var claim string
	if err := d.QueryRow(`SELECT COALESCE(payload->'claim'->>'new_information','') FROM exploration_nodes WHERE id=$1`, second.NodeID).Scan(&claim); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(claim, "replayed with account B") {
		t.Fatalf("new_information not persisted in claim: %q", claim)
	}
	// Reviewer feedback is delivered once per session, then not repeated.
	fbTool := ts.reviewerFeedbackTool()
	res, err = fbTool.Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"delivered":1`) || !strings.Contains(res.Flatten(), "owner baseline contradicted the claim") {
		t.Fatalf("reviewer_feedback first call: %v %s", err, res.Flatten())
	}
	res, err = fbTool.Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"delivered":0`) {
		t.Fatalf("reviewer_feedback second call should deliver nothing: %v %s", err, res.Flatten())
	}
}
