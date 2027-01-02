package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/transcript"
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
	// A stale note cannot satisfy a new tested transition, and empty status is refused.
	res, err = ts.setCoverageTool().Call(ctx, json.RawMessage(`{"key":"http:POST:/api/login","status":"tested"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("set_coverage tested without fresh note must fail: %v %s", err, res.Flatten())
	}
	res, err = ts.setCoverageTool().Call(ctx, json.RawMessage(`{"key":"http:POST:/api/login","status":"","note":"x"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("set_coverage empty status must fail: %v %s", err, res.Flatten())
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
	res, err = ts.setThreatStatusTool().Call(ctx, json.RawMessage(`{"key":"threat:session-fixation","status":"","note":"x"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("set_threat_status empty status must fail: %v %s", err, res.Flatten())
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
	res, err = ts.listSurfaceTool().Call(ctx, json.RawMessage(`{"finding_id":"`+surfaceJSONInt(fid)+`"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "http:post:/api/login") {
		t.Fatalf("list_surface with string finding_id: %v %s", err, res.Flatten())
	}
	res, err = ts.listSurfaceTool().Call(ctx, json.RawMessage(`{"finding_id":"not-a-number"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("list_surface malformed finding_id must fail: %v %s", err, res.Flatten())
	}
	res, err = ts.listThreatsTool().Call(ctx, json.RawMessage(`{"status":"tested","surface":"http:POST:/api/login"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "threat:session-fixation") {
		t.Fatalf("list_threats: %v %s", err, res.Flatten())
	}
	// upsert_threat cannot change status without a fresh note or bypass history.
	res, err = ts.upsertThreatTool().Call(ctx, json.RawMessage(`{"key":"threat:session-fixation","status":"mitigated"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("upsert_threat status change without status_note must fail: %v %s", err, res.Flatten())
	}
	res, err = ts.upsertThreatTool().Call(ctx, json.RawMessage(`{"key":"threat:session-fixation","status":"mitigated","status_note":"session id regenerated on login"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("upsert_threat status change with status_note: %v %s", err, res.Flatten())
	}
	var threatOut struct {
		Threat struct {
			Status  string           `json:"status"`
			History []map[string]any `json:"history"`
		} `json:"threat"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &threatOut); err != nil || threatOut.Threat.Status != "mitigated" || len(threatOut.Threat.History) < 3 {
		t.Fatalf("upsert_threat status/history not recorded: err=%v out=%s", err, res.Flatten())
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
	ctx := context.Background()
	exp := map[string]any{
		"expected_outcome": "observable surface change", "value_estimate_usd": 1000,
		"uncertainty_rationale": "test", "falsifiers": []string{"control holds"},
		"competing_hypothesis_ids": []any{},
	}
	rawBatch, _ := json.Marshal(map[string]any{
		"role": "surface-mapper",
		"intents": []map[string]any{
			{"summary": "Map the login surface batch A", "vuln_class": "ssrf", "experiment": exp},
			{"summary": "Audit the login code batch B", "vuln_class": "ssrf", "role": "code-auditor", "experiment": exp},
		},
	})
	res, err := ts.addIntent().Call(ctx, rawBatch, nil)
	if err != nil || res.IsError {
		t.Fatalf("batch add_intent: %v %s", err, res.Flatten())
	}
	var batchOut struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &batchOut); err != nil || len(batchOut.IDs) != 2 || batchOut.IDs[0] == 0 || batchOut.IDs[1] == 0 {
		t.Fatalf("batch add_intent result: err=%v out=%s", err, res.Flatten())
	}
	n1, _ := ts.ts.GetNode(batchOut.IDs[0])
	n2, _ := ts.ts.GetNode(batchOut.IDs[1])
	if n1 == nil || intentRole(n1) != RoleSurfaceMapping {
		t.Fatalf("batch item 1 did not inherit top-level role: %+v", n1)
	}
	if n2 == nil || intentRole(n2) != RoleCodeAudit {
		t.Fatalf("batch item 2 explicit role not preserved: %+v", n2)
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

func TestReportFindingCaptureOffAutoDowngradeCanBeRefiledWithProof(t *testing.T) {
	ts, d, _ := discoveryToolSet(t)
	ctx := context.Background()
	ts.SetCaptureEnabled(func() bool { return false })
	body := func(extra string) json.RawMessage {
		return json.RawMessage(`{"vulnclass":"idor","name":"Capture-off order read","severity":"high","summary":"GET https://api.lab.local/api/orders/7 as account B returned account A order","description":"missing ownership check","impact":"account B reads account A order","remediation":"enforce ownership","conditions":"accounts A/B","controls":"owner baseline","observed":"order JSON returned","inference":"broken object authorization","unknowns":"other ids untested"` + extra + `}`)
	}
	res, err := ts.addFinding().Call(ctx, body(""), nil)
	if err != nil || res.IsError || !strings.HasPrefix(res.Flatten(), "finding recorded") {
		t.Fatalf("capture-off report: %v %s", err, res.Flatten())
	}
	var first db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &first); err != nil {
		t.Fatal(err)
	}
	var status, actor string
	if err := d.QueryRow(`SELECT status, COALESCE(triage_actor,'') FROM findings WHERE id=$1`, first.FindingID).Scan(&status, &actor); err != nil {
		t.Fatal(err)
	}
	if status != db.FindingNeedsEvidence || actor != "" {
		t.Fatalf("capture-off finding status=%q triage_actor=%q, want auto-downgraded needs_evidence", status, actor)
	}

	// Capture is now on and the re-report attaches captured proof: the auto
	// downgrade must not be treated as a reviewer dismissal.
	ts.SetCaptureEnabled(func() bool { return true })
	res, err = ts.addFinding().Call(ctx, body(`,"traffic_refs":[{"traffic_id":"browser-abc123","role":"proof","note":"captured replay"}]`), nil)
	if err != nil || res.IsError || !strings.HasPrefix(res.Flatten(), "finding recorded") {
		t.Fatalf("proof re-report after capture-off auto-downgrade: %v %s", err, res.Flatten())
	}
	var second db.RecordedFinding
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &second); err != nil {
		t.Fatal(err)
	}
	if second.FindingID <= 0 || second.FindingID == first.FindingID {
		t.Fatalf("proof re-report did not create a fresh finding: first=%d second=%+v", first.FindingID, second)
	}

	// A reviewer-set needs_evidence state still gates a re-report until
	// new_information answers the review.
	if _, err := d.Exec(`UPDATE findings SET status='needs_evidence', triage_actor='triager', acceptance_reason='reviewer wants a fresh replay' WHERE id=$1`, second.FindingID); err != nil {
		t.Fatal(err)
	}
	res, err = ts.addFinding().Call(ctx, body(`,"traffic_refs":[{"traffic_id":"browser-abc123","role":"proof","note":"captured replay"}]`), nil)
	if err != nil || res.IsError {
		t.Fatalf("reviewer-gated re-report call: %v %s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"previously_dismissed":true`) || !strings.Contains(res.Flatten(), "reviewer wants a fresh replay") {
		t.Fatalf("reviewer-set needs_evidence must still gate re-report, got: %s", res.Flatten())
	}
}

func TestReviewerFeedbackSessionIdentityAndSeenFilteringBeforeLimit(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := transcript.WithSessionID(context.Background(), "session-test-123")
	f1, err := d.AddFinding(taskID, 0, "idor", "Older feedback", "high", "summary 1", "evidence 1", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := d.AddFinding(taskID, 0, "idor", "Newer feedback", "high", "summary 2", "evidence 2", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='confirmed', triage_actor='triager', triage_at=now() - interval '2 minutes' WHERE id=$1`, f1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status='confirmed', triage_actor='triager', triage_at=now() - interval '1 minute' WHERE id=$1`, f2); err != nil {
		t.Fatal(err)
	}
	fb := ts.reviewerFeedbackTool()
	decode := func(res string) struct {
		Items []struct {
			FindingID int64 `json:"finding_id"`
		} `json:"items"`
		Delivered int    `json:"delivered"`
		Session   string `json:"session"`
	} {
		t.Helper()
		var out struct {
			Items []struct {
				FindingID int64 `json:"finding_id"`
			} `json:"items"`
			Delivered int    `json:"delivered"`
			Session   string `json:"session"`
		}
		if err := json.Unmarshal([]byte(res), &out); err != nil {
			t.Fatalf("decode reviewer_feedback: %v (%s)", err, res)
		}
		return out
	}
	res, err := fb.Call(ctx, json.RawMessage(`{"limit":1}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("reviewer_feedback first call: %v %s", err, res.Flatten())
	}
	out := decode(res.Flatten())
	if out.Session != "session-test-123" || out.Delivered != 1 || len(out.Items) != 1 || out.Items[0].FindingID != f2 {
		t.Fatalf("first feedback should use transcript session and deliver newest: %+v", out)
	}
	// The seen newest row must not starve the older unseen row behind LIMIT 1.
	res, err = fb.Call(ctx, json.RawMessage(`{"limit":1}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("reviewer_feedback second call: %v %s", err, res.Flatten())
	}
	out = decode(res.Flatten())
	if out.Delivered != 1 || len(out.Items) != 1 || out.Items[0].FindingID != f1 {
		t.Fatalf("second feedback should deliver older unseen row, not be starved by seen row: %+v", out)
	}
	res, err = fb.Call(ctx, json.RawMessage(`{"limit":1}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("reviewer_feedback third call: %v %s", err, res.Flatten())
	}
	out = decode(res.Flatten())
	if out.Delivered != 0 || len(out.Items) != 0 {
		t.Fatalf("third feedback should deliver nothing after both seen: %+v", out)
	}
}
