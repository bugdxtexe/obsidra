package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

type controlTestStore struct {
	controls  []db.WorkingControl
	refs      map[string]bool
	saved     int
	lastScope db.WorkingControlVerifyScope
	sawScope  bool
}

func (s *controlTestStore) AdmitTargetLearning(_ context.Context, l db.TargetLearning) (db.TargetLearning, error) {
	return l, nil
}

func (s *controlTestStore) ListActiveTargetLearnings(_ context.Context, _ int64, _, _ string, _ int) ([]db.TargetLearning, error) {
	return nil, nil
}

func (s *controlTestStore) UpsertWorkingControl(_ context.Context, c db.WorkingControl) (db.WorkingControl, error) {
	if err := db.ValidateWorkingControl(c); err != nil {
		return db.WorkingControl{}, err
	}
	c.ID = int64(len(s.controls) + 1)
	c.Status = "active"
	s.saved++
	s.controls = append(s.controls, c)
	return c, nil
}

func (s *controlTestStore) ListActiveWorkingControls(_ context.Context, host, _ string, _ int) ([]db.WorkingControl, error) {
	var out []db.WorkingControl
	for _, c := range s.controls {
		if host == "" || strings.EqualFold(c.Host, host) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *controlTestStore) VerifyWorkingControlRef(ctx context.Context, ref string) (bool, error) {
	scope, ok := db.WorkingControlVerifyScopeFromContext(ctx)
	if !ok || scope.TaskID <= 0 {
		return false, nil
	}
	s.lastScope, s.sawScope = scope, true
	return s.refs[ref], nil
}

func TestCaptureControlRequiresRecordedRefsAndKeepsRecipeSecretFree(t *testing.T) {
	store := &controlTestStore{refs: map[string]bool{
		"activity:772062": true,
		"activity:772063": true,
		"finding:270":     true,
	}}
	ts := NewToolSet(&db.ExplorationStore{}, "worker")
	ts.SetTaskID(74)
	ts.SetTargetLearningStore(store, func(_ context.Context, id string) bool {
		return id == "ex-work" || id == "ex-ctrl" || id == "ex-other" || id == "ex-badpath"
	})
	ts.SetTrafficURLResolver(func(id string) (string, bool) {
		switch id {
		case "ex-work", "ex-ctrl":
			return "https://partner.example.test/api/partner/v1/export", true
		case "ex-other":
			return "https://other.example.test/api/partner/v1/export", true
		case "ex-badpath":
			return "https://partner.example.test/api/v2/other", true
		}
		return "", false
	})
	tool := ts.captureControlTool()

	valid := `{"host":"partner.example.test","name":"mark_review_payout","line":"POST /api/partner/v1/export with action=mark_review requires payout; valid payout returns receipt, wrong/missing payout returns 422 invalid_choice.","action":"mark_review","method":"POST","path_prefix":"/api/partner/v1/export","required_fields":["format","ref","action","payout"],"expected_status":200,"response_marker":"receipt","contradict_status_codes":[401,403,404,500],"evidence_ref":"activity:772062","control_ref":"activity:772063","finding_id":270}`
	res, err := tool.Call(context.Background(), json.RawMessage(valid), nil)
	if err != nil || res.IsError {
		t.Fatalf("valid capture rejected: err=%v result=%+v", err, res)
	}
	if store.saved != 1 || len(store.controls) != 1 {
		t.Fatalf("capture not persisted: saved=%d", store.saved)
	}
	c := store.controls[0]
	if c.RunTaskID != 74 || c.EvidenceRef != "activity:772062" || c.ControlRef != "activity:772063" || c.FindingID != 270 ||
		c.Recipe.RequiredFields[3] != "payout" || c.Recipe.ContradictStatusCodes[0] != 401 {
		t.Fatalf("captured control = %+v", c)
	}
	if !store.sawScope || store.lastScope.TaskID != 74 || store.lastScope.Host != "partner.example.test" ||
		store.lastScope.Recipe.Method != "POST" || store.lastScope.Recipe.PathPrefix != "/api/partner/v1/export" {
		t.Fatalf("capture did not pass task/host/recipe scope to evidence verification: saw=%v scope=%+v", store.sawScope, store.lastScope)
	}

	// Fabricated evidence or control pointer is refused before the store.
	for _, raw := range []string{
		strings.Replace(valid, `"activity:772062"`, `"activity:999999"`, 1),
		strings.Replace(valid, `"activity:772063"`, `"finding:999999"`, 1),
		strings.Replace(valid, `"activity:772062"`, `"opinion:1"`, 1),
		strings.Replace(valid, `"evidence_ref":"activity:772062","control_ref":"activity:772063"`, `"evidence_ref":"activity:772062","control_ref":"activity:772062"`, 1),
		strings.Replace(valid, `"mark_review_payout"`, `"BAD NAME"`, 1),
		strings.Replace(valid, `POST /api/partner/v1/export`, `POST /api/partner/v1/export BBCTF{00000000000000000000000000000000}`, 1),
	} {
		res, err := tool.Call(context.Background(), json.RawMessage(raw), nil)
		if err != nil {
			t.Fatalf("unexpected call error: %v", err)
		}
		if !res.IsError {
			t.Fatalf("invalid capture accepted: %s", raw)
		}
	}
	if store.saved != 1 {
		t.Fatalf("store mutated by rejected captures: saved=%d", store.saved)
	}

	// Exchange refs still resolve through the traffic verifier.
	exchangeInput := strings.Replace(strings.Replace(valid, `activity:772062`, `exchange:ex-work`, 1), `activity:772063`, `exchange:ex-ctrl`, 1)
	if res, err := tool.Call(context.Background(), json.RawMessage(exchangeInput), nil); err != nil || res.IsError {
		t.Fatalf("exchange-ref capture rejected: err=%v result=%+v", err, res)
	}
	badExchange := strings.Replace(exchangeInput, `exchange:ex-ctrl`, `exchange:ex-missing`, 1)
	if res, _ := tool.Call(context.Background(), json.RawMessage(badExchange), nil); !res.IsError {
		t.Fatalf("unverified exchange control accepted")
	}
	// Exchange refs must match the control host/path (and have a resolvable URL).
	otherHost := strings.Replace(exchangeInput, `exchange:ex-ctrl`, `exchange:ex-other`, 1)
	if res, _ := tool.Call(context.Background(), json.RawMessage(otherHost), nil); !res.IsError || !strings.Contains(res.Flatten(), "does not match control host") {
		t.Fatalf("exchange on a different host accepted: %s", res.Flatten())
	}
	badPath := strings.Replace(exchangeInput, `exchange:ex-ctrl`, `exchange:ex-badpath`, 1)
	if res, _ := tool.Call(context.Background(), json.RawMessage(badPath), nil); !res.IsError || !strings.Contains(res.Flatten(), "host/path_prefix") {
		t.Fatalf("exchange on a different path accepted: %s", res.Flatten())
	}
	noResolver := NewToolSet(&db.ExplorationStore{}, "worker")
	noResolver.SetTaskID(74)
	noResolver.SetTargetLearningStore(store, func(_ context.Context, id string) bool { return id == "ex-work" || id == "ex-ctrl" })
	noResolver.SetTrafficURLResolver(nil)
	if res, _ := noResolver.captureControlTool().Call(context.Background(), json.RawMessage(exchangeInput), nil); !res.IsError || !strings.Contains(res.Flatten(), "URL resolver") {
		t.Fatalf("exchange ref accepted without URL resolution: %s", res.Flatten())
	}
}

func TestRecallControlsReturnsActiveHostControls(t *testing.T) {
	store := &controlTestStore{controls: []db.WorkingControl{{
		ID: 1, Host: "partner.example.test", Name: "mark_review_payout",
		Line: "POST /api/partner/v1/export with action=mark_review requires payout", RunTaskID: 74,
		EvidenceRef: "activity:772062", ControlRef: "activity:772063",
	}}}
	ts := NewToolSet(&db.ExplorationStore{}, "worker")
	ts.SetTargetLearningStore(store, nil)
	tool := ts.recallControlsTool()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"host":"partner.example.test","limit":5}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("recall failed: err=%v result=%+v", err, res)
	}
	out := res.Content[0].Text
	if !strings.Contains(out, "mark_review_payout") || !strings.Contains(out, `"count":1`) || !strings.Contains(out, "activity:772062") {
		t.Fatalf("recall payload missing control: %s", out)
	}
	res, _ = tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if !res.IsError {
		t.Fatalf("recall without host/root accepted")
	}
	// Wildcard/metacharacter host and root inputs are rejected before any query.
	for _, raw := range []string{
		`{"host":"%"}`,
		`{"host":"_","root_domain":"example.test"}`,
		`{"host":"%.example.test"}`,
		`{"root_domain":"a_b.example.test"}`,
		`{"host":"http://example.test"}`,
	} {
		res, _ = tool.Call(context.Background(), json.RawMessage(raw), nil)
		if !res.IsError {
			t.Fatalf("invalid recall input accepted: %s", raw)
		}
	}
	// When task context exists the tool refuses rather than returning unscoped controls.
	ts.SetTaskID(74)
	res, _ = tool.Call(context.Background(), json.RawMessage(`{"host":"partner.example.test"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "task scope is unavailable") {
		t.Fatalf("recall without task asset scope accepted: %s", res.Flatten())
	}
}

// TestRecallControlsScopedToTaskHosts uses the shared PG fixture to prove the
// recall tool refuses out-of-scope hosts/roots while returning in-scope controls.
func TestRecallControlsScopedToTaskHosts(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	ctx := context.Background()
	ts.SetTargetLearningStore(d, func(_ context.Context, id string) bool { return false })
	if _, err := d.Assets().AddAgentScope(taskID, "root_domain", "example.test", "recall scope test", "manual"); err != nil {
		t.Fatalf("add scope: %v", err)
	}
	suffix := fmt.Sprintf("wc%d", time.Now().UnixNano())
	inScopeHost := "app-" + suffix + ".example.test"
	outHost := "evil-" + suffix + ".test"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM working_controls WHERE host IN ($1,$2)`, inScopeHost, outHost)
	})
	for _, host := range []string{inScopeHost, outHost} {
		_, err := d.UpsertWorkingControl(ctx, db.WorkingControl{
			Host: host, Name: "recall_scope_" + suffix,
			Line: "POST /api/x with marker yields receipt", RunTaskID: taskID,
			EvidenceRef: "activity:1", ControlRef: "activity:2",
			Recipe: db.WorkingControlRecipe{Action: "marker", Method: "POST", PathPrefix: "/api/x", ExpectedStatus: 200, ContradictStatusCodes: []int{404}},
		})
		if err != nil {
			t.Fatalf("upsert control on %s: %v", host, err)
		}
	}
	tool := ts.recallControlsTool()
	res, err := tool.Call(ctx, json.RawMessage(`{"host":"`+inScopeHost+`"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("in-scope recall failed: err=%v res=%s", err, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), inScopeHost) || strings.Contains(res.Flatten(), outHost) {
		t.Fatalf("in-scope recall returned wrong rows: %s", res.Flatten())
	}
	res, _ = tool.Call(ctx, json.RawMessage(`{"host":"`+outHost+`"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "outside this task's scope") {
		t.Fatalf("out-of-scope host recall accepted: %s", res.Flatten())
	}
	res, _ = tool.Call(ctx, json.RawMessage(`{"root_domain":"`+outHost+`"}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "outside this task's scope") {
		t.Fatalf("out-of-scope root recall accepted: %s", res.Flatten())
	}
	res, _ = tool.Call(ctx, json.RawMessage(`{"host":"%"}`), nil)
	if !res.IsError {
		t.Fatalf("wildcard host accepted under task scope: %s", res.Flatten())
	}
}
