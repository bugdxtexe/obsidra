package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

type controlTestStore struct {
	controls []db.WorkingControl
	refs     map[string]bool
	saved    int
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

func (s *controlTestStore) VerifyWorkingControlRef(_ context.Context, ref string) (bool, error) {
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
	ts.SetTargetLearningStore(store, func(_ context.Context, id string) bool { return id == "ex-work" || id == "ex-ctrl" })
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
}
