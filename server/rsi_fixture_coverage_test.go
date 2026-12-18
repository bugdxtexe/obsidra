package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// A fixture transcript that omits a candidate row must not be completed as a
// passing evaluation. Previously the omitted control row was silently counted
// as a true negative, yielding an "improved" verdict eligible for promotion.
func TestRSIFixtureTranscriptCoverageFailureBlocksPromotion(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	prefix := fmt.Sprintf("rsifixturecov%d", time.Now().UnixNano())
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	target := "tool-guidance:" + prefix
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)

	suiteRoot := t.TempDir()
	suiteDir := filepath.Join(suiteRoot, "rsi-missing-row")
	if err := os.MkdirAll(filepath.Join(suiteDir, "fixtures"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"suite_key":"rsi-missing-row","suite_version":"1.0","fixture_version":"fx1","evaluator":"fixture-runner/1","thresholds":{"min_samples":1},"cases":[{"case_id":"pos","kind":"positive","input":"x","expected":"finding","ground_truth":{"bug_id":"b1"},"falsifier":"x"},{"case_id":"control","kind":"control","input":"x","expected":"no_finding","ground_truth":{},"falsifier":"x"}],"seeded_bugs":[{"id":"b1","vuln_class":"idor"}]}`
	if err := os.WriteFile(filepath.Join(suiteDir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	// baseline covers both cases and misses the positive; candidate finds the
	// positive but omits the control row entirely.
	transcript := []string{
		`{"case_id":"pos","role":"baseline","output":{"finding":false,"verified":false,"evidence":"synthetic"}}`,
		`{"case_id":"control","role":"baseline","output":{"finding":false,"verified":false,"evidence":"synthetic"}}`,
		`{"case_id":"pos","role":"candidate","output":{"finding":true,"verified":true,"evidence":"synthetic"}}`,
	}
	if err := os.WriteFile(filepath.Join(suiteDir, "fixtures", "fixture-transcript.jsonl"), []byte(strings.Join(transcript, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OBSIDRA_RSI_FIXTURE_SUITE_ROOT", suiteRoot)

	req := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/evaluations",
		strings.NewReader(`{"suite_key":"rsi-missing-row","async":false}`))
	req.SetPathValue("id", fmt.Sprint(cid))
	rec := httptest.NewRecorder()
	s.rsiEvaluationCreate(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("missing-row fixture evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Evaluation db.ShadowEvaluation `json:"evaluation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode missing-row evaluation: %v body=%s", err, rec.Body.String())
	}
	if out.Evaluation.Status != db.ShadowEvalIncomplete || out.Evaluation.Verdict != "" || !strings.Contains(out.Evaluation.Error, "missing") {
		t.Fatalf("missing-row evaluation = status=%q verdict=%q error=%q; want incomplete with missing-row error", out.Evaluation.Status, out.Evaluation.Verdict, out.Evaluation.Error)
	}
	// An incomplete fixture evaluation must never authorize promotion.
	treq := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition",
		strings.NewReader(`{"to":"promoted","decided_by":"operator","evaluation_id":`+fmt.Sprint(out.Evaluation.ID)+`}`))
	treq.SetPathValue("id", fmt.Sprint(cid))
	trec := httptest.NewRecorder()
	s.rsiCandidateTransition(trec, treq)
	if trec.Code != http.StatusBadRequest || !strings.Contains(trec.Body.String(), "completed shadow evaluation") {
		t.Fatalf("promote missing-row evaluation = %d body=%s", trec.Code, trec.Body.String())
	}
	cand, err := pg.GetStrategyCandidate(context.Background(), cid)
	if err != nil || cand.Status != db.CandidateStatusShadow {
		t.Fatalf("candidate after refused promotion = %+v err=%v", cand, err)
	}
}
