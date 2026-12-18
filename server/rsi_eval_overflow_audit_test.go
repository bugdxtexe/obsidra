package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// An imported report whose derived metric delta overflows to +Inf must not be
// persisted as a completed/improved evaluation with silently empty metrics,
// nor may that empty evaluation justify promotion.
func TestAuditEvalImportOverflowFailsClosed(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("auditovf%d", time.Now().UnixNano())
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	target := "tool-guidance:" + prefix
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)
	cand, err := pg.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := db.StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}
	report := fmt.Sprintf(`{"suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","evaluator":"bench-report-import/1","subject_kind":"candidate","subject_version":"v1","subject_sha256":%q,"verdict":"improved","metrics":{"vulnerability_recall":1e308,"baseline_vulnerability_recall":-1e308,"samples":{"cases":6},"regressions":[]}}`, digest)
	if err := os.WriteFile(filepath.Join(root, "overflow.json"), []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	body := `{"evaluator":"bench-report-import/1","report_ref":"overflow.json","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","async":false}`
	rec := rsiMemoryCall(s.rsiEvaluationCreate, http.MethodPost,
		"/api/rsi/candidates/"+fmt.Sprint(cid)+"/evaluations", body, map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("import evaluation status = %d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Evaluation db.ShadowEvaluation `json:"evaluation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	ev := out.Evaluation
	t.Logf("overflow import: id=%d status=%q verdict=%q metrics=%s error=%q", ev.ID, ev.Status, ev.Verdict, string(ev.Metrics), ev.Error)
	if ev.Status == db.ShadowEvalCompleted {
		t.Fatalf("overflowed import completed with verdict=%q metrics=%s; want incomplete/error", ev.Verdict, ev.Metrics)
	}
	if ev.Status == db.ShadowEvalCompleted && strings.TrimSpace(string(ev.Metrics)) == "{}" {
		t.Fatalf("completed overflowed import silently discarded metrics and persisted {}")
	}
	if ev.Status == db.ShadowEvalCompleted && ev.Verdict == db.BenchmarkVerdictImproved {
		t.Fatal("overflowed import recorded improved")
	}
	// If the result was recorded incomplete, promotion must be refused.
	if ev.ID > 0 {
		tbody := `{"to":"promoted","decided_by":"operator","note":"overflow report","evaluation_id":` + fmt.Sprint(ev.ID) + `}`
		trec := rsiMemoryCall(s.rsiCandidateTransition, http.MethodPost,
			"/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition", tbody, map[string]string{"id": fmt.Sprint(cid)})
		if trec.Code == http.StatusOK {
			t.Fatalf("overflowed imported report promoted candidate: status=%d body=%s", trec.Code, trec.Body.String())
		}
	}
}
