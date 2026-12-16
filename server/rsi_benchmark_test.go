package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

func TestRSIBenchmarkHandlersValidateBeforeDB(t *testing.T) {
	s := &Server{}
	post := func(fn func(http.ResponseWriter, *http.Request), path, body string, pathVals map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		for k, v := range pathVals {
			req.SetPathValue(k, v)
		}
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}
	get := func(fn func(http.ResponseWriter, *http.Request), path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		fn(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec
	}

	createBad := []string{
		``,
		`{`,
		`{"target":"planner-prompt"}`,
		`{"run_key":"bad","target":"planner-prompt"}`,
	}
	for i, body := range createBad {
		if rec := post(s.rsiBenchmarkCreate, "/api/rsi/benchmarks", body, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("create bad #%d status = %d body=%s, want 400", i, rec.Code, rec.Body.String())
		}
	}
	// Malformed list/get/withdraw/evidence inputs must be rejected before DB.
	if rec := get(s.rsiBenchmarkList, "/api/rsi/benchmarks?candidate_id=abc"); rec.Code != http.StatusBadRequest {
		t.Fatalf("list bad candidate_id = %d", rec.Code)
	}
	if rec := get(s.rsiBenchmarkList, "/api/rsi/benchmarks?before_id=abc"); rec.Code != http.StatusBadRequest {
		t.Fatalf("list bad before_id = %d", rec.Code)
	}
	if rec := get(s.rsiBenchmarkList, "/api/rsi/benchmarks?limit=abc"); rec.Code != http.StatusBadRequest {
		t.Fatalf("list bad limit = %d", rec.Code)
	}
	if rec := get(s.rsiBenchmarkList, "/api/rsi/benchmarks?candidate_id=0"); rec.Code != http.StatusBadRequest {
		t.Fatalf("list zero candidate_id = %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/rsi/benchmarks/bad-key", nil)
	req.SetPathValue("run_key", "bad key")
	rec := httptest.NewRecorder()
	s.rsiBenchmarkGet(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("get invalid run_key = %d", rec.Code)
	}
	if rec := post(s.rsiBenchmarkWithdraw, "/api/rsi/benchmarks/bench:ok/withdraw", `{}`, map[string]string{"run_key": "bench:ok"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("withdraw missing reason = %d", rec.Code)
	}
	if rec := post(s.rsiBenchmarkWithdraw, "/api/rsi/benchmarks/bad%20key/withdraw", `{"reason":"x"}`, map[string]string{"run_key": "bad key"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("withdraw invalid key = %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/rsi/candidates/abc/evidence", nil)
	req.SetPathValue("id", "abc")
	rec = httptest.NewRecorder()
	s.rsiCandidateEvidence(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("evidence invalid id = %d", rec.Code)
	}

	// Valid-shaped requests on a DB-less server return 503.
	validBody := `{"run_key":"bench:no-db","target":"planner-prompt","subject_kind":"other","subject_version":"v1","subject_sha256":"` + strings.Repeat("a", 64) + `","evaluator":"fixture-runner/1","suite_key":"rsi-fixture-suite","suite_version":"1","fixture_version":"fx1","metrics":{"samples":{"cases":1}},"result_summary":"x","verdict":"improved","status":"completed","artifact_ref":"report.json","artifact_sha256":"` + strings.Repeat("b", 64) + `"}`
	if rec := post(s.rsiBenchmarkCreate, "/api/rsi/benchmarks", validBody, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("create without DB = %d body=%s, want 503", rec.Code, rec.Body.String())
	}
	if rec := get(s.rsiBenchmarkList, "/api/rsi/benchmarks"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("list without DB = %d, want 503", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/rsi/benchmarks/bench:no-db", nil)
	req.SetPathValue("run_key", "bench:no-db")
	rec = httptest.NewRecorder()
	s.rsiBenchmarkGet(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("get without DB = %d, want 503", rec.Code)
	}
	if rec := post(s.rsiBenchmarkWithdraw, "/api/rsi/benchmarks/bench:no-db/withdraw", `{"reason":"x"}`, map[string]string{"run_key": "bench:no-db"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("withdraw without DB = %d, want 503", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/rsi/candidates/7/evidence", nil)
	req.SetPathValue("id", "7")
	rec = httptest.NewRecorder()
	s.rsiCandidateEvidence(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("evidence without DB = %d, want 503", rec.Code)
	}
}

func TestRSIBenchmarkHandlersWithDB(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("rsihttp%d", time.Now().UnixNano())
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	cleanup := func() {
		_, _ = pg.Exec(`DELETE FROM rsi_candidate_evidence_snapshots WHERE candidate_id IN (SELECT id FROM rsi_strategy_candidates WHERE title LIKE $1)`, prefix+"%")
		_, _ = pg.Exec(`DELETE FROM rsi_benchmark_runs WHERE run_key LIKE $1`, "bench:"+prefix+"%")
		_, _ = pg.Exec(`DELETE FROM rsi_strategy_candidates WHERE title LIKE $1`, prefix+"%")
	}
	t.Cleanup(cleanup)
	cleanup()

	writeArtifact := func(name, content string) (string, string) {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(content))
		return name, hex.EncodeToString(sum[:])
	}
	call := func(fn func(http.ResponseWriter, *http.Request), method, path, body string, pathVals map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		for k, v := range pathVals {
			req.SetPathValue(k, v)
		}
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}
	decode := func(rec *httptest.ResponseRecorder, out any) {
		t.Helper()
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("decode response %s: %v", rec.Body.String(), err)
		}
	}

	cid, _, err := pg.InsertStrategyCandidate(ctx, db.StrategyCandidate{
		Title: prefix + "-candidate", Target: "planner-prompt", Hypothesis: "http benchmark fixture",
		Patch: json.RawMessage(`{"summary":"http fixture patch"}`), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	cand, err := pg.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := db.StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}
	ref, sha := writeArtifact("reports/http-run.json", `{"fixture":"http"}`)
	runKey := "bench:" + prefix + ":1"
	mkBody := func(key, verdict, status, ref, sha string) string {
		b, _ := json.Marshal(map[string]any{
			"run_key": key, "target": "planner-prompt", "subject_kind": "candidate", "candidate_id": cid,
			"subject_version": "v1", "subject_sha256": digest, "evaluator": "fixture-runner/1",
			"suite_key": "rsi-fixture-suite", "suite_version": "2026-12-16.1", "fixture_version": "fixture-2026-12-16.1",
			"baseline_version": "builtin", "metrics": map[string]any{"vulnerability_recall": 0.75, "samples": map[string]any{"cases": 6}},
			"result_summary": "fixture summary", "verdict": verdict, "status": status,
			"artifact_ref": ref, "artifact_sha256": sha,
		})
		return string(b)
	}

	// Record through the handler.
	rec := call(s.rsiBenchmarkCreate, http.MethodPost, "/api/rsi/benchmarks", mkBody(runKey, "improved", "completed", ref, sha), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create run = %d body=%s, want 201", rec.Code, rec.Body.String())
	}
	var created struct {
		Run db.BenchmarkRun `json:"run"`
	}
	decode(rec, &created)
	if created.Run.ID == 0 || created.Run.RunKey != runKey || created.Run.CreatedBy != "obsidra" {
		t.Fatalf("created run = %+v", created.Run)
	}
	// Duplicate run key -> 409.
	if rec := call(s.rsiBenchmarkCreate, http.MethodPost, "/api/rsi/benchmarks", mkBody(runKey, "improved", "completed", ref, sha), nil); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate create = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	// Audit actor recorded as the authenticated operator.
	auditRows, _, err := pg.ListRSIAudit(ctx, db.RSIAuditFilter{ObjectKind: "benchmark_run", ObjectID: runKey})
	if err != nil || len(auditRows) != 1 || auditRows[0].Actor != "obsidra" || auditRows[0].Action != "benchmark.record" {
		t.Fatalf("audit rows = %+v err=%v", auditRows, err)
	}

	// List + get.
	rec = call(s.rsiBenchmarkList, http.MethodGet, "/api/rsi/benchmarks?candidate_id="+fmt.Sprint(cid), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d body=%s", rec.Code, rec.Body.String())
	}
	var listed struct {
		Runs    []db.BenchmarkRun `json:"runs"`
		HasMore bool              `json:"has_more"`
	}
	decode(rec, &listed)
	if len(listed.Runs) != 1 || listed.Runs[0].RunKey != runKey || listed.HasMore {
		t.Fatalf("listed runs = %+v", listed)
	}
	rec = call(s.rsiBenchmarkGet, http.MethodGet, "/api/rsi/benchmarks/"+runKey, "", map[string]string{"run_key": runKey})
	if rec.Code != http.StatusOK {
		t.Fatalf("get = %d body=%s", rec.Code, rec.Body.String())
	}

	// Candidate list exposes additive benchmark_evidence (unverified before refs set).
	var candList struct {
		Candidates []db.StrategyCandidate `json:"candidates"`
	}
	rec = call(s.rsiCandidateList, http.MethodGet, "/api/rsi/candidates?limit=200", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("candidate list = %d", rec.Code)
	}
	decode(rec, &candList)
	var found *db.StrategyCandidate
	for i := range candList.Candidates {
		if candList.Candidates[i].ID == cid {
			found = &candList.Candidates[i]
			break
		}
	}
	if found == nil || found.BenchmarkEvidence == nil || found.BenchmarkEvidence.Verified || len(found.BenchmarkEvidence.Refs) != 0 {
		t.Fatalf("candidate list benchmark_evidence = %+v", found)
	}

	// Set refs + transition through existing handler.
	if err := pg.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["`+runKey+`"]`), "fixture run"); err != nil {
		t.Fatal(err)
	}
	if err := pg.TransitionStrategyCandidate(ctx, cid, db.CandidateStatusBenchmarked, "operator", "selected"); err != nil {
		t.Fatal(err)
	}
	rec = call(s.rsiCandidateTransition, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/transition", `{"to":"shadow","decided_by":"operator","note":"verified"}`, map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusOK {
		t.Fatalf("transition shadow = %d body=%s", rec.Code, rec.Body.String())
	}
	var trans struct {
		Status           string                        `json:"status"`
		EvidenceSnapshot *db.CandidateEvidenceSnapshot `json:"evidence_snapshot"`
	}
	decode(rec, &trans)
	if trans.Status != "shadow" || trans.EvidenceSnapshot == nil || trans.EvidenceSnapshot.Transition != "shadow" || len(trans.EvidenceSnapshot.RefsDigest) != 64 {
		t.Fatalf("transition response = %+v", trans)
	}

	// Evidence endpoint returns verified refs + frozen snapshot.
	rec = call(s.rsiCandidateEvidence, http.MethodGet, "/api/rsi/candidates/"+fmt.Sprint(cid)+"/evidence", "", map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusOK {
		t.Fatalf("evidence endpoint = %d body=%s", rec.Code, rec.Body.String())
	}
	var ev struct {
		CandidateID       int64                          `json:"candidate_id"`
		BenchmarkEvidence *db.BenchmarkEvidence          `json:"benchmark_evidence"`
		Snapshots         []db.CandidateEvidenceSnapshot `json:"snapshots"`
	}
	decode(rec, &ev)
	if ev.CandidateID != cid || ev.BenchmarkEvidence == nil || !ev.BenchmarkEvidence.Verified || len(ev.Snapshots) != 1 {
		t.Fatalf("evidence response = %+v", ev)
	}

	// Referenced run cannot be withdrawn via handler (409).
	if rec := call(s.rsiBenchmarkWithdraw, http.MethodPost, "/api/rsi/benchmarks/"+runKey+"/withdraw", `{"reason":"try"}`, map[string]string{"run_key": runKey}); rec.Code != http.StatusConflict {
		t.Fatalf("withdraw referenced = %d body=%s, want 409", rec.Code, rec.Body.String())
	}

	// Unreferenced run can be withdrawn (200), second withdrawal conflicts (409).
	ref2, sha2 := writeArtifact("reports/http-run2.json", `{"fixture":"http2"}`)
	runKey2 := "bench:" + prefix + ":2"
	if rec := call(s.rsiBenchmarkCreate, http.MethodPost, "/api/rsi/benchmarks", mkBody(runKey2, "improved", "completed", ref2, sha2), nil); rec.Code != http.StatusCreated {
		t.Fatalf("create run2 = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = call(s.rsiBenchmarkWithdraw, http.MethodPost, "/api/rsi/benchmarks/"+runKey2+"/withdraw", `{"reason":"unreferenced test run"}`, map[string]string{"run_key": runKey2})
	if rec.Code != http.StatusOK {
		t.Fatalf("withdraw unreferenced = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(s.rsiBenchmarkWithdraw, http.MethodPost, "/api/rsi/benchmarks/"+runKey2+"/withdraw", `{"reason":"again"}`, map[string]string{"run_key": runKey2}); rec.Code != http.StatusConflict {
		t.Fatalf("second withdraw = %d body=%s, want 409", rec.Code, rec.Body.String())
	}

	// Legacy refs on a fresh candidate are flagged and refused at transition (400).
	cid2, _, err := pg.InsertStrategyCandidate(ctx, db.StrategyCandidate{Title: prefix + "-legacy", Target: "planner-prompt", Hypothesis: "legacy refs", CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetStrategyCandidateBenchmark(ctx, cid2, json.RawMessage(`[{"evaluator":"blackboxarena","score":0.42}]`), "legacy"); err != nil {
		t.Fatal(err)
	}
	if err := pg.TransitionStrategyCandidate(ctx, cid2, db.CandidateStatusBenchmarked, "operator", "selected"); err != nil {
		t.Fatal(err)
	}
	rec = call(s.rsiCandidateTransition, http.MethodPost, "/api/rsi/candidates/"+fmt.Sprint(cid2)+"/transition", `{"to":"shadow","decided_by":"operator"}`, map[string]string{"id": fmt.Sprint(cid2)})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "legacy") {
		t.Fatalf("legacy transition = %d body=%s, want 400 mentioning legacy", rec.Code, rec.Body.String())
	}
}
