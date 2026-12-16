package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra/db"
)

// RSI benchmark evidence HTTP surface (US1).
//
// Operator endpoints for recording immutable benchmark runs, resolving
// candidate benchmark references, inspecting frozen evidence snapshots, and
// withdrawing unreferenced runs. All mutations are operator-authorized (the
// route is behind the standard /api auth middleware) and write an
// rsi_audit_log row in the same transaction. No endpoint fetches remote URLs.

const (
	rsiBenchmarkCreateMaxBytes   = 256 << 10
	rsiBenchmarkWithdrawMaxBytes = 8 << 10
	rsiBenchmarkListDefaultLimit = 50
	rsiBenchmarkListMaxLimit     = 200
	rsiBenchmarkReasonMax        = 2000
)

// rsiOperatorPrincipal is the single authenticated operator identity used by
// Obsidra's auth layer; audit rows name this actor rather than trusting a
// caller-supplied created_by field.
const rsiOperatorPrincipal = "obsidra"

func rsiOperatorActor() string { return rsiOperatorPrincipal }

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func parseBenchmarkRunRequest(r *http.Request) (db.BenchmarkRunInput, error) {
	var in db.BenchmarkRunInput
	raw, err := readRSIBody(r, rsiBenchmarkCreateMaxBytes)
	if err != nil {
		return in, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return in, fmt.Errorf("request body is required")
	}
	var req struct {
		RunKey          string          `json:"run_key"`
		Target          string          `json:"target"`
		SubjectKind     string          `json:"subject_kind"`
		CandidateID     *int64          `json:"candidate_id"`
		SubjectVersion  string          `json:"subject_version"`
		SubjectSHA256   string          `json:"subject_sha256"`
		Evaluator       string          `json:"evaluator"`
		SuiteKey        string          `json:"suite_key"`
		SuiteVersion    string          `json:"suite_version"`
		FixtureVersion  string          `json:"fixture_version"`
		BaselineVersion string          `json:"baseline_version"`
		Metrics         json.RawMessage `json:"metrics"`
		ResultSummary   string          `json:"result_summary"`
		Verdict         string          `json:"verdict"`
		Status          string          `json:"status"`
		ArtifactRef     string          `json:"artifact_ref"`
		ArtifactSHA256  string          `json:"artifact_sha256"`
		StartedAt       string          `json:"started_at"`
		CompletedAt     string          `json:"completed_at"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return in, fmt.Errorf("invalid JSON body")
	}
	in.RunKey = strings.TrimSpace(req.RunKey)
	in.Target = strings.TrimSpace(req.Target)
	in.SubjectKind = strings.ToLower(strings.TrimSpace(req.SubjectKind))
	in.CandidateID = req.CandidateID
	in.SubjectVersion = strings.TrimSpace(req.SubjectVersion)
	in.SubjectSHA256 = strings.ToLower(strings.TrimSpace(req.SubjectSHA256))
	in.Evaluator = strings.TrimSpace(req.Evaluator)
	in.SuiteKey = strings.TrimSpace(req.SuiteKey)
	in.SuiteVersion = strings.TrimSpace(req.SuiteVersion)
	in.FixtureVersion = strings.TrimSpace(req.FixtureVersion)
	in.BaselineVersion = strings.TrimSpace(req.BaselineVersion)
	in.Metrics = bytes.TrimSpace(req.Metrics)
	in.ResultSummary = strings.TrimSpace(req.ResultSummary)
	in.Verdict = strings.ToLower(strings.TrimSpace(req.Verdict))
	in.Status = strings.ToLower(strings.TrimSpace(req.Status))
	in.ArtifactRef = strings.TrimSpace(req.ArtifactRef)
	in.ArtifactSHA256 = strings.ToLower(strings.TrimSpace(req.ArtifactSHA256))
	in.CreatedBy = rsiOperatorActor()

	if req.StartedAt != "" {
		t, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.StartedAt))
		if perr != nil {
			return in, fmt.Errorf("started_at must be RFC3339")
		}
		in.StartedAt = &t
	}
	if req.CompletedAt != "" {
		t, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.CompletedAt))
		if perr != nil {
			return in, fmt.Errorf("completed_at must be RFC3339")
		}
		in.CompletedAt = &t
	}

	if in.RunKey == "" {
		return in, fmt.Errorf("run_key is required")
	}
	if !db.ValidBenchmarkRunKey(in.RunKey) {
		return in, fmt.Errorf("run_key must be 3..160 chars matching [A-Za-z0-9][A-Za-z0-9._:-]*")
	}
	if in.Target == "" {
		return in, fmt.Errorf("target is required")
	}
	if in.SubjectKind == "" {
		in.SubjectKind = db.BenchmarkSubjectCandidate
	}
	switch in.SubjectKind {
	case db.BenchmarkSubjectCandidate, db.BenchmarkSubjectBaseline, db.BenchmarkSubjectOther:
	default:
		return in, fmt.Errorf("subject_kind must be candidate, baseline or other")
	}
	if in.CandidateID != nil && *in.CandidateID <= 0 {
		return in, fmt.Errorf("candidate_id must be a positive integer")
	}
	if in.SubjectKind == db.BenchmarkSubjectCandidate && in.CandidateID == nil {
		return in, fmt.Errorf("candidate_id is required for subject_kind candidate")
	}
	if in.SubjectKind != db.BenchmarkSubjectCandidate && in.CandidateID != nil {
		return in, fmt.Errorf("candidate_id must be omitted for subject_kind %s", in.SubjectKind)
	}
	if in.Status == "" {
		in.Status = db.BenchmarkStatusCompleted
	}
	switch in.Status {
	case db.BenchmarkStatusCompleted, db.BenchmarkStatusFailed, db.BenchmarkStatusIncomplete:
	default:
		return in, fmt.Errorf("status must be completed, failed or incomplete")
	}
	switch in.Verdict {
	case "", db.BenchmarkVerdictImproved, db.BenchmarkVerdictRegressed, db.BenchmarkVerdictInconclusive, db.BenchmarkVerdictEquivalent, db.BenchmarkVerdictBlocked:
	default:
		return in, fmt.Errorf("verdict must be improved, regressed, inconclusive, equivalent or blocked")
	}
	if in.Status == db.BenchmarkStatusCompleted && in.Verdict == "" {
		return in, fmt.Errorf("completed benchmark runs require a verdict")
	}
	if !isHex64(in.SubjectSHA256) {
		return in, fmt.Errorf("subject_sha256 must be a 64-character lowercase hex digest")
	}
	if !isHex64(in.ArtifactSHA256) {
		return in, fmt.Errorf("artifact_sha256 must be a 64-character lowercase hex digest")
	}
	if len(in.Metrics) == 0 {
		in.Metrics = json.RawMessage(`{}`)
	}
	if len(in.Metrics) > 0 && (in.Metrics[0] != '{' || !json.Valid(in.Metrics)) {
		return in, fmt.Errorf("metrics must be a valid JSON object")
	}
	if in.ArtifactRef == "" {
		return in, fmt.Errorf("artifact_ref is required")
	}
	if in.ResultSummary == "" {
		return in, fmt.Errorf("result_summary is required")
	}
	if in.CompletedAt != nil && in.StartedAt != nil && in.CompletedAt.Before(*in.StartedAt) {
		return in, fmt.Errorf("completed_at must not be before started_at")
	}
	required := []struct{ name, value string }{
		{"subject_version", in.SubjectVersion},
		{"evaluator", in.Evaluator},
		{"suite_key", in.SuiteKey},
		{"suite_version", in.SuiteVersion},
		{"fixture_version", in.FixtureVersion},
	}
	for _, f := range required {
		if f.value == "" {
			return in, fmt.Errorf("%s is required", f.name)
		}
	}
	return in, nil
}

// POST /api/rsi/benchmarks
func (s *Server) rsiBenchmarkCreate(w http.ResponseWriter, r *http.Request) {
	in, err := parseBenchmarkRunRequest(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	run, err := pg.RecordBenchmarkRun(r.Context(), in)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrInvalidBenchmarkRun):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, db.ErrBenchmarkRunExists):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] record benchmark run failed: %v", err)
			writeErr(w, http.StatusInternalServerError, "record benchmark run failed")
		}
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"run": run})
}

// GET /api/rsi/benchmarks?candidate_id=&target=&suite_key=&limit=&before_id=
func (s *Server) rsiBenchmarkList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := db.BenchmarkRunFilter{
		Target:   strings.TrimSpace(q.Get("target")),
		SuiteKey: strings.TrimSpace(q.Get("suite_key")),
	}
	if raw := strings.TrimSpace(q.Get("candidate_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "candidate_id must be a positive integer")
			return
		}
		filter.CandidateID = &id
	}
	var beforeID int64
	if raw := strings.TrimSpace(q.Get("before_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "before_id must be a positive integer")
			return
		}
		beforeID = id
	}
	limit, err := parseRSILimit(q.Get("limit"), rsiBenchmarkListDefaultLimit, rsiBenchmarkListMaxLimit)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if utf8.RuneCountInString(filter.Target) > 200 {
		writeErr(w, http.StatusBadRequest, "target must be at most 200 characters")
		return
	}
	if utf8.RuneCountInString(filter.SuiteKey) > 160 {
		writeErr(w, http.StatusBadRequest, "suite_key must be at most 160 characters")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	runs, hasMore, err := pg.ListBenchmarkRuns(r.Context(), filter, limit, beforeID)
	if err != nil {
		log.Printf("[rsi] list benchmark runs failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list benchmark runs failed")
		return
	}
	resp := map[string]any{"runs": runs, "has_more": hasMore}
	if hasMore && len(runs) > 0 {
		resp["next_before_id"] = runs[len(runs)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/rsi/benchmarks/{run_key}
func (s *Server) rsiBenchmarkGet(w http.ResponseWriter, r *http.Request) {
	runKey := strings.TrimSpace(r.PathValue("run_key"))
	if !db.ValidBenchmarkRunKey(runKey) {
		writeErr(w, http.StatusBadRequest, "invalid run_key")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	run, err := pg.GetBenchmarkRun(r.Context(), runKey)
	if err != nil {
		if errors.Is(err, db.ErrBenchmarkRunNotFound) {
			writeErr(w, http.StatusNotFound, "benchmark run not found")
			return
		}
		log.Printf("[rsi] get benchmark run %q failed: %v", runKey, err)
		writeErr(w, http.StatusInternalServerError, "get benchmark run failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run})
}

// POST /api/rsi/benchmarks/{run_key}/withdraw
func (s *Server) rsiBenchmarkWithdraw(w http.ResponseWriter, r *http.Request) {
	runKey := strings.TrimSpace(r.PathValue("run_key"))
	if !db.ValidBenchmarkRunKey(runKey) {
		writeErr(w, http.StatusBadRequest, "invalid run_key")
		return
	}
	raw, err := readRSIBody(r, rsiBenchmarkWithdrawMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		writeErr(w, http.StatusBadRequest, "request body is required")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		writeErr(w, http.StatusBadRequest, "reason is required")
		return
	}
	if utf8.RuneCountInString(reason) > rsiBenchmarkReasonMax {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("reason must be at most %d characters", rsiBenchmarkReasonMax))
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	run, err := pg.WithdrawBenchmarkRun(r.Context(), runKey, rsiOperatorActor(), reason)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrInvalidBenchmarkRun):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, db.ErrBenchmarkRunNotFound):
			writeErr(w, http.StatusNotFound, "benchmark run not found")
		case errors.Is(err, db.ErrBenchmarkRunReferenced), errors.Is(err, db.ErrBenchmarkRunImmutable):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] withdraw benchmark run %q failed: %v", runKey, err)
			writeErr(w, http.StatusInternalServerError, "withdraw benchmark run failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "run": run})
}

// GET /api/rsi/candidates/{id}/evidence
func (s *Server) rsiCandidateEvidence(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid candidate id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	cand, err := pg.GetStrategyCandidate(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrStrategyCandidateNotFound) {
			writeErr(w, http.StatusNotFound, "strategy candidate not found")
			return
		}
		log.Printf("[rsi] load candidate #%d evidence failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "load candidate evidence failed")
		return
	}
	snaps, err := pg.ListCandidateEvidenceSnapshots(r.Context(), id)
	if err != nil {
		log.Printf("[rsi] list candidate #%d evidence snapshots failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "list candidate evidence failed")
		return
	}
	ev := cand.BenchmarkEvidence
	if ev == nil {
		ev = &db.BenchmarkEvidence{Refs: []db.BenchmarkRefStatus{}}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"candidate_id":       id,
		"benchmark_evidence": ev,
		"snapshots":          snaps,
	})
}
