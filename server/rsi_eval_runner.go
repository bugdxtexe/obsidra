package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra/bench"
	"obsidra/db"
)

// RSI shadow evaluation HTTP surface + in-process evaluation coordinator (US2).
//
// Evaluations run offline against deterministic fixture suites or an imported
// local bench report artifact. The server never fetches remote URLs and sends
// no target traffic. Async evaluations run in-process and persist terminal
// state; promotion requires a completed eligible evaluation.

const (
	rsiEvalRequestMaxBytes = 64 << 10
	rsiEvalReportMaxBytes  = 256 << 10
	rsiEvalDefaultSuite    = "rsi-fixture-suite"
	rsiEvalListDefault     = 50
	rsiEvalListMax         = 200
	rsiRollbackListDefault = 50
	rsiRollbackListMax     = 200
	rsiImportFieldMaxRunes = 200
)

var rsiImportSuiteKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,79}$`)

type rsiEvaluationRequest struct {
	Evaluator       string
	SuiteKey        string
	SuiteVersion    string
	FixtureVersion  string
	BaselineVersion string
	ReportRef       string
	Async           bool
}

func parseEvaluationRequest(r *http.Request) (rsiEvaluationRequest, error) {
	req := rsiEvaluationRequest{Evaluator: bench.FixtureRunnerID, SuiteKey: rsiEvalDefaultSuite, Async: true}
	raw, err := readRSIBody(r, rsiEvalRequestMaxBytes)
	if err != nil {
		return req, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		suite, _, _, lerr := bench.LoadFixtureSuite("", req.SuiteKey)
		if lerr != nil {
			return req, fmt.Errorf("default fixture suite unavailable: %v", lerr)
		}
		req.SuiteVersion = suite.SuiteVersion
		req.FixtureVersion = suite.FixtureVersion
		return req, nil
	}
	var body struct {
		Evaluator       string `json:"evaluator"`
		SuiteKey        string `json:"suite_key"`
		SuiteVersion    string `json:"suite_version"`
		FixtureVersion  string `json:"fixture_version"`
		BaselineVersion string `json:"baseline_version"`
		ReportRef       string `json:"report_ref"`
		Async           *bool  `json:"async"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return req, fmt.Errorf("invalid JSON body")
	}
	if v := strings.TrimSpace(body.Evaluator); v != "" {
		req.Evaluator = v
	}
	if v := strings.TrimSpace(body.SuiteKey); v != "" {
		req.SuiteKey = v
	}
	req.SuiteVersion = strings.TrimSpace(body.SuiteVersion)
	req.FixtureVersion = strings.TrimSpace(body.FixtureVersion)
	req.BaselineVersion = strings.TrimSpace(body.BaselineVersion)
	req.ReportRef = strings.TrimSpace(body.ReportRef)
	if body.Async != nil {
		req.Async = *body.Async
	}
	switch req.Evaluator {
	case bench.FixtureRunnerID:
		if len(req.ReportRef) > 0 {
			return req, fmt.Errorf("report_ref is only supported with evaluator %s", bench.BenchReportImportID)
		}
		suite, _, _, serr := bench.LoadFixtureSuite("", req.SuiteKey)
		if serr != nil {
			return req, fmt.Errorf("unknown fixture suite: %v", serr)
		}
		if req.SuiteVersion != "" && req.SuiteVersion != suite.SuiteVersion {
			return req, fmt.Errorf("suite_version %q does not match suite suite_version %q", req.SuiteVersion, suite.SuiteVersion)
		}
		if req.FixtureVersion != "" && req.FixtureVersion != suite.FixtureVersion {
			return req, fmt.Errorf("fixture_version %q does not match suite fixture_version %q", req.FixtureVersion, suite.FixtureVersion)
		}
		req.SuiteVersion = suite.SuiteVersion
		req.FixtureVersion = suite.FixtureVersion
		if utf8.RuneCountInString(req.BaselineVersion) > 200 {
			return req, fmt.Errorf("baseline_version must be at most 200 characters")
		}
	case bench.BenchReportImportID:
		if req.ReportRef == "" {
			return req, fmt.Errorf("report_ref is required for evaluator %s", bench.BenchReportImportID)
		}
		if _, verr := db.ValidateRSIArtifactRef(req.ReportRef, nil); verr != nil {
			return req, fmt.Errorf("report_ref: %v", verr)
		}
		if req.SuiteKey != "" && !rsiImportSuiteKeyRe.MatchString(req.SuiteKey) {
			return req, fmt.Errorf("suite_key is invalid")
		}
		for _, pair := range []struct {
			name, val string
		}{{"suite_version", req.SuiteVersion}, {"fixture_version", req.FixtureVersion}, {"baseline_version", req.BaselineVersion}} {
			if utf8.RuneCountInString(pair.val) > rsiImportFieldMaxRunes {
				return req, fmt.Errorf("%s must be at most %d characters", pair.name, rsiImportFieldMaxRunes)
			}
			for _, r := range pair.val {
				if r < 0x20 || r == 0x7f {
					return req, fmt.Errorf("%s contains control characters", pair.name)
				}
			}
		}
		if req.SuiteVersion == "" {
			req.SuiteVersion = "imported"
		}
		if req.FixtureVersion == "" {
			req.FixtureVersion = "imported"
		}
	default:
		return req, fmt.Errorf("unknown evaluator %q", req.Evaluator)
	}
	return req, nil
}

// runShadowEvaluation executes an evaluation and persists its terminal state.
// Runner/import errors are recorded as incomplete evaluations (never a pass).
func (s *Server) runShadowEvaluation(ctx context.Context, evalID int64, req rsiEvaluationRequest) (db.ShadowEvaluation, bool) {
	pg := s.rsiDB()
	if pg == nil {
		return db.ShadowEvaluation{}, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ev, err := pg.GetShadowEvaluation(ctx, evalID)
	if err != nil {
		log.Printf("[rsi] load evaluation #%d failed: %v", evalID, err)
		return db.ShadowEvaluation{}, false
	}
	if _, err := pg.GetStrategyCandidate(ctx, ev.CandidateID); err != nil {
		log.Printf("[rsi] load candidate #%d for evaluation #%d failed: %v", ev.CandidateID, evalID, err)
		done, _ := pg.CompleteShadowEvaluation(ctx, evalID, db.ShadowEvalIncomplete, "", json.RawMessage(`{}`), json.RawMessage(`{}`), "candidate unavailable", "evaluator")
		return done, true
	}
	started := time.Now().UTC()
	var (
		status  = db.ShadowEvalIncomplete
		verdict string
		metrics json.RawMessage
		repro   json.RawMessage
		errText string
	)
	switch req.Evaluator {
	case bench.FixtureRunnerID:
		suite, rawManifest, dir, lerr := bench.LoadFixtureSuite("", req.SuiteKey)
		if lerr != nil {
			errText = rsiSanitizeFixtureError(lerr.Error(), "", req.SuiteKey)
			break
		}
		rows, terr := bench.LoadFixtureTranscript(dir)
		if terr != nil {
			errText = rsiSanitizeFixtureError(terr.Error(), dir, req.SuiteKey)
			break
		}
		completed := time.Now().UTC()
		fev := bench.RunFixtureEvaluation(suite, rows, ev.BaselineVersion, ev.CandidateVersion, started, completed)
		metrics, _ = json.Marshal(fev.Metrics)
		reproObj := map[string]any{
			"evaluator_version":     bench.FixtureRunnerID,
			"suite_key":             suite.SuiteKey,
			"suite_version":         suite.SuiteVersion,
			"fixture_version":       suite.FixtureVersion,
			"suite_manifest_sha256": bench.FixtureManifestSHA256(rawManifest),
			"environment":           map[string]any{"provider": suite.Provider, "model": suite.Model},
			"started_at":            started,
			"completed_at":          completed,
		}
		repro, _ = json.Marshal(reproObj)
		status = db.ShadowEvalCompleted
		verdict = fev.Verdict
	case bench.BenchReportImportID:
		mi, merr := s.importBenchReport(ctx, req.ReportRef, ev, started)
		if merr != nil {
			errText = merr.Error()
			break
		}
		metrics, repro = mi.metrics, mi.repro
		status = db.ShadowEvalCompleted
		verdict = mi.verdict
	default:
		errText = fmt.Sprintf("unknown evaluator %q", req.Evaluator)
	}
	if errText != "" {
		verdict = ""
	}
	done, cerr := pg.CompleteShadowEvaluation(ctx, evalID, status, verdict, metrics, repro, errText, "evaluator")
	if cerr != nil {
		log.Printf("[rsi] complete evaluation #%d failed: %v", evalID, cerr)
		return db.ShadowEvaluation{}, false
	}
	// Automatic rollback policy hook (no-op unless policy opts in and the
	// candidate's strategy is the active one for the target).
	s.maybeAutoRollback(ctx, done.Target, done)
	return done, true
}

type importedBenchMetrics struct {
	metrics json.RawMessage
	repro   json.RawMessage
	verdict string
}

// importBenchReport imports an existing local bench report artifact. No URL
// fetch and no live target traffic. Security-hardened (Slice 2 review F2): the
// report must bind to the evaluated candidate artifact (subject_kind=candidate,
// subject_version, subject_sha256 == evaluation candidate_sha256), declare
// numeric samples.cases > 0 and at least one allowlisted numeric metric; only
// allowlisted metric/sample/failure/regression fields are copied.
func (s *Server) importBenchReport(ctx context.Context, ref string, ev db.ShadowEvaluation, started time.Time) (importedBenchMetrics, error) {
	var out importedBenchMetrics
	resolved, err := db.ValidateRSIArtifactRef(ref, nil)
	if err != nil {
		return out, fmt.Errorf("report_ref: %v", err)
	}
	info, err := os.Stat(resolved)
	if err != nil || info.Size() > rsiEvalReportMaxBytes {
		return out, fmt.Errorf("report_ref artifact is unavailable or exceeds %d bytes", rsiEvalReportMaxBytes)
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return out, fmt.Errorf("read report_ref: %v", err)
	}
	sum := sha256.Sum256(raw)
	var report struct {
		SuiteKey       string         `json:"suite_key"`
		SuiteVersion   string         `json:"suite_version"`
		FixtureVersion string         `json:"fixture_version"`
		Verdict        string         `json:"verdict"`
		SubjectKind    string         `json:"subject_kind"`
		SubjectVersion string         `json:"subject_version"`
		SubjectSHA256  string         `json:"subject_sha256"`
		Metrics        map[string]any `json:"metrics"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		return out, fmt.Errorf("report_ref is not valid JSON")
	}
	report.Verdict = strings.ToLower(strings.TrimSpace(report.Verdict))
	switch report.Verdict {
	case db.BenchmarkVerdictImproved, db.BenchmarkVerdictRegressed, db.BenchmarkVerdictInconclusive, db.BenchmarkVerdictEquivalent, db.BenchmarkVerdictBlocked:
	default:
		return out, fmt.Errorf("report_ref verdict is missing or invalid")
	}
	if req := strings.TrimSpace(report.SubjectKind); req != db.BenchmarkSubjectCandidate {
		return out, fmt.Errorf("report_ref subject_kind must be candidate")
	}
	if strings.TrimSpace(report.SubjectVersion) == "" {
		return out, fmt.Errorf("report_ref subject_version is required")
	}
	if utf8.RuneCountInString(report.SubjectVersion) > 200 {
		return out, fmt.Errorf("report_ref subject_version is too long")
	}
	subjectSHA := strings.ToLower(strings.TrimSpace(report.SubjectSHA256))
	if len(subjectSHA) != 64 || !isHex64(subjectSHA) {
		return out, fmt.Errorf("report_ref subject_sha256 must be a 64-character hex digest")
	}
	if subjectSHA != ev.CandidateSHA256 {
		return out, fmt.Errorf("report_ref subject_sha256 does not match the evaluated candidate artifact")
	}
	if report.SuiteKey != ev.SuiteKey {
		return out, fmt.Errorf("report_ref suite_key %q does not match evaluation suite %q", report.SuiteKey, ev.SuiteKey)
	}
	if report.SuiteVersion != ev.SuiteVersion {
		return out, fmt.Errorf("report_ref suite_version %q does not match evaluation suite_version %q", report.SuiteVersion, ev.SuiteVersion)
	}
	if report.FixtureVersion != "" && report.FixtureVersion != ev.FixtureVersion {
		return out, fmt.Errorf("report_ref fixture_version %q does not match evaluation fixture_version %q", report.FixtureVersion, ev.FixtureVersion)
	}
	if len(report.Metrics) == 0 {
		return out, fmt.Errorf("report_ref metrics object is required")
	}

	metricKeys := []string{"vulnerability_recall", "evidence_recall", "precision", "acceptance_rate", "false_positive_rate", "cost_usd", "latency_ms", "cost_ratio", "latency_ratio", "verified_findings"}
	parseNumeric := func(v any) (float64, bool) {
		switch x := v.(type) {
		case float64:
			if math.IsNaN(x) || math.IsInf(x, 0) {
				return 0, false
			}
			return x, true
		case int:
			return float64(x), true
		case json.Number:
			f, err := x.Float64()
			return f, err == nil
		}
		return 0, false
	}
	candidate := map[string]float64{}
	baseline := map[string]float64{}
	for _, key := range metricKeys {
		if v, ok := report.Metrics[key]; ok {
			f, ok := parseNumeric(v)
			if !ok {
				return out, fmt.Errorf("report_ref metric %s must be numeric", key)
			}
			candidate[key] = f
		}
		if v, ok := report.Metrics["baseline_"+key]; ok {
			f, ok := parseNumeric(v)
			if !ok {
				return out, fmt.Errorf("report_ref metric baseline_%s must be numeric", key)
			}
			baseline[key] = f
		}
	}
	if len(candidate) == 0 {
		return out, fmt.Errorf("report_ref must include at least one allowlisted numeric metric")
	}
	// samples.cases must be a positive integer (no missing/zero/string coercion).
	rawSamples, ok := report.Metrics["samples"].(map[string]any)
	if !ok {
		return out, fmt.Errorf("report_ref samples object with numeric cases is required")
	}
	samples := map[string]any{}
	for _, key := range []string{"cases", "positive", "negative", "control", "baseline", "candidate", "verified_findings"} {
		v, ok := rawSamples[key]
		if !ok {
			continue
		}
		f, ok := parseNumeric(v)
		if !ok || f != math.Trunc(f) || f < 0 {
			return out, fmt.Errorf("report_ref samples.%s must be a non-negative integer", key)
		}
		samples[key] = int64(f)
	}
	cases, _ := samples["cases"].(int64)
	if cases <= 0 {
		return out, fmt.Errorf("report_ref samples.cases must be a positive integer")
	}
	failures := map[string]any{}
	if rawFailures, ok := report.Metrics["failures"]; ok {
		switch fv := rawFailures.(type) {
		case map[string]any:
			for _, key := range []string{"baseline", "candidate", "total"} {
				v, ok := fv[key]
				if !ok {
					continue
				}
				f, ok := parseNumeric(v)
				if !ok || f != math.Trunc(f) || f < 0 {
					return out, fmt.Errorf("report_ref failures.%s must be a non-negative integer", key)
				}
				failures[key] = int64(f)
			}
		default:
			f, ok := parseNumeric(rawFailures)
			if !ok || f != math.Trunc(f) || f < 0 {
				return out, fmt.Errorf("report_ref failures must be a non-negative integer or object")
			}
			failures["total"] = int64(f)
		}
	}
	regressions := []rsiEvalRegression{}
	if rawRegs, ok := report.Metrics["regressions"]; ok && rawRegs != nil {
		regRaw, _ := json.Marshal(rawRegs)
		var parsed []rsiEvalRegression
		if err := json.Unmarshal(regRaw, &parsed); err != nil {
			return out, fmt.Errorf("report_ref regressions must be an array of regression objects")
		}
		if len(parsed) > 64 {
			return out, fmt.Errorf("report_ref regressions exceeds 64 entries")
		}
		for _, r := range parsed {
			r.Metric = strings.TrimSpace(r.Metric)
			r.Severity = strings.TrimSpace(r.Severity)
			if r.Metric == "" || len(r.Metric) > 120 || len(r.Severity) > 40 {
				return out, fmt.Errorf("report_ref regression entry is invalid")
			}
			regressions = append(regressions, r)
		}
	}
	delta := map[string]float64{}
	for _, key := range []string{"vulnerability_recall", "evidence_recall", "precision", "acceptance_rate", "false_positive_rate", "cost_usd", "latency_ms"} {
		cv, cok := candidate[key]
		bv, bok := baseline[key]
		if cok && bok {
			delta[key] = cv - bv
		} else if cok {
			delta[key] = cv
		}
	}
	if cb, ok := candidate["cost_usd"]; ok {
		bb := baseline["cost_usd"]
		if bb > 0 {
			delta["cost_ratio"] = cb / bb
		} else if cb <= 0 {
			delta["cost_ratio"] = 1
		} else {
			delta["cost_ratio"] = cb
		}
	}
	metricsJSON, _ := json.Marshal(map[string]any{
		"baseline": baseline, "candidate": candidate, "delta": delta,
		"samples": samples, "failures": failures, "regressions": regressions,
	})
	completed := time.Now().UTC()
	reproObj := map[string]any{
		"evaluator_version": bench.BenchReportImportID,
		"report_ref":        ref,
		"report_sha256":     hex.EncodeToString(sum[:]),
		"suite_key":         ev.SuiteKey,
		"suite_version":     ev.SuiteVersion,
		"fixture_version":   ev.FixtureVersion,
		"subject_kind":      report.SubjectKind,
		"subject_version":   report.SubjectVersion,
		"subject_sha256":    subjectSHA,
		"started_at":        started,
		"completed_at":      completed,
	}
	reproJSON, _ := json.Marshal(reproObj)
	return importedBenchMetrics{metrics: metricsJSON, repro: reproJSON, verdict: report.Verdict}, nil
}

// rsiSanitizeFixtureError strips absolute filesystem paths from fixture runner
// errors (operator-visible evaluation.error) before persistence.
func rsiSanitizeFixtureError(msg, dir, suiteKey string) string {
	if dir != "" {
		msg = strings.ReplaceAll(msg, dir, suiteKey)
	}
	root := bench.FixtureSuiteRoot("")
	if root != "" {
		if abs, err := filepath.Abs(root); err == nil {
			msg = strings.ReplaceAll(msg, abs, "rsi_suites")
		}
		msg = strings.ReplaceAll(msg, root, "rsi_suites")
	}
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	return msg
}

// POST /api/rsi/candidates/{id}/evaluations
func (s *Server) rsiEvaluationCreate(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid candidate id")
		return
	}
	req, err := parseEvaluationRequest(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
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
		log.Printf("[rsi] load candidate #%d for evaluation failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "load strategy candidate failed")
		return
	}
	baseline := req.BaselineVersion
	if baseline == "" {
		baseline = "builtin"
		if active, aerr := pg.ResolveActiveStrategy(r.Context(), cand.Target); aerr == nil && active != nil {
			baseline = active.VersionLabel
		} else if aerr != nil {
			log.Printf("[rsi] resolve active strategy for baseline failed: %v", aerr)
		}
	}
	ev, err := pg.CreateShadowEvaluation(r.Context(), db.ShadowEvaluationInput{
		CandidateID: id, Evaluator: req.Evaluator, SuiteKey: req.SuiteKey,
		SuiteVersion: req.SuiteVersion, FixtureVersion: req.FixtureVersion, BaselineVersion: baseline, CreatedBy: rsiOperatorActor(),
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrInvalidEvaluation):
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			log.Printf("[rsi] create evaluation for candidate #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "create shadow evaluation failed")
		}
		return
	}
	if req.Async {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			s.runShadowEvaluation(ctx, ev.ID, req)
		}()
		writeJSON(w, http.StatusAccepted, map[string]any{"evaluation": ev})
		return
	}
	done, ok := s.runShadowEvaluation(r.Context(), ev.ID, req)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "run shadow evaluation failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"evaluation": done})
}

func strconvParsePositiveID(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, fmt.Errorf("empty id")
	}
	var v int64
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid id")
		}
		v = v*10 + int64(c-'0')
		if v > 1<<62 {
			return 0, fmt.Errorf("id too large")
		}
	}
	if v <= 0 {
		return 0, fmt.Errorf("invalid id")
	}
	return v, nil
}

// GET /api/rsi/evaluations?candidate_id=&status=&limit=&before_id=
func (s *Server) rsiEvaluationList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var filter db.ShadowEvaluationFilter
	if raw := strings.TrimSpace(q.Get("candidate_id")); raw != "" {
		id, err := strconvParsePositiveID(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "candidate_id must be a positive integer")
			return
		}
		filter.CandidateID = id
	}
	filter.Status = strings.TrimSpace(q.Get("status"))
	limit, err := parseRSILimit(q.Get("limit"), rsiEvalListDefault, rsiEvalListMax)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	beforeID, err := parseOptionalPositiveID(q.Get("before_id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "before_id must be a positive integer")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	evs, hasMore, err := pg.ListShadowEvaluations(r.Context(), filter, limit, beforeID)
	if err != nil {
		if errors.Is(err, db.ErrInvalidEvaluation) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] list evaluations failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list evaluations failed")
		return
	}
	resp := map[string]any{"evaluations": evs, "has_more": hasMore}
	if hasMore && len(evs) > 0 {
		resp["next_before_id"] = evs[len(evs)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func parseOptionalPositiveID(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	return strconvParsePositiveID(raw)
}

// GET /api/rsi/evaluations/{id}
func (s *Server) rsiEvaluationGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid evaluation id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	ev, err := pg.GetShadowEvaluation(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrEvaluationNotFound) {
			writeErr(w, http.StatusNotFound, "shadow evaluation not found")
			return
		}
		log.Printf("[rsi] get evaluation #%d failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "get evaluation failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"evaluation": ev})
}
