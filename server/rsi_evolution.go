package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra/db"
)

// RSI evolution plane HTTP surface (Slice 1, shadow-only).
//
// These endpoints record capability snapshots and strategy-candidate lifecycle
// decisions. None of them changes prompts, skills, tools, guard policy, scope,
// or settings: they are storage and accounting for a future independent
// evaluation loop. The transition endpoint is the only writer of candidate
// status and merely records an operator/agent decision.

const (
	rsiCandidateCreateMaxBytes    = 256 << 10
	rsiCandidateTransitionBytes   = 64 << 10
	rsiCandidateBenchmarkMaxBytes = 256 << 10
	rsiSnapshotRequestMaxBytes    = 64 << 10
)

const (
	rsiCandidateListDefaultLimit = 50
	rsiCandidateListMaxLimit     = 200
	rsiSnapshotListDefaultLimit  = 10
	rsiSnapshotListMaxLimit      = 100
	rsiSnapshotDefaultDays       = 30
	rsiSnapshotMaxDays           = 365
)

// rsiDB returns the server's database, or nil when the server is not wired
// (handlers validate request shape before touching it so pure-validation tests
// and 400 responses do not need a live DB).
func (s *Server) rsiDB() *db.DB {
	if s == nil || s.m == nil {
		return nil
	}
	return s.m.PG()
}

func readRSIBody(r *http.Request, max int64) ([]byte, error) {
	if r == nil || r.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("read request body failed")
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("request body too large (max %d bytes)", max)
	}
	return raw, nil
}

func parseRSILimit(raw string, def, max int) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("limit must be an integer")
	}
	if n < 1 {
		n = 1
	}
	if n > max {
		n = max
	}
	return n, nil
}

type rsiSnapshotRequest struct {
	Days        int
	GeneratedBy string
}

func parseSnapshotRequest(r *http.Request) (rsiSnapshotRequest, error) {
	out := rsiSnapshotRequest{Days: rsiSnapshotDefaultDays}
	raw, err := readRSIBody(r, rsiSnapshotRequestMaxBytes)
	if err != nil {
		return out, err
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		var req struct {
			Days        *int   `json:"days"`
			GeneratedBy string `json:"generated_by"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return out, fmt.Errorf("invalid JSON body")
		}
		if req.Days != nil {
			out.Days = *req.Days
		}
		out.GeneratedBy = strings.TrimSpace(req.GeneratedBy)
	}
	if out.Days == 0 {
		out.Days = rsiSnapshotDefaultDays
	}
	if out.Days < 1 {
		out.Days = 1
	}
	if out.Days > rsiSnapshotMaxDays {
		out.Days = rsiSnapshotMaxDays
	}
	if utf8.RuneCountInString(out.GeneratedBy) > 120 {
		return out, fmt.Errorf("generated_by must be at most 120 characters")
	}
	return out, nil
}

func parseCandidateCreateRequest(r *http.Request) (db.StrategyCandidate, error) {
	var c db.StrategyCandidate
	raw, err := readRSIBody(r, rsiCandidateCreateMaxBytes)
	if err != nil {
		return c, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return c, fmt.Errorf("request body is required")
	}
	var req struct {
		Title      string          `json:"title"`
		Target     string          `json:"target"`
		Hypothesis string          `json:"hypothesis"`
		Patch      json.RawMessage `json:"patch"`
		CreatedBy  string          `json:"created_by"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return c, fmt.Errorf("invalid JSON body")
	}
	c = db.StrategyCandidate{
		Title:      strings.TrimSpace(req.Title),
		Target:     strings.TrimSpace(req.Target),
		Hypothesis: strings.TrimSpace(req.Hypothesis),
		Patch:      req.Patch,
		CreatedBy:  strings.TrimSpace(req.CreatedBy),
	}
	if c.Title == "" {
		return c, fmt.Errorf("title is required")
	}
	if c.Target == "" {
		return c, fmt.Errorf("target is required")
	}
	if c.Hypothesis == "" {
		return c, fmt.Errorf("hypothesis is required")
	}
	return c, nil
}

func parseCandidateTransitionRequest(r *http.Request) (to, decidedBy, note string, err error) {
	to, decidedBy, note, _, err = parseCandidateTransitionRequestFull(r)
	return to, decidedBy, note, err
}

// parseCandidateTransitionRequestFull parses the additive evaluation_id field
// used by promotion (0/omitted = latest completed evaluation for the candidate).
func parseCandidateTransitionRequestFull(r *http.Request) (to, decidedBy, note string, evaluationID int64, err error) {
	raw, err := readRSIBody(r, rsiCandidateTransitionBytes)
	if err != nil {
		return "", "", "", 0, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", "", "", 0, fmt.Errorf("request body is required")
	}
	var req struct {
		To           string `json:"to"`
		DecidedBy    string `json:"decided_by"`
		Note         string `json:"note"`
		EvaluationID int64  `json:"evaluation_id"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return "", "", "", 0, fmt.Errorf("invalid JSON body")
	}
	to = strings.TrimSpace(req.To)
	decidedBy = strings.TrimSpace(req.DecidedBy)
	note = strings.TrimSpace(req.Note)
	evaluationID = req.EvaluationID
	if decidedBy == "" {
		return "", "", "", 0, fmt.Errorf("decided_by is required")
	}
	if to == "" {
		return "", "", "", 0, fmt.Errorf("to is required")
	}
	if !db.ValidCandidateStatus(to) {
		return "", "", "", 0, fmt.Errorf("unknown candidate status %q", to)
	}
	if utf8.RuneCountInString(decidedBy) > 120 {
		return "", "", "", 0, fmt.Errorf("decided_by must be at most 120 characters")
	}
	if utf8.RuneCountInString(note) > 2000 {
		return "", "", "", 0, fmt.Errorf("note must be at most 2000 characters")
	}
	if evaluationID < 0 {
		return "", "", "", 0, fmt.Errorf("evaluation_id must be a positive integer")
	}
	return to, decidedBy, note, evaluationID, nil
}

type rsiCandidateBenchmarkRequest struct {
	Refs  json.RawMessage
	Notes string
}

func parseCandidateBenchmarkRequest(r *http.Request) (rsiCandidateBenchmarkRequest, error) {
	var out rsiCandidateBenchmarkRequest
	raw, err := readRSIBody(r, rsiCandidateBenchmarkMaxBytes)
	if err != nil {
		return out, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out, fmt.Errorf("request body is required")
	}
	var req struct {
		BenchmarkRefs  json.RawMessage `json:"benchmark_refs"`
		BenchmarkNotes string          `json:"benchmark_notes"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return out, fmt.Errorf("invalid JSON body")
	}
	refs, err := db.NormalizeBenchmarkRefs(req.BenchmarkRefs)
	if err != nil {
		return out, fmt.Errorf("benchmark_refs: %v", err)
	}
	out.Refs = refs
	out.Notes = strings.TrimSpace(req.BenchmarkNotes)
	if utf8.RuneCountInString(out.Notes) > 2000 {
		return out, fmt.Errorf("benchmark_notes must be at most 2000 characters")
	}
	return out, nil
}

func writeRSINoDB(w http.ResponseWriter) {
	writeErr(w, http.StatusServiceUnavailable, "database unavailable")
}

// GET /api/rsi/capability?limit=
func (s *Server) rsiCapabilityList(w http.ResponseWriter, r *http.Request) {
	limit, err := parseRSILimit(r.URL.Query().Get("limit"), rsiSnapshotListDefaultLimit, rsiSnapshotListMaxLimit)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	snapshots, err := pg.ListCapabilitySnapshots(r.Context(), limit)
	if err != nil {
		log.Printf("[rsi] list capability snapshots failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list capability snapshots failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": snapshots})
}

// POST /api/rsi/capability/snapshot
func (s *Server) rsiCapabilitySnapshot(w http.ResponseWriter, r *http.Request) {
	req, err := parseSnapshotRequest(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	windowEnd := time.Now().UTC()
	windowStart := windowEnd.Add(-time.Duration(req.Days) * 24 * time.Hour)
	metrics, err := pg.ComputeCapabilitySnapshot(r.Context(), windowStart, windowEnd, req.GeneratedBy)
	if err != nil {
		log.Printf("[rsi] compute capability snapshot failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "compute capability snapshot failed")
		return
	}
	id, err := pg.InsertCapabilitySnapshot(r.Context(), windowStart, windowEnd, req.GeneratedBy, metrics)
	if err != nil {
		log.Printf("[rsi] store capability snapshot failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "store capability snapshot failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"snapshot": map[string]any{
			"id":           id,
			"window_start": windowStart,
			"window_end":   windowEnd,
			"generated_by": req.GeneratedBy,
			"metrics":      metrics,
		},
		"metrics": metrics,
	})
}

// GET /api/rsi/candidates?status=&limit=
func (s *Server) rsiCandidateList(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !db.ValidCandidateStatus(status) {
		writeErr(w, http.StatusBadRequest, "unknown candidate status")
		return
	}
	limit, err := parseRSILimit(r.URL.Query().Get("limit"), rsiCandidateListDefaultLimit, rsiCandidateListMaxLimit)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	candidates, err := pg.ListStrategyCandidates(r.Context(), status, limit)
	if err != nil {
		log.Printf("[rsi] list strategy candidates failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list strategy candidates failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": candidates})
}

// POST /api/rsi/candidates
func (s *Server) rsiCandidateCreate(w http.ResponseWriter, r *http.Request) {
	c, err := parseCandidateCreateRequest(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	id, inserted, err := pg.InsertStrategyCandidate(r.Context(), c)
	if err != nil {
		if errors.Is(err, db.ErrInvalidStrategyCandidate) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] create strategy candidate failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "create strategy candidate failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "inserted": inserted})
}

// POST /api/rsi/candidates/{id}/benchmark
func (s *Server) rsiCandidateBenchmark(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid candidate id")
		return
	}
	req, err := parseCandidateBenchmarkRequest(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	if err := pg.SetStrategyCandidateBenchmarkWithActor(r.Context(), id, req.Refs, req.Notes, rsiOperatorActor()); err != nil {
		switch {
		case errors.Is(err, db.ErrStrategyCandidateNotFound):
			writeErr(w, http.StatusNotFound, err.Error())
		case errors.Is(err, db.ErrInvalidStrategyCandidate):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, db.ErrBenchmarkRunImmutable), errors.Is(err, db.ErrBenchmarkRunReferenced):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] record benchmark for candidate #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "record benchmark references failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

// POST /api/rsi/candidates/{id}/transition
func (s *Server) rsiCandidateTransition(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid candidate id")
		return
	}
	to, decidedBy, note, evaluationID, err := parseCandidateTransitionRequestFull(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	res, err := pg.TransitionStrategyCandidateWithOptions(r.Context(), id, to, decidedBy, note, db.CandidateTransitionOptions{EvaluationID: evaluationID})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrStrategyCandidateNotFound):
			writeErr(w, http.StatusNotFound, err.Error())
		case errors.Is(err, db.ErrInvalidCandidateTransition),
			errors.Is(err, db.ErrBenchmarkEvidenceRequired),
			errors.Is(err, db.ErrPromotionEvaluationRequired),
			errors.Is(err, db.ErrInvalidStrategyVersion):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, db.ErrRollbackVerification), errors.Is(err, db.ErrStrategyTargetChanged),
			errors.Is(err, db.ErrAutoRollbackAlreadyApplied):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] transition strategy candidate #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "transition strategy candidate failed")
		}
		return
	}
	resp := map[string]any{"ok": true, "id": id, "status": res.Status}
	if res.EvidenceSnapshot != nil {
		resp["evidence_snapshot"] = res.EvidenceSnapshot
	}
	if res.Activation != nil {
		resp["activation"] = res.Activation
	}
	if res.Rollback != nil {
		resp["rollback"] = res.Rollback
	}
	writeJSON(w, http.StatusOK, resp)
}
