package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"obsidra/db"
)

// RSI experiment/budget operator HTTP surface (US4): GET/PUT task budgets,
// experiment list/detail.

const rsiBudgetBodyMaxBytes = 64 << 10

func (s *Server) rsiBudgetPayload(w http.ResponseWriter, r *http.Request, taskID int64) {
	ctx := r.Context()
	pg := s.rsiDB()
	budget, err := pg.GetTaskBudget(ctx, taskID)
	if err != nil {
		log.Printf("[rsi] get task budget %d failed: %v", taskID, err)
		writeErr(w, http.StatusInternalServerError, "get task budget failed")
		return
	}
	usage, err := pg.BudgetUsageForTask(ctx, taskID)
	if err != nil {
		log.Printf("[rsi] budget usage %d failed: %v", taskID, err)
		writeErr(w, http.StatusInternalServerError, "budget usage failed")
		return
	}
	reservations, err := pg.BudgetReservationSummaryForTask(ctx, taskID)
	if err != nil {
		log.Printf("[rsi] budget reservations %d failed: %v", taskID, err)
		writeErr(w, http.StatusInternalServerError, "budget reservations failed")
		return
	}
	var budgetOut any
	if budget != nil {
		budgetOut = budget
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"budget": budgetOut,
		"usage": map[string]any{
			"intents_reserved":      reservations.IntentsReserved,
			"intents_consumed":      reservations.IntentsConsumed,
			"cost_usd_reserved":     reservations.CostReserved,
			"cost_usd_consumed":     reservations.CostConsumed,
			"tool_calls_reserved":   reservations.ToolCallsReserved,
			"tool_calls_consumed":   reservations.ToolCallsConsumed,
			"wall_seconds_reserved": reservations.WallSecondsReserved,
			"wall_seconds_consumed": reservations.WallSecondsConsumed,
			"used_intents":          usage.UsedIntents,
			"used_cost_usd":         usage.UsedCostUSD,
			"used_tool_calls":       usage.UsedToolCalls,
			"used_wall_seconds":     usage.UsedWallSeconds,
			"exhausted":             usage.Exhausted,
			"exhausted_kinds":       usage.ExhaustedKinds,
		},
		"effective": map[string]any{
			"max_intents": usage.MaxIntents, "max_cost_usd": usage.MaxCostUSD,
			"max_tool_calls": usage.MaxToolCalls, "max_wall_seconds": usage.MaxWallSeconds,
		},
	})
}

// GET /api/tasks/{id}/budget
func (s *Server) rsiTaskBudgetGet(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	var exists int64
	if err := pg.QueryRowContext(r.Context(), `SELECT id FROM tasks WHERE id=$1`, taskID).Scan(&exists); err != nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.rsiBudgetPayload(w, r, taskID)
}

// PUT /api/tasks/{id}/budget
func (s *Server) rsiTaskBudgetPut(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	raw, err := readRSIBody(r, rsiBudgetBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		writeErr(w, http.StatusBadRequest, "request body is required")
		return
	}
	// F7 (slice-4 review): strict JSON object parse: reject unknown keys, null
	// values, non-numeric/float-integer values, duplicate keys and trailing data.
	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil || fields == nil {
		writeErr(w, http.StatusBadRequest, "invalid budget body")
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid budget body: trailing data")
		return
	}
	// Duplicate keys are collapsed by map decoding; detect them by token walk.
	seenKeys := map[string]bool{}
	tokDec := json.NewDecoder(bytes.NewReader(raw))
	if _, terr := tokDec.Token(); terr != nil {
		writeErr(w, http.StatusBadRequest, "invalid budget body")
		return
	}
	for tokDec.More() {
		kt, kerr := tokDec.Token()
		if kerr != nil {
			writeErr(w, http.StatusBadRequest, "invalid budget body")
			return
		}
		key, _ := kt.(string)
		if seenKeys[key] {
			writeErr(w, http.StatusBadRequest, "invalid budget body: duplicate key "+key)
			return
		}
		seenKeys[key] = true
		var skip json.RawMessage
		if derr := tokDec.Decode(&skip); derr != nil {
			writeErr(w, http.StatusBadRequest, "invalid budget body")
			return
		}
	}
	allowed := map[string]bool{"max_intents": true, "max_cost_usd": true, "max_tool_calls": true, "max_wall_seconds": true, "reason": true}
	for key := range fields {
		if !allowed[key] {
			writeErr(w, http.StatusBadRequest, "unknown budget field "+key)
			return
		}
	}
	rawField := func(key string) (string, bool) {
		v, ok := fields[key]
		if !ok {
			return "", false
		}
		trimmed := string(bytes.TrimSpace(v))
		if trimmed == "null" {
			writeErr(w, http.StatusBadRequest, key+" must not be null")
			return "", false
		}
		return trimmed, true
	}
	parseIntField := func(key string) (int, bool) {
		t, ok := rawField(key)
		if !ok {
			return 0, true
		}
		if t == "" || strings.HasPrefix(t, "+") || strings.HasPrefix(t, ".") {
			writeErr(w, http.StatusBadRequest, key+" must be a non-negative integer")
			return 0, false
		}
		n, perr := strconv.Atoi(t)
		if perr != nil || n < 0 || n > 1_000_000 {
			writeErr(w, http.StatusBadRequest, key+" must be a non-negative integer")
			return 0, false
		}
		return n, true
	}
	b := db.TaskBudget{TaskID: taskID}
	var ok bool
	if b.MaxIntents, ok = parseIntField("max_intents"); !ok {
		return
	}
	if b.MaxToolCalls, ok = parseIntField("max_tool_calls"); !ok {
		return
	}
	if b.MaxWallSeconds, ok = parseIntField("max_wall_seconds"); !ok {
		return
	}
	if t, has := rawField("max_cost_usd"); has {
		if t == "" {
			writeErr(w, http.StatusBadRequest, "max_cost_usd must be a number >= 0")
			return
		}
		f, perr := strconv.ParseFloat(t, 64)
		if perr != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
			writeErr(w, http.StatusBadRequest, "max_cost_usd must be a finite number >= 0")
			return
		}
		b.MaxCostUSD = f
	}
	reason := ""
	if t, has := rawField("reason"); has {
		if t == "" || t[0] != '"' {
			writeErr(w, http.StatusBadRequest, "reason must be a string")
			return
		}
		if err := json.Unmarshal([]byte(t), &reason); err != nil {
			writeErr(w, http.StatusBadRequest, "reason must be a string")
			return
		}
		reason = strings.TrimSpace(reason)
		if strings.ContainsRune(reason, 0) {
			writeErr(w, http.StatusBadRequest, "reason must not contain NUL")
			return
		}
		if utf8.RuneCountInString(reason) > 2000 {
			writeErr(w, http.StatusBadRequest, "reason must be at most 2000 characters")
			return
		}
	}
	if b.MaxToolCalls > 0 || b.MaxWallSeconds > 0 {
		writeErr(w, http.StatusBadRequest, "max_tool_calls and max_wall_seconds are not yet enforced; set them to 0 (unlimited)")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	if _, err := pg.SetTaskBudget(r.Context(), b, rsiOperatorActor(), reason); err != nil {
		switch {
		case errors.Is(err, db.ErrBudgetInvalid):
			if strings.Contains(err.Error(), "not found") {
				writeErr(w, http.StatusNotFound, "task not found")
			} else {
				writeErr(w, http.StatusBadRequest, err.Error())
			}
		default:
			log.Printf("[rsi] set task budget %d failed: %v", taskID, err)
			writeErr(w, http.StatusInternalServerError, "set task budget failed")
		}
		return
	}
	s.rsiBudgetPayload(w, r, taskID)
}

// GET /api/rsi/experiments?task_id=&status=&limit=&before_id=
func (s *Server) rsiExperimentsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var taskID int64
	if raw := strings.TrimSpace(q.Get("task_id")); raw != "" {
		id, err := strconvParsePositiveID(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "task_id must be a positive integer")
			return
		}
		taskID = id
	}
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if status != "" && status != "pending" && status != "settled" {
		writeErr(w, http.StatusBadRequest, "status must be pending or settled")
		return
	}
	limit, err := parseRSILimit(q.Get("limit"), 50, 200)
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
	items, hasMore, err := pg.ListExperimentIntentsByStatus(r.Context(), taskID, status, limit, beforeID)
	if err != nil {
		log.Printf("[rsi] list experiments failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list experiments failed")
		return
	}
	resp := map[string]any{"experiments": items, "has_more": hasMore}
	if hasMore && len(items) > 0 {
		resp["next_before_id"] = items[len(items)-1].IntentID
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/rsi/experiments/{intent_id}
func (s *Server) rsiExperimentGet(w http.ResponseWriter, r *http.Request) {
	intentID, err := strconvParsePositiveID(r.PathValue("intent_id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid intent id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	detail, err := pg.GetExperimentIntentDetail(r.Context(), intentID)
	if err != nil {
		log.Printf("[rsi] get experiment %d failed: %v", intentID, err)
		writeErr(w, http.StatusInternalServerError, "get experiment failed")
		return
	}
	if detail == nil {
		writeErr(w, http.StatusNotFound, "experiment intent not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"experiment": detail, "outcome": detail.Outcome})
}
