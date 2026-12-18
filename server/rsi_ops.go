package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra/db"
)

var _ = sql.ErrNoRows

// RSI Evolution Center / ops operator surface (US7).

const rsiOpsBodyMaxBytes = 32 << 10

func parseRSIWindow(r *http.Request) (from, to time.Time, err error) {
	to = time.Now().UTC()
	q := r.URL.Query()
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		t, perr := time.Parse(time.RFC3339, raw)
		if perr != nil {
			return time.Time{}, time.Time{}, errors.New("to must be an RFC3339 timestamp")
		}
		to = t
	}
	// Default the window relative to the resolved `to` (not wall-clock now), so
	// a to-only historical/future export gets the intended 24h window ending at to.
	from = to.Add(-24 * time.Hour)
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		t, perr := time.Parse(time.RFC3339, raw)
		if perr != nil {
			return time.Time{}, time.Time{}, errors.New("from must be an RFC3339 timestamp")
		}
		from = t
	}
	if !to.After(from) {
		return time.Time{}, time.Time{}, errors.New("to must be after from")
	}
	return from, to, nil
}

// GET /api/rsi/dashboard?from=&to=
func (s *Server) rsiDashboard(w http.ResponseWriter, r *http.Request) {
	from, to, err := parseRSIWindow(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	dash, err := pg.EvolutionDashboardData(r.Context(), from, to)
	if err != nil {
		log.Printf("[rsi] dashboard failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "dashboard failed")
		return
	}
	writeJSON(w, http.StatusOK, dash)
}

// GET/POST /api/rsi/schedules
func (s *Server) rsiSchedules(w http.ResponseWriter, r *http.Request) {
	pg := s.rsiDB()
	if r.Method == http.MethodGet {
		if pg == nil {
			writeRSINoDB(w)
			return
		}
		limit, err := parseRSILimit(r.URL.Query().Get("limit"), 50, 200)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		items, err := pg.ListRSISchedules(r.Context(), limit)
		if err != nil {
			log.Printf("[rsi] list schedules failed: %v", err)
			writeErr(w, http.StatusInternalServerError, "list schedules failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"schedules": items})
		return
	}
	var in db.RSIScheduleInput
	if err := decodeRSIJSONBody(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if pg == nil {
		// Validation happens inside CreateRSISchedule after the DB check; validate
		// shape first so invalid bodies still 400 without a DB.
		if err := validateScheduleForHTTP(in); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeRSINoDB(w)
		return
	}
	sch, err := pg.CreateRSISchedule(r.Context(), in, rsiOperatorActor())
	if err != nil {
		if errors.Is(err, db.ErrScheduleInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] create schedule failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "create schedule failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"schedule": sch})
}

func validateScheduleForHTTP(in db.RSIScheduleInput) error {
	// Mirror DB validation without touching the DB by calling the exported
	// compute path; invalid timezone/at_time/cadence/name/window rejected.
	if strings.TrimSpace(in.Name) == "" || utf8.RuneCountInString(in.Name) > 120 {
		return errors.New("name must be 1..120 characters")
	}
	if in.Cadence != "" && in.Cadence != "daily" && in.Cadence != "weekly" {
		return errors.New("cadence must be daily or weekly")
	}
	if in.AtTime != "" {
		if _, err := time.Parse("15:04", in.AtTime); err != nil {
			return errors.New("at_time must be HH:MM (00:00-23:59)")
		}
	}
	if in.Timezone != "" {
		if _, err := time.LoadLocation(in.Timezone); err != nil {
			return errors.New("unknown timezone")
		}
	}
	if in.WindowDays < 0 || in.WindowDays > 90 {
		return errors.New("window_days must be 1..90")
	}
	if in.DayOfWeek < 0 || in.DayOfWeek > 6 {
		return errors.New("day_of_week must be 0..6")
	}
	if in.Kind != "" && in.Kind != "capability_snapshot" && in.Kind != "alert_eval" && in.Kind != "metric_recompute" {
		return errors.New("kind must be capability_snapshot, alert_eval or metric_recompute")
	}
	return nil
}

// PUT/DELETE /api/rsi/schedules/{id}, POST /api/rsi/schedules/{id}/run
func (s *Server) rsiScheduleItem(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid schedule id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	if r.Method == http.MethodDelete {
		if err := pg.DeleteRSISchedule(r.Context(), id, rsiOperatorActor()); err != nil {
			if errors.Is(err, db.ErrScheduleInvalid) {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if errors.Is(err, sql.ErrNoRows) {
				writeErr(w, http.StatusNotFound, "schedule not found")
				return
			}
			log.Printf("[rsi] delete schedule %d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "delete schedule failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
		return
	}
	var in db.RSIScheduleInput
	if err := decodeRSIJSONBody(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sch, err := pg.UpdateRSISchedule(r.Context(), id, in, rsiOperatorActor())
	if err != nil {
		if errors.Is(err, db.ErrScheduleInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "schedule not found")
			return
		}
		log.Printf("[rsi] update schedule %d failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "update schedule failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedule": sch})
}

// POST /api/rsi/schedules/{id}/run
func (s *Server) rsiScheduleRun(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid schedule id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	res, err := pg.RunSchedule(r.Context(), id, time.Now().UTC(), rsiOperatorActor())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "schedule not found")
			return
		}
		log.Printf("[rsi] run schedule %d failed: %v", id, err)
		// A failed run still records last_error/next_run_at in the DB; surface 500.
		writeErr(w, http.StatusInternalServerError, "schedule run failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res})
}

// decodeRSIAlertRuleInput parses an alert-rule body and applies the schema
// default cooldown (3600s) when the field is omitted (F4 slice-7 review).
func decodeRSIAlertRuleInput(r *http.Request) (db.RSIAlertRuleInput, error) {
	raw, err := readRSIBody(r, rsiOpsBodyMaxBytes)
	if err != nil {
		return db.RSIAlertRuleInput{}, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return db.RSIAlertRuleInput{}, errors.New("request body is required")
	}
	var wire struct {
		Name            string         `json:"name"`
		Kind            string         `json:"kind"`
		Severity        string         `json:"severity"`
		Config          map[string]any `json:"config"`
		CooldownSeconds *int           `json:"cooldown_seconds"`
		ChannelIDs      []int64        `json:"channel_ids"`
		Enabled         bool           `json:"enabled"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&wire); err != nil {
		return db.RSIAlertRuleInput{}, errors.New("invalid JSON body")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return db.RSIAlertRuleInput{}, errors.New("invalid JSON body: trailing data")
	}
	if wire.CooldownSeconds == nil {
		// Omitted cooldown uses the schema default rather than silently disabling suppression.
		cooldown := 3600
		wire.CooldownSeconds = &cooldown
	}
	return db.RSIAlertRuleInput{
		Name: wire.Name, Kind: wire.Kind, Severity: wire.Severity, Config: wire.Config,
		CooldownSeconds: *wire.CooldownSeconds, ChannelIDs: wire.ChannelIDs, Enabled: wire.Enabled,
	}, nil
}

// GET/POST /api/rsi/alert-rules
func (s *Server) rsiAlertRules(w http.ResponseWriter, r *http.Request) {
	pg := s.rsiDB()
	if r.Method == http.MethodGet {
		if pg == nil {
			writeRSINoDB(w)
			return
		}
		limit, err := parseRSILimit(r.URL.Query().Get("limit"), 50, 200)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		items, err := pg.ListRSIAlertRules(r.Context(), limit)
		if err != nil {
			log.Printf("[rsi] list alert rules failed: %v", err)
			writeErr(w, http.StatusInternalServerError, "list alert rules failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"alert_rules": items})
		return
	}
	in, err := decodeRSIAlertRuleInput(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if pg == nil {
		// Validate before DB/no-DB: validate shape locally, then 503.
		if err := db.ValidateAlertRuleInputForHTTP(in); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeRSINoDB(w)
		return
	}
	rule, err := pg.CreateRSIAlertRule(r.Context(), in, rsiOperatorActor())
	if err != nil {
		if errors.Is(err, db.ErrAlertInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] create alert rule failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "create alert rule failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"alert_rule": rule})
}

// PUT/DELETE /api/rsi/alert-rules/{id}
func (s *Server) rsiAlertRuleItem(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid alert rule id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	if r.Method == http.MethodDelete {
		if err := pg.DeleteRSIAlertRule(r.Context(), id, rsiOperatorActor()); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeErr(w, http.StatusNotFound, "alert rule not found")
				return
			}
			log.Printf("[rsi] delete alert rule %d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "delete alert rule failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
		return
	}
	in, derr := decodeRSIAlertRuleInput(r)
	if derr != nil {
		writeErr(w, http.StatusBadRequest, derr.Error())
		return
	}
	rule, err := pg.UpdateRSIAlertRule(r.Context(), id, in, rsiOperatorActor())
	if err != nil {
		if errors.Is(err, db.ErrAlertInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "alert rule not found")
			return
		}
		log.Printf("[rsi] update alert rule %d failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "update alert rule failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alert_rule": rule})
}

// GET /api/rsi/alerts?status=&rule_id=&limit=&before_id=
func (s *Server) rsiAlertsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if status != "" && status != "firing" && status != "resolved" {
		writeErr(w, http.StatusBadRequest, "status must be firing or resolved")
		return
	}
	var ruleID int64
	if raw := strings.TrimSpace(q.Get("rule_id")); raw != "" {
		id, err := strconvParsePositiveID(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "rule_id must be a positive integer")
			return
		}
		ruleID = id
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
	events, hasMore, err := pg.ListAlertEvents(r.Context(), status, ruleID, limit, beforeID)
	if err != nil {
		log.Printf("[rsi] list alerts failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list alerts failed")
		return
	}
	resp := map[string]any{"alerts": events, "has_more": hasMore}
	if hasMore && len(events) > 0 {
		resp["next_before_id"] = events[len(events)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/rsi/alerts/{id}/retry
func (s *Server) rsiAlertRetry(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid alert id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	ev, err := pg.RetryAlertEvent(r.Context(), id, rsiOperatorActor())
	if err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			writeErr(w, http.StatusNotFound, "alert not found")
		case errors.Is(err, db.ErrAlertInvalid):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] retry alert %d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "retry alert failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alert": ev})
}

// POST /api/rsi/alerts/{id}/resolve
func (s *Server) rsiAlertResolve(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid alert id")
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body != nil {
		raw, rerr := readRSIBody(r, rsiOpsBodyMaxBytes)
		if rerr != nil {
			writeErr(w, http.StatusBadRequest, rerr.Error())
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if derr := json.Unmarshal(raw, &req); derr != nil {
				writeErr(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
		}
	}
	if strings.ContainsRune(req.Reason, 0) || utf8.RuneCountInString(req.Reason) > 300 {
		writeErr(w, http.StatusBadRequest, "reason must be at most 300 characters")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	ev, err := pg.ResolveAlertEvent(r.Context(), id, strings.TrimSpace(req.Reason), rsiOperatorActor())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "alert not found")
			return
		}
		log.Printf("[rsi] resolve alert %d failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "resolve alert failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alert": ev})
}

// GET /api/rsi/metrics/definitions
func (s *Server) rsiMetricDefinitions(w http.ResponseWriter, r *http.Request) {
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	if err := pg.SeedMetricDefinitions(r.Context()); err != nil {
		log.Printf("[rsi] seed metric definitions failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "seed metric definitions failed")
		return
	}
	defs, err := pg.ListMetricDefinitions(r.Context())
	if err != nil {
		log.Printf("[rsi] list metric definitions failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list metric definitions failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"metric_definitions": defs})
}

// GET /api/rsi/audit?actor=&action=&object_kind=&object_id=&limit=&before_id=
func (s *Server) rsiAuditList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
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
	f := db.RSIAuditFilter{
		Actor: strings.TrimSpace(q.Get("actor")), Action: strings.TrimSpace(q.Get("action")),
		ObjectKind: strings.TrimSpace(q.Get("object_kind")), ObjectID: strings.TrimSpace(q.Get("object_id")),
		Limit: limit, BeforeID: beforeID,
	}
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		t, perr := time.Parse(time.RFC3339, raw)
		if perr != nil {
			writeErr(w, http.StatusBadRequest, "since must be an RFC3339 timestamp")
			return
		}
		f.Since = t
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	rows, hasMore, err := pg.ListRSIAudit(r.Context(), f)
	if err != nil {
		log.Printf("[rsi] list audit failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list audit failed")
		return
	}
	resp := map[string]any{"audit": rows, "has_more": hasMore}
	if hasMore && len(rows) > 0 {
		resp["next_before_id"] = rows[len(rows)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/rsi/automation
func (s *Server) rsiAutomationGet(w http.ResponseWriter, r *http.Request) {
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	paused, err := pg.RSIAutomationPaused(r.Context())
	if err != nil {
		log.Printf("[rsi] automation pause read failed: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "automation pause state unreadable; failing closed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"paused": paused, "effective_paused": paused})
}

// POST/PUT /api/rsi/automation/pause
func (s *Server) rsiAutomationPause(w http.ResponseWriter, r *http.Request) {
	raw, err := readRSIBody(r, rsiOpsBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Paused *bool  `json:"paused"`
		Reason string `json:"reason"`
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		writeErr(w, http.StatusBadRequest, "request body is required")
		return
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Paused == nil {
		writeErr(w, http.StatusBadRequest, "paused (boolean) is required")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > 2000 {
		writeErr(w, http.StatusBadRequest, "reason must be at most 2000 characters")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	val := "false"
	if *req.Paused {
		val = "true"
	}
	if _, err := pg.SetRSIModeSettingAudited(r.Context(), db.SettingRSIAutomationPaused, val, rsiOperatorActor(), reason, "automation.pause.set"); err != nil {
		log.Printf("[rsi] set automation pause failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "set automation pause failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"paused": *req.Paused, "effective_paused": *req.Paused})
}

func decodeRSIJSONBody(r *http.Request, out any) error {
	raw, err := readRSIBody(r, rsiOpsBodyMaxBytes)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("request body is required")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("invalid JSON body")
	}
	return nil
}
