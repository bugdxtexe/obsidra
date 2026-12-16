package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra/db"
)

// RSI memory/operator HTTP surface (US3): Dreamer mode/status, proposal review,
// blindspot queue, memory health, KB operator view/retirement, legislation
// lifecycle, and scoped target learnings.

const rsiMemoryBodyMaxBytes = 64 << 10

func rsiTaskExplorationID(ctx context.Context, pg *db.DB, taskID int64) (int64, error) {
	var expID int64
	err := pg.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID)
	return expID, err
}

func (s *Server) rsiDreamerStatusData(w http.ResponseWriter, r *http.Request) {
	res := s.rsiDreamerMode(r.Context())
	paused, perr := s.rsiAutomationPaused(r.Context())
	if perr != nil {
		writeErr(w, http.StatusInternalServerError, "automation pause state unavailable")
		return
	}
	effective := res.Mode
	if paused {
		effective = db.RSIDreamerModeOff
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode": res.Mode, "effective_mode": effective, "source": res.Source,
		"env_override": res.EnvOverride, "paused": paused,
	})
}

// GET /api/rsi/dreamer
func (s *Server) rsiDreamerStatus(w http.ResponseWriter, r *http.Request) {
	s.rsiDreamerStatusData(w, r)
}

// PUT /api/rsi/dreamer/mode
func (s *Server) rsiDreamerSetMode(w http.ResponseWriter, r *http.Request) {
	raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Mode   string `json:"mode"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case db.RSIDreamerModeOff, db.RSIDreamerModeShadow, db.RSIDreamerModeOn:
	default:
		writeErr(w, http.StatusBadRequest, "mode must be off, shadow or on")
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
	old, _, _ := pg.GetSetting(db.SettingRSIDreamerMode)
	if err := pg.SetSetting(db.SettingRSIDreamerMode, mode); err != nil {
		log.Printf("[rsi] set dreamer mode failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "set dreamer mode failed")
		return
	}
	if _, err := db.AppendRSIAudit(r.Context(), pg, db.RSIAuditEntry{
		Actor: rsiOperatorActor(), Action: "dreamer.mode.set", ObjectKind: "setting", ObjectID: db.SettingRSIDreamerMode, Reason: reason,
		Before: map[string]any{"mode": old}, After: map[string]any{"mode": mode},
	}); err != nil {
		log.Printf("[rsi] audit dreamer mode failed: %v", err)
	}
	s.rsiDreamerStatusData(w, r)
}

func (s *Server) rsiMemoryProposalsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f db.MemoryProposalFilter
	if raw := strings.TrimSpace(q.Get("task_id")); raw != "" {
		id, err := strconvParsePositiveID(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "task_id must be a positive integer")
			return
		}
		f.TaskID = id
	}
	f.Status = strings.TrimSpace(q.Get("status"))
	switch f.Status {
	case "", db.MemoryProposalStatusPending, db.MemoryProposalStatusApplied, db.MemoryProposalStatusRejected, db.MemoryProposalStatusWithdrawn:
	default:
		writeErr(w, http.StatusBadRequest, "status must be pending, applied, rejected or withdrawn")
		return
	}
	f.Kind = strings.TrimSpace(q.Get("kind"))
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
	props, hasMore, err := pg.ListMemoryProposals(r.Context(), f, limit, beforeID)
	if err != nil {
		if errors.Is(err, db.ErrMemoryProposalInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] list memory proposals failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list memory proposals failed")
		return
	}
	resp := map[string]any{"proposals": props, "has_more": hasMore}
	if hasMore && len(props) > 0 {
		resp["next_before_id"] = props[len(props)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) rsiMemoryProposalGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid proposal id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	p, err := pg.GetMemoryProposal(r.Context(), id)
	if err != nil {
		log.Printf("[rsi] get memory proposal #%d failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "get memory proposal failed")
		return
	}
	if p == nil {
		writeErr(w, http.StatusNotFound, "memory proposal not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposal": p})
}

func (s *Server) rsiMemoryProposalAction(action db.MemoryProposalAction) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconvParsePositiveID(r.PathValue("id"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid proposal id")
			return
		}
		raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var req struct {
			Reason string `json:"reason"`
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeErr(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
		}
		reason := strings.TrimSpace(req.Reason)
		if action == db.MemoryProposalReject && reason == "" {
			writeErr(w, http.StatusBadRequest, "reason is required to reject a proposal")
			return
		}
		if utf8.RuneCountInString(reason) > 2000 {
			writeErr(w, http.StatusBadRequest, "reason must be at most 2000 characters")
			return
		}
		pg := s.rsiDB()
		if pg == nil {
			writeRSINoDB(w)
			return
		}
		updated, err := pg.ReviewMemoryProposal(r.Context(), id, action, rsiOperatorActor(), reason)
		if err != nil {
			switch {
			case errors.Is(err, db.ErrMemoryProposalNotFound):
				writeErr(w, http.StatusNotFound, "memory proposal not found")
			case errors.Is(err, db.ErrInvalidMemoryProposalTransition), errors.Is(err, db.ErrFactSupersedeForbidden):
				writeErr(w, http.StatusConflict, err.Error())
			case errors.Is(err, db.ErrMemoryProposalInvalid), errors.Is(err, db.ErrFactMemoryInvalid):
				writeErr(w, http.StatusBadRequest, err.Error())
			default:
				log.Printf("[rsi] memory proposal #%d %s failed: %v", id, action, err)
				writeErr(w, http.StatusInternalServerError, "memory proposal action failed")
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "proposal": updated})
	}
}

func (s *Server) rsiBlindspotsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f db.BlindspotFilter
	if raw := strings.TrimSpace(q.Get("task_id")); raw != "" {
		id, err := strconvParsePositiveID(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "task_id must be a positive integer")
			return
		}
		f.TaskID = id
	}
	f.Status = strings.TrimSpace(q.Get("status"))
	if f.Status != "" && !db.ValidBlindspotStatus(f.Status) {
		writeErr(w, http.StatusBadRequest, "invalid blindspot status")
		return
	}
	f.Source = strings.TrimSpace(q.Get("source"))
	f.Category = strings.TrimSpace(q.Get("category"))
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
	list, hasMore, err := pg.ListBlindspots(r.Context(), f, limit, beforeID)
	if err != nil {
		if errors.Is(err, db.ErrBlindspotInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] list blindspots failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list blindspots failed")
		return
	}
	resp := map[string]any{"blindspots": list, "has_more": hasMore}
	if hasMore && len(list) > 0 {
		resp["next_before_id"] = list[len(list)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) rsiBlindspotCreate(w http.ResponseWriter, r *http.Request) {
	raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		DedupeKey     string          `json:"dedupe_key"`
		TaskID        int64           `json:"task_id"`
		ExplorationID int64           `json:"exploration_id"`
		CompanyID     int64           `json:"company_id"`
		Source        string          `json:"source"`
		Category      string          `json:"category"`
		Summary       string          `json:"summary"`
		Detail        string          `json:"detail"`
		Evidence      json.RawMessage `json:"evidence"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.Summary) == "" {
		writeErr(w, http.StatusBadRequest, "summary is required")
		return
	}
	if req.Source == "" {
		req.Source = db.BlindspotSourceOperator
	}
	if req.Category == "" {
		req.Category = db.BlindspotCategoryGap
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	b, created, err := pg.UpsertBlindspot(r.Context(), db.BlindspotInput{
		DedupeKey: req.DedupeKey, TaskID: req.TaskID, ExplorationID: req.ExplorationID, CompanyID: req.CompanyID,
		Source: req.Source, Category: req.Category, Summary: req.Summary, Detail: req.Detail, Evidence: req.Evidence, Actor: rsiOperatorActor(),
	})
	if err != nil {
		if errors.Is(err, db.ErrBlindspotInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] create blindspot failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "create blindspot failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"blindspot": b, "created": created})
}

func (s *Server) rsiBlindspotTransition(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid blindspot id")
		return
	}
	raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if !db.ValidBlindspotStatus(status) {
		writeErr(w, http.StatusBadRequest, "status must be open, reviewed, resolved or dismissed")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	b, err := pg.TransitionBlindspot(r.Context(), id, status, rsiOperatorActor(), req.Note)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrBlindspotNotFound):
			writeErr(w, http.StatusNotFound, "blindspot not found")
		case errors.Is(err, db.ErrBlindspotInvalid):
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			log.Printf("[rsi] transition blindspot #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "transition blindspot failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blindspot": b})
}

func (s *Server) rsiMemoryHealth(w http.ResponseWriter, r *http.Request) {
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	ctx := r.Context()
	var taskID, expID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("task_id")); raw != "" {
		id, err := strconvParsePositiveID(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "task_id must be a positive integer")
			return
		}
		taskID = id
		expID, err = rsiTaskExplorationID(ctx, pg, taskID)
		if err != nil {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
	}
	health := map[string]any{}
	if expID > 0 {
		mh, err := pg.MemoryHealthForTask(ctx, taskID, expID)
		if err == nil {
			health["facts_total"] = mh.FactsTotal
			health["facts_current"] = mh.FactsCurrent
			health["facts_superseded"] = mh.FactsSuperseded
			health["facts_retracted"] = mh.FactsRetracted
			health["conflicts"] = mh.Conflicts
			health["proposals_pending"] = mh.ProposalsPending
			health["proposals_applied"] = mh.ProposalsApplied
			health["proposals_rejected"] = mh.ProposalsRejected
			health["blindspots_open"] = mh.BlindspotsOpen
			health["blindspots_total"] = mh.BlindspotsTotal
		}
	} else {
		var pending, applied, rejected, bsOpen, bsTotal int
		_ = pg.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='pending'), count(*) FILTER (WHERE status='applied'), count(*) FILTER (WHERE status='rejected') FROM rsi_memory_proposals`).Scan(&pending, &applied, &rejected)
		_ = pg.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='open'), count(*) FROM rsi_blindspots`).Scan(&bsOpen, &bsTotal)
		health["proposals_pending"] = pending
		health["proposals_applied"] = applied
		health["proposals_rejected"] = rejected
		health["blindspots_open"] = bsOpen
		health["blindspots_total"] = bsTotal
	}
	var kbActive, kbRetired, legPending, legApplied int
	_ = pg.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='active'), count(*) FILTER (WHERE status='retired') FROM kb_entries`).Scan(&kbActive, &kbRetired)
	_ = pg.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='pending'), count(*) FILTER (WHERE status='applied') FROM legislation_proposals`).Scan(&legPending, &legApplied)
	health["kb_active"] = kbActive
	health["kb_retired"] = kbRetired
	health["legislation_pending"] = legPending
	health["legislation_applied"] = legApplied
	res := s.rsiDreamerMode(ctx)
	paused, _ := s.rsiAutomationPaused(ctx)
	health["dreamer_mode"] = res.Mode
	health["automation_paused"] = paused
	writeJSON(w, http.StatusOK, map[string]any{"health": health})
}

func (s *Server) rsiKBList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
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
	entries, hasMore, err := pg.ListKBEntries(r.Context(), status, limit, beforeID)
	if err != nil {
		if errors.Is(err, db.ErrKBEntryLifecycle) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] list kb failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list kb entries failed")
		return
	}
	if qraw := strings.ToLower(strings.TrimSpace(q.Get("q"))); qraw != "" {
		filtered := entries[:0]
		for _, e := range entries {
			hay := strings.ToLower(e.Title + " " + e.Description + " " + strings.Join(e.Tags, " "))
			if strings.Contains(hay, qraw) {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}
	resp := map[string]any{"entries": entries, "has_more": hasMore}
	if hasMore && len(entries) > 0 {
		resp["next_before_id"] = entries[len(entries)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) rsiKBGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid kb id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	e, err := pg.GetKBEntry(r.Context(), id)
	if err != nil {
		log.Printf("[rsi] get kb #%d failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "get kb entry failed")
		return
	}
	if e == nil {
		writeErr(w, http.StatusNotFound, "kb entry not found")
		return
	}
	usage, _ := pg.ListKBUsage(r.Context(), id, 20)
	writeJSON(w, http.StatusOK, map[string]any{"entry": e, "usage": map[string]any{"count": e.UsageCount, "last_used_at": e.LastUsedAt, "recent": usage}})
}

func (s *Server) rsiKBLifecycle(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconvParsePositiveID(r.PathValue("id"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid kb id")
			return
		}
		raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var req struct {
			Reason string `json:"reason"`
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeErr(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
		}
		reason := strings.TrimSpace(req.Reason)
		if action == "retire" && reason == "" {
			writeErr(w, http.StatusBadRequest, "reason is required to retire a kb entry")
			return
		}
		pg := s.rsiDB()
		if pg == nil {
			writeRSINoDB(w)
			return
		}
		var entry db.KBEntry
		if action == "retire" {
			entry, err = pg.RetireKBEntry(r.Context(), id, rsiOperatorActor(), reason)
		} else {
			entry, err = pg.ReactivateKBEntry(r.Context(), id, rsiOperatorActor(), reason)
		}
		if err != nil {
			switch {
			case errors.Is(err, db.ErrKBNotFound):
				writeErr(w, http.StatusNotFound, "kb entry not found")
			case errors.Is(err, db.ErrKBEntryLifecycle):
				writeErr(w, http.StatusConflict, err.Error())
			default:
				log.Printf("[rsi] kb %s #%d failed: %v", action, id, err)
				writeErr(w, http.StatusInternalServerError, "kb lifecycle action failed")
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entry": entry})
	}
}

func (s *Server) rsiLegislationList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	switch status {
	case "", "pending", "applied", "dismissed", "expired", "rolled_back":
	default:
		writeErr(w, http.StatusBadRequest, "invalid legislation status")
		return
	}
	limit, err := parseRSILimit(q.Get("limit"), 20, 100)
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
	list, err := pg.ListLegislationProposals(r.Context(), status, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list legislation failed")
		return
	}
	if beforeID > 0 {
		filtered := list[:0]
		for _, p := range list {
			if p.ID < beforeID {
				filtered = append(filtered, p)
			}
		}
		list = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposals": list})
}

func (s *Server) rsiLegislationGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid legislation id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	p, err := pg.GetLegislationProposal(r.Context(), id)
	if err != nil {
		log.Printf("[rsi] get legislation #%d failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "get legislation failed")
		return
	}
	if p == nil {
		writeErr(w, http.StatusNotFound, "legislation proposal not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposal": p})
}

func (s *Server) rsiLegislationPatch(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid legislation id")
		return
	}
	raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		ExpiresAt json.RawMessage `json:"expires_at"`
		Reason    string          `json:"reason"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	var expiresAt *time.Time
	if len(bytes.TrimSpace(req.ExpiresAt)) > 0 && string(bytes.TrimSpace(req.ExpiresAt)) != "null" {
		var s string
		if err := json.Unmarshal(req.ExpiresAt, &s); err != nil {
			writeErr(w, http.StatusBadRequest, "expires_at must be RFC3339 or null")
			return
		}
		if strings.TrimSpace(s) != "" {
			t, perr := time.Parse(time.RFC3339, s)
			if perr != nil {
				writeErr(w, http.StatusBadRequest, "expires_at must be RFC3339 or null")
				return
			}
			expiresAt = &t
		}
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	p, err := pg.SetLegislationExpiry(r.Context(), id, expiresAt, rsiOperatorActor(), req.Reason)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "not found"):
			writeErr(w, http.StatusNotFound, "legislation proposal not found")
		case errors.Is(err, db.ErrLegislationLifecycle):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] set legislation expiry #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "set legislation expiry failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposal": p})
}

func (s *Server) rsiLegislationDismiss(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid legislation id")
		return
	}
	raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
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
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	p, err := pg.DismissLegislationProposal(r.Context(), id, rsiOperatorActor(), reason)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "not found"):
			writeErr(w, http.StatusNotFound, "legislation proposal not found")
		case errors.Is(err, db.ErrLegislationLifecycle):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] dismiss legislation #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "dismiss legislation failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposal": p})
}

func (s *Server) rsiLegislationRollback(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid legislation id")
		return
	}
	raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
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
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	p, err := pg.RollbackLegislationProposal(r.Context(), id, rsiOperatorActor(), reason)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "not found"):
			writeErr(w, http.StatusNotFound, "legislation proposal not found")
		case errors.Is(err, db.ErrLegislationLifecycle):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] rollback legislation #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "rollback legislation failed")
		}
		return
	}
	resp := map[string]any{"proposal": p}
	if p.AppliedKBID > 0 {
		if kb, kerr := pg.GetKBEntry(r.Context(), p.AppliedKBID); kerr == nil && kb != nil {
			resp["kb_entry"] = kb
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) rsiLearningsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f db.TargetLearningFilter
	for name, dst := range map[string]*int64{"task_id": &f.TaskID, "company_id": &f.CompanyID, "program_id": &f.ProgramID} {
		if raw := strings.TrimSpace(q.Get(name)); raw != "" {
			id, err := strconvParsePositiveID(raw)
			if err != nil {
				writeErr(w, http.StatusBadRequest, name+" must be a positive integer")
				return
			}
			*dst = id
		}
	}
	f.ScopeKind = strings.TrimSpace(q.Get("scope_kind"))
	f.Status = strings.TrimSpace(q.Get("status"))
	f.Host = strings.TrimSpace(q.Get("host"))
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
	list, err := pg.ListTargetLearnings(r.Context(), f, limit)
	if err != nil {
		if errors.Is(err, db.ErrTargetLearningLifecycle) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] list learnings failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list learnings failed")
		return
	}
	if beforeID > 0 {
		filtered := list[:0]
		for _, l := range list {
			if l.ID < beforeID {
				filtered = append(filtered, l)
			}
		}
		list = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"learnings": list})
}

func (s *Server) rsiLearningScope(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid learning id")
		return
	}
	raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		ScopeKind string `json:"scope_kind"`
		CompanyID int64  `json:"company_id"`
		ProgramID int64  `json:"program_id"`
		Reason    string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.ScopeKind))
	switch scope {
	case db.LearningScopeTask, db.LearningScopeCompany, db.LearningScopeProgram:
	default:
		writeErr(w, http.StatusBadRequest, "scope_kind must be task, company or program")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	l, err := pg.SetTargetLearningScope(r.Context(), id, scope, req.CompanyID, req.ProgramID, rsiOperatorActor(), strings.TrimSpace(req.Reason))
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "not found"):
			writeErr(w, http.StatusNotFound, err.Error())
		case errors.Is(err, db.ErrTargetLearningLifecycle):
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			log.Printf("[rsi] set learning scope #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "set learning scope failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"learning": l})
}

func (s *Server) rsiLearningExpire(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid learning id")
		return
	}
	raw, err := readRSIBody(r, rsiMemoryBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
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
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	l, err := pg.ExpireTargetLearningByOperator(r.Context(), id, rsiOperatorActor(), reason)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "not found"):
			writeErr(w, http.StatusNotFound, "target learning not found")
		case errors.Is(err, db.ErrTargetLearningLifecycle):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] expire learning #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "expire learning failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"learning": l})
}
