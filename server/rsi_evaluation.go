package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"unicode/utf8"

	"obsidra/db"
)

// RSI strategy evaluation/version/target/rollback HTTP handlers (US2).
// Additive operator endpoints; existing transition/benchmark endpoints keep
// their shapes (with additive activation/rollback fields).

const rsiRollbackBodyMaxBytes = 64 << 10

// GET /api/rsi/strategy-versions?target=&limit=&before_id=
func (s *Server) rsiStrategyVersionList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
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
	versions, hasMore, err := pg.ListStrategyVersions(r.Context(), strings.TrimSpace(q.Get("target")), limit, beforeID)
	if err != nil {
		if errors.Is(err, db.ErrInvalidStrategyVersion) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] list strategy versions failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list strategy versions failed")
		return
	}
	resp := map[string]any{"versions": versions, "has_more": hasMore}
	if hasMore && len(versions) > 0 {
		resp["next_before_id"] = versions[len(versions)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

// GET /api/rsi/strategy-versions/{id}
func (s *Server) rsiStrategyVersionGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid strategy version id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	v, err := pg.GetStrategyVersion(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrStrategyVersionNotFound) {
			writeErr(w, http.StatusNotFound, "strategy version not found")
			return
		}
		log.Printf("[rsi] get strategy version #%d failed: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "get strategy version failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": v})
}

// GET /api/rsi/targets
func (s *Server) rsiTargetList(w http.ResponseWriter, r *http.Request) {
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	targets, err := pg.ListStrategyTargets(r.Context())
	if err != nil {
		log.Printf("[rsi] list strategy targets failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list strategy targets failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

// PUT /api/rsi/targets/{target}/rollback-policy
func (s *Server) rsiTargetRollbackPolicy(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.PathValue("target"))
	if err := db.ValidateStrategyTarget(target); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid strategy target")
		return
	}
	raw, err := readRSIBody(r, rsiRollbackBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		RollbackPolicy json.RawMessage `json:"rollback_policy"`
		Reason         string          `json:"reason"`
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		req.RollbackPolicy = json.RawMessage(`{}`)
	} else if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(bytes.TrimSpace(req.RollbackPolicy)) == 0 {
		req.RollbackPolicy = json.RawMessage(`{}`)
	}
	if _, _, perr := db.NormalizeRollbackPolicy(req.RollbackPolicy); perr != nil {
		writeErr(w, http.StatusBadRequest, perr.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	t, err := pg.SetRollbackPolicy(r.Context(), target, req.RollbackPolicy, rsiOperatorActor(), strings.TrimSpace(req.Reason))
	if err != nil {
		switch {
		case errors.Is(err, db.ErrInvalidRollback):
			writeErr(w, http.StatusBadRequest, err.Error())
		default:
			log.Printf("[rsi] set rollback policy for %q failed: %v", target, err)
			writeErr(w, http.StatusInternalServerError, "set rollback policy failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"target": t})
}

// GET /api/rsi/targets/{target}/activations?limit=
func (s *Server) rsiTargetActivations(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.PathValue("target"))
	if err := db.ValidateStrategyTarget(target); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid strategy target")
		return
	}
	limit, err := parseRSILimit(r.URL.Query().Get("limit"), rsiEvalListDefault, rsiEvalListMax)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	acts, err := pg.ListStrategyActivations(r.Context(), target, limit)
	if err != nil {
		if errors.Is(err, db.ErrInvalidStrategyVersion) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] list activations for %q failed: %v", target, err)
		writeErr(w, http.StatusInternalServerError, "list activations failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"activations": acts})
}

// GET /api/rsi/rollbacks?target=&limit=&before_id=
func (s *Server) rsiRollbackList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := parseRSILimit(q.Get("limit"), rsiRollbackListDefault, rsiRollbackListMax)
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
	rollbacks, hasMore, err := pg.ListStrategyRollbacks(r.Context(), strings.TrimSpace(q.Get("target")), limit, beforeID)
	if err != nil {
		if errors.Is(err, db.ErrInvalidRollback) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] list rollbacks failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list rollbacks failed")
		return
	}
	resp := map[string]any{"rollbacks": rollbacks, "has_more": hasMore}
	if hasMore && len(rollbacks) > 0 {
		resp["next_before_id"] = rollbacks[len(rollbacks)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/rsi/rollbacks/{id}/retry
func (s *Server) rsiRollbackRetry(w http.ResponseWriter, r *http.Request) {
	id, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid rollback id")
		return
	}
	raw, err := readRSIBody(r, rsiRollbackBodyMaxBytes)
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
	if utf8.RuneCountInString(reason) > 2000 {
		writeErr(w, http.StatusBadRequest, "reason must be at most 2000 characters")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	rb, err := pg.RetryRollback(r.Context(), id, rsiOperatorActor(), reason)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrRollbackNotFound):
			writeErr(w, http.StatusNotFound, "strategy rollback not found")
		case errors.Is(err, db.ErrInvalidRollback):
			writeErr(w, http.StatusConflict, err.Error())
		case errors.Is(err, db.ErrRollbackVerification):
			// Failed retry is recorded; surface the new failed row too.
			if rb.ID > 0 {
				writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "rollback": rb})
			} else {
				writeErr(w, http.StatusConflict, err.Error())
			}
		case errors.Is(err, db.ErrStrategyTargetChanged), errors.Is(err, db.ErrAutoRollbackAlreadyApplied):
			writeErr(w, http.StatusConflict, err.Error())
		case errors.Is(err, db.ErrNothingToRollback), errors.Is(err, db.ErrStrategyTargetNotFound):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] retry rollback #%d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "retry rollback failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rollback": rb})
}

// POST /api/rsi/targets/{target}/rollback
func (s *Server) rsiTargetRollback(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.PathValue("target"))
	if err := db.ValidateStrategyTarget(target); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid strategy target")
		return
	}
	raw, err := readRSIBody(r, rsiRollbackBodyMaxBytes)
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
	if utf8.RuneCountInString(reason) > 2000 {
		writeErr(w, http.StatusBadRequest, "reason must be at most 2000 characters")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	rb, tgt, act, err := pg.RollbackTarget(r.Context(), target, db.RollbackTriggerOperator, rsiOperatorActor(), reason, map[string]any{"operator_reason": reason})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrInvalidRollback):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, db.ErrRollbackVerification):
			// Failed rollback is recorded; surface the failed rollback row too.
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "rollback": rb})
		case errors.Is(err, db.ErrNothingToRollback), errors.Is(err, db.ErrStrategyTargetNotFound),
			errors.Is(err, db.ErrStrategyTargetChanged), errors.Is(err, db.ErrAutoRollbackAlreadyApplied):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			log.Printf("[rsi] rollback target %q failed: %v", target, err)
			writeErr(w, http.StatusInternalServerError, "rollback strategy target failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "target": tgt, "rollback": rb, "activation": act})
}
