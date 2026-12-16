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

// RSI lesson/skill feedback operator HTTP surface (US5).

const rsiFeedbackBodyMaxBytes = 32 << 10

func rsiLessonView(l db.Lesson) map[string]any {
	view := map[string]any{}
	if raw, err := json.Marshal(l); err == nil {
		_ = json.Unmarshal(raw, &view)
	}
	view["usage"] = map[string]any{
		"exposures": l.ExposureCount, "used": l.Used, "outcomes": map[string]any{
			"adverse": l.AdverseCount, "improved": l.ImprovedCount,
		},
	}
	view["effectiveness"] = map[string]any{
		"feedback_score": l.FeedbackScore, "adverse": l.AdverseCount, "improved": l.ImprovedCount, "exposures": l.ExposureCount,
	}
	view["retirement"] = map[string]any{
		"status": l.Status, "retired_by": l.RetiredBy, "retired_reason": l.RetiredReason,
	}
	return view
}

// GET /api/rsi/lessons?status=&kind=&company_id=&limit=&before_id=
func (s *Server) rsiLessonsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f db.LessonListFilter
	f.Status = strings.ToLower(strings.TrimSpace(q.Get("status")))
	switch f.Status {
	case "", "candidate", "adopted", "retired":
	default:
		writeErr(w, http.StatusBadRequest, "status must be candidate, adopted or retired")
		return
	}
	f.Kind = strings.ToLower(strings.TrimSpace(q.Get("kind")))
	if f.Kind != "" && f.Kind != "positive" && f.Kind != "negative" && f.Kind != "caution" {
		writeErr(w, http.StatusBadRequest, "kind must be positive, negative or caution")
		return
	}
	if raw := strings.TrimSpace(q.Get("company_id")); raw != "" {
		id, err := strconvParsePositiveID(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "company_id must be a positive integer")
			return
		}
		f.CompanyID = id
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
	lessons, err := pg.ListLessons(r.Context(), f, limit, beforeID)
	if err != nil {
		if errors.Is(err, db.ErrLessonFeedbackInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("[rsi] list lessons failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list lessons failed")
		return
	}
	views := make([]map[string]any, 0, len(lessons))
	for _, l := range lessons {
		views = append(views, rsiLessonView(l))
	}
	writeJSON(w, http.StatusOK, map[string]any{"lessons": views})
}

func (s *Server) rsiLessonLifecycle(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconvParsePositiveID(r.PathValue("id"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid lesson id")
			return
		}
		raw, err := readRSIBody(r, rsiFeedbackBodyMaxBytes)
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
			writeErr(w, http.StatusBadRequest, "reason is required to retire a lesson")
			return
		}
		if strings.ContainsRune(reason, 0) {
			writeErr(w, http.StatusBadRequest, "reason must not contain NUL")
			return
		}
		if utf8.RuneCountInString(reason) > 500 {
			writeErr(w, http.StatusBadRequest, "reason must be at most 500 characters")
			return
		}
		pg := s.rsiDB()
		if pg == nil {
			writeRSINoDB(w)
			return
		}
		var lesson db.Lesson
		if action == "retire" {
			lesson, err = pg.RetireLesson(r.Context(), id, rsiOperatorActor(), reason)
		} else {
			lesson, err = pg.RestoreLesson(r.Context(), id, rsiOperatorActor(), reason)
		}
		if err != nil {
			switch {
			case errors.Is(err, db.ErrLessonNotFound):
				writeErr(w, http.StatusNotFound, "lesson not found")
			case errors.Is(err, db.ErrLessonFeedbackInvalid):
				writeErr(w, http.StatusConflict, err.Error())
			default:
				log.Printf("[rsi] lesson %s #%d failed: %v", action, id, err)
				writeErr(w, http.StatusInternalServerError, "lesson lifecycle action failed")
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "lesson": rsiLessonView(lesson)})
	}
}

// GET /api/rsi/skills/effectiveness?agent_key=&limit=
func (s *Server) rsiSkillEffectiveness(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	agentKey := strings.TrimSpace(q.Get("agent_key"))
	if utf8.RuneCountInString(agentKey) > 120 {
		writeErr(w, http.StatusBadRequest, "agent_key too long")
		return
	}
	limit, err := parseRSILimit(q.Get("limit"), 50, 200)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	skills, err := pg.SkillEffectivenessForOperator(r.Context(), agentKey, limit)
	if err != nil {
		log.Printf("[rsi] skill effectiveness failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "skill effectiveness failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"skills": skills})
}

// GET /api/rsi/skill-routing-decisions?task_id=&limit=&before_id=
func (s *Server) rsiSkillRoutingDecisions(w http.ResponseWriter, r *http.Request) {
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
	agentKey := strings.TrimSpace(q.Get("agent_key"))
	if utf8.RuneCountInString(agentKey) > 120 {
		writeErr(w, http.StatusBadRequest, "agent_key too long")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	decisions, hasMore, err := pg.ListSkillRoutingDecisionsForAgent(r.Context(), taskID, agentKey, limit, beforeID)
	if err != nil {
		log.Printf("[rsi] list skill routing decisions failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list skill routing decisions failed")
		return
	}
	resp := map[string]any{"decisions": decisions, "has_more": hasMore}
	if hasMore && len(decisions) > 0 {
		resp["next_before_id"] = decisions[len(decisions)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}
