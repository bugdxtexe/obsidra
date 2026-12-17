package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra/db"
)

// RSI hardening operator surface (US6): edge stats, risk tiers/classification,
// critic mode/reviews/challenge, cold-review acceptance binding.

const rsiHardeningBodyMaxBytes = 32 << 10

// criticChallengeFn is an optional model-backed critic hook; when nil the
// deterministic evidence classifier is used. Errors produce a fail-closed
// blocked verdict with no finding mutation.
type criticChallengeFn func(ctx context.Context, evidence string) (verdict, reason string, err error)

// GET /api/rsi/edge/stats?task_id=&since=&limit=
func (s *Server) rsiEdgeStats(w http.ResponseWriter, r *http.Request) {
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
	var since time.Time
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "since must be an RFC3339 timestamp")
			return
		}
		since = t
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
	cats, err := pg.EdgeStats(r.Context(), taskID, since, limit)
	if err != nil {
		log.Printf("[rsi] edge stats failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "edge stats failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"categories": cats})
}

// GET /api/rsi/risk-tiers
func (s *Server) rsiRiskTiers(w http.ResponseWriter, r *http.Request) {
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	proj, err := pg.RiskTierProjection(r.Context())
	if err != nil {
		log.Printf("[rsi] risk tiers failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "risk tiers failed")
		return
	}
	writeJSON(w, http.StatusOK, proj)
}

// POST /api/rsi/findings/{id}/risk-tier
func (s *Server) rsiFindingRiskTier(w http.ResponseWriter, r *http.Request) {
	findingID, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	raw, err := readRSIBody(r, rsiHardeningBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		RiskTier string `json:"risk_tier"`
		Reason   string `json:"reason"`
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		writeErr(w, http.StatusBadRequest, "request body is required")
		return
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	tier := strings.ToUpper(strings.TrimSpace(req.RiskTier))
	if !db.ValidRiskTier(tier) {
		writeErr(w, http.StatusBadRequest, "risk_tier must be R0, R1, R2, R3, R4 or empty")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if utf8.RuneCountInString(reason) > 500 {
		writeErr(w, http.StatusBadRequest, "reason must be at most 500 characters")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	_, applied, err := pg.SetFindingRiskTier(r.Context(), findingID, tier, reason, rsiOperatorActor())
	if err != nil {
		if errors.Is(err, db.ErrRiskTierInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		log.Printf("[rsi] risk tier classify #%d failed: %v", findingID, err)
		writeErr(w, http.StatusInternalServerError, "risk tier classification failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "finding_id": findingID, "risk_tier": applied})
}

// GET /api/rsi/critic/mode
func (s *Server) rsiCriticModeGet(w http.ResponseWriter, r *http.Request) {
	if s.rsiDB() == nil {
		writeRSINoDB(w)
		return
	}
	res := s.rsiCriticMode(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"mode": res.Mode, "effective_mode": res.Mode, "source": res.Source})
}

// POST /api/rsi/findings/{id}/counterevidence durably records operator
// counterevidence against a finding; the critic sweeper picks it up as a
// counterevidence trigger once per evidence version. It never mutates finding
// status directly.
func (s *Server) rsiFindingCounterevidence(w http.ResponseWriter, r *http.Request) {
	findingID, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	raw, err := readRSIBody(r, rsiHardeningBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		writeErr(w, http.StatusBadRequest, "request body is required")
		return
	}
	var req struct {
		Reason   string `json:"reason"`
		Evidence string `json:"evidence"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	note := strings.TrimSpace(strings.TrimSpace(req.Reason) + " " + strings.TrimSpace(req.Evidence))
	if note == "" || strings.ContainsRune(note, 0) || utf8.RuneCountInString(note) > 1000 {
		writeErr(w, http.StatusBadRequest, "reason or evidence is required (control-free, at most 1000 characters)")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	actor := rsiOperatorActor()
	eventID, err := pg.RecordFindingCounterevidence(r.Context(), findingID, note, actor)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrCriticInvalid):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, sql.ErrNoRows):
			writeErr(w, http.StatusNotFound, "finding not found")
		default:
			log.Printf("[rsi] counterevidence finding #%d failed: %v", findingID, err)
			writeErr(w, http.StatusInternalServerError, "record counterevidence failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "finding_id": findingID, "event_id": eventID})
}

// PUT /api/rsi/critic/mode
func (s *Server) rsiCriticModePut(w http.ResponseWriter, r *http.Request) {
	raw, err := readRSIBody(r, rsiHardeningBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Mode   string `json:"mode"`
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
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case db.RSICriticModeOff, db.RSICriticModeShadow, db.RSICriticModeOn:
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
	if _, err := pg.SetRSIModeSettingAudited(r.Context(), db.SettingRSICriticMode, mode, rsiOperatorActor(), reason, "critic.mode.set"); err != nil {
		log.Printf("[rsi] set critic mode failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "set critic mode failed")
		return
	}
	res := s.rsiCriticMode(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"mode": mode, "effective_mode": res.Mode, "source": res.Source})
}

// GET /api/rsi/critic/reviews?finding_id=&limit=&before_id=
func (s *Server) rsiCriticReviewsList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var findingID int64
	if raw := strings.TrimSpace(q.Get("finding_id")); raw != "" {
		id, err := strconvParsePositiveID(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "finding_id must be a positive integer")
			return
		}
		findingID = id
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
	reviews, hasMore, err := pg.ListCriticReviews(r.Context(), findingID, limit, beforeID)
	if err != nil {
		log.Printf("[rsi] list critic reviews failed: %v", err)
		writeErr(w, http.StatusInternalServerError, "list critic reviews failed")
		return
	}
	resp := map[string]any{"reviews": reviews, "has_more": hasMore}
	if hasMore && len(reviews) > 0 {
		resp["next_before_id"] = reviews[len(reviews)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/rsi/findings/{id}/challenge
func (s *Server) rsiFindingChallenge(w http.ResponseWriter, r *http.Request) {
	findingID, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	raw, err := readRSIBody(r, rsiHardeningBodyMaxBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Reason   string `json:"reason"`
		Evidence string `json:"evidence"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	reason := strings.TrimSpace(req.Reason)
	if strings.ContainsRune(reason, 0) || utf8.RuneCountInString(reason) > 500 {
		writeErr(w, http.StatusBadRequest, "reason must be control-free and at most 500 characters")
		return
	}
	evidenceText := strings.TrimSpace(req.Evidence)
	if utf8.RuneCountInString(evidenceText) > 8000 {
		evidenceText = string([]rune(evidenceText)[:8000])
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	modeRes := s.rsiCriticMode(r.Context())
	if modeRes.Mode == db.RSICriticModeOff {
		// F8: off-mode is refused before loading finding details (403, not 404).
		writeErr(w, http.StatusForbidden, "critic is off")
		return
	}
	f, err := pg.GetFinding(findingID)
	if err != nil {
		log.Printf("[rsi] critic challenge load finding #%d failed: %v", findingID, err)
		writeErr(w, http.StatusInternalServerError, "load finding failed")
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	// Untrusted evidence is framed with delimiters and never interpolated into
	// instructions; only bounded fields are persisted as review evidence.
	evidenceMap := map[string]any{
		"trigger": "operator", "reason": reason, "evidence_version": f.EvidenceVersion,
		"finding_id": f.ID, "severity": f.Severity, "status": f.Status,
		"vuln_class": f.VulnClass, "evidence_text": evidenceText,
	}
	promptEvidence := db.CriticPromptEvidence(evidenceMap)
	_ = promptEvidence
	verdict, critiqueReason := db.ClassifyCriticVerdict(strings.ToLower(evidenceText + " " + reason))
	if modeRes.Mode == db.RSICriticModeOn && s.criticChallengeFn == nil {
		// F1: on-mode transitions require a wired evidence-grounded critic; without
		// one, fail closed rather than drive mutations from keyword heuristics.
		verdict, critiqueReason = db.CriticVerdictBlocked, "provider_unconfigured: critic provider not wired for on-mode; failing closed"
	} else if s.criticChallengeFn != nil {
		v, rr, cerr := s.criticChallengeFn(r.Context(), promptEvidence)
		if cerr != nil {
			verdict, critiqueReason = db.CriticVerdictBlocked, "provider_error: critic invocation failed; failing closed"
		} else {
			verdict, critiqueReason = strings.ToLower(strings.TrimSpace(v)), strings.TrimSpace(rr)
		}
	}
	switch verdict {
	case db.CriticVerdictUpheld, db.CriticVerdictDowngrade, db.CriticVerdictOverturn, db.CriticVerdictBlocked:
	default:
		verdict, critiqueReason = db.CriticVerdictBlocked, "malformed critic verdict; failing closed"
	}
	if len(critiqueReason) > 2000 {
		critiqueReason = critiqueReason[:2000]
	}
	previous := f.Status
	expectedNew := previous
	if modeRes.Mode == db.RSICriticModeOn {
		switch verdict {
		case db.CriticVerdictDowngrade:
			expectedNew = db.FindingNeedsReview
		case db.CriticVerdictOverturn:
			expectedNew = db.FindingFalsePositive
		}
	}
	review, created, err := pg.RecordCriticReview(r.Context(), db.CriticReviewInput{
		FindingID: findingID, Trigger: db.CriticTriggerOperator, EvidenceVersion: f.EvidenceVersion,
		Verdict: verdict, PreviousStatus: previous, NewStatus: expectedNew, Evidence: evidenceMap,
		Reason: critiqueReason, Actor: rsiOperatorActor(), Mode: modeRes.Mode,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "finding not found")
			return
		}
		log.Printf("[rsi] record critic review #%d failed: %v", findingID, err)
		writeErr(w, http.StatusInternalServerError, "record critic review failed")
		return
	}
	newStatus := previous
	if created && modeRes.Mode == db.RSICriticModeOn && (verdict == db.CriticVerdictDowngrade || verdict == db.CriticVerdictOverturn) {
		_, ns, _, aerr := pg.ApplyCriticFindingTransition(r.Context(), findingID, verdict, critiqueReason, rsiOperatorActor())
		if aerr != nil {
			log.Printf("[rsi] apply critic transition #%d failed: %v", findingID, aerr)
			writeErr(w, http.StatusInternalServerError, "apply critic verdict failed")
			return
		}
		newStatus = ns
	}
	f, _ = pg.GetFinding(findingID)
	findingView := map[string]any{"id": findingID}
	if f != nil {
		tier, _ := pg.FindingRiskTier(r.Context(), findingID)
		findingView = map[string]any{"id": f.ID, "status": f.Status, "severity": f.Severity, "verification_status": f.Verification, "risk_tier": tier}
	}
	writeJSON(w, http.StatusOK, map[string]any{"review": review, "finding": findingView, "mode": modeRes.Mode, "new_status": newStatus, "idempotent_replay": !created})
}

// GET /api/rsi/findings/{id}/acceptance
func (s *Server) rsiFindingAcceptance(w http.ResponseWriter, r *http.Request) {
	findingID, err := strconvParsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	pg := s.rsiDB()
	if pg == nil {
		writeRSINoDB(w)
		return
	}
	f, err := pg.GetFinding(findingID)
	if err != nil {
		log.Printf("[rsi] acceptance load finding #%d failed: %v", findingID, err)
		writeErr(w, http.StatusInternalServerError, "load finding failed")
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	binding, err := pg.GetColdAcceptanceBinding(r.Context(), findingID)
	if err != nil {
		log.Printf("[rsi] acceptance binding #%d failed: %v", findingID, err)
		writeErr(w, http.StatusInternalServerError, "acceptance binding failed")
		return
	}
	reviews, _, err := pg.ListCriticReviews(r.Context(), findingID, 20, 0)
	if err != nil {
		reviews = []db.CriticReview{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"finding_id": findingID, "evidence_version": f.EvidenceVersion,
		"acceptance": binding, "reviews": reviews,
	})
}
