package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"obsidra/db"
)

func TestRSIHardeningHandlersValidateBeforeDB(t *testing.T) {
	s := &Server{}
	if rec := rsiMemoryCall(s.rsiEdgeStats, http.MethodGet, "/api/rsi/edge/stats?task_id=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("edge bad task = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiEdgeStats, http.MethodGet, "/api/rsi/edge/stats?since=yesterday", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("edge bad since = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiEdgeStats, http.MethodGet, "/api/rsi/edge/stats", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("edge no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiRiskTiers, http.MethodGet, "/api/rsi/risk-tiers", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("risk tiers no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiFindingRiskTier, http.MethodPost, "/api/rsi/findings/abc/risk-tier", `{"risk_tier":"R1"}`, map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("risk-tier bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiFindingRiskTier, http.MethodPost, "/api/rsi/findings/1/risk-tier", ``, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("risk-tier empty body = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiFindingRiskTier, http.MethodPost, "/api/rsi/findings/1/risk-tier", `{"risk_tier":"R9"}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("risk-tier bad tier = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiFindingRiskTier, http.MethodPost, "/api/rsi/findings/1/risk-tier", `{"risk_tier":"R2","reason":"x"}`, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("risk-tier no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiCriticModePut, http.MethodPut, "/api/rsi/critic/mode", `{"mode":"bogus"}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("critic mode bad = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiCriticModePut, http.MethodPut, "/api/rsi/critic/mode", ``, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("critic mode empty = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiCriticModePut, http.MethodPut, "/api/rsi/critic/mode", `{"mode":"on"}`, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("critic mode no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiCriticReviewsList, http.MethodGet, "/api/rsi/critic/reviews?finding_id=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("reviews bad finding = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiCriticReviewsList, http.MethodGet, "/api/rsi/critic/reviews", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("reviews no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, "/api/rsi/findings/abc/challenge", `{}`, map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("challenge bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, "/api/rsi/findings/1/challenge", `{"reason":"`+strings.Repeat("x", 501)+`"}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("challenge long reason = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, "/api/rsi/findings/1/challenge", `{"reason":"check"}`, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("challenge no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiFindingAcceptance, http.MethodGet, "/api/rsi/findings/abc/acceptance", "", map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("acceptance bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiFindingAcceptance, http.MethodGet, "/api/rsi/findings/1/acceptance", "", map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("acceptance no DB = %d", rec.Code)
	}
}

func TestRSIHardeningEndpointsWithDB(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	t.Setenv("OBSIDRA_CRITIC", "")
	_, _ = pg.ExecContext(ctx, `DELETE FROM settings WHERE key=$1`, db.SettingRSICriticMode)
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key=$1`, db.SettingRSICriticMode)
	})
	task, err := pg.CreateTask("hardening endpoint task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "cross tenant export", "high", "summary", "evidence text", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })

	// Edge stats endpoint reflects recorded edge classifications.
	if _, _, _, _, err := pg.Assets().RecordSurfaceAccessEdge(ctx, task.ID, "api.lab.local", "/export", db.EdgeInput{StatusCode: 429, RetryAfter: "5"}, ""); err != nil {
		t.Fatal(err)
	}
	rec := rsiMemoryCall(s.rsiEdgeStats, http.MethodGet, fmt.Sprintf("/api/rsi/edge/stats?task_id=%d", task.ID), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"category":"rate_limit"`) || !strings.Contains(rec.Body.String(), `"rule_ids"`) {
		t.Fatalf("edge stats = %d body=%s", rec.Code, rec.Body.String())
	}

	// Risk tiers: definitions + counts, classification valid/invalid/404, audit/events.
	rec = rsiMemoryCall(s.rsiRiskTiers, http.MethodGet, "/api/rsi/risk-tiers", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"advisory_only":true`) || !strings.Contains(rec.Body.String(), `"R0"`) || !strings.Contains(rec.Body.String(), `"R4"`) {
		t.Fatalf("risk tiers = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiFindingRiskTier, http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/risk-tier", fid), `{"risk_tier":"R3","reason":"confirmed impact"}`, map[string]string{"id": fmt.Sprint(fid)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"risk_tier":"R3"`) {
		t.Fatalf("classify finding = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := rsiMemoryCall(s.rsiFindingRiskTier, http.MethodPost, "/api/rsi/findings/99999999/risk-tier", `{"risk_tier":"R1"}`, map[string]string{"id": "99999999"}); rec.Code != http.StatusNotFound {
		t.Fatalf("classify missing = %d", rec.Code)
	}
	audits, _, _ := pg.ListRSIAudit(ctx, db.RSIAuditFilter{ObjectKind: "finding", ObjectID: fmt.Sprint(fid)})
	foundTierAudit := false
	for _, a := range audits {
		if a.Action == "finding.risk_tier.set" {
			foundTierAudit = true
		}
	}
	if !foundTierAudit {
		t.Fatalf("risk tier audit missing: %+v", audits)
	}

	// Critic mode lifecycle: default shadow, validation, atomic audit.
	rec = rsiMemoryCall(s.rsiCriticModeGet, http.MethodGet, "/api/rsi/critic/mode", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode":"shadow"`) {
		t.Fatalf("default critic mode = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiCriticModePut, http.MethodPut, "/api/rsi/critic/mode", `{"mode":"off","reason":"pause critic"}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode":"off"`) {
		t.Fatalf("set critic off = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/challenge", fid), `{"reason":"review"}`, map[string]string{"id": fmt.Sprint(fid)}); rec.Code != http.StatusForbidden {
		t.Fatalf("challenge while off = %d body=%s", rec.Code, rec.Body.String())
	}
	audits, _, _ = pg.ListRSIAudit(ctx, db.RSIAuditFilter{ObjectKind: "setting", ObjectID: db.SettingRSICriticMode})
	foundModeAudit := false
	for _, a := range audits {
		if a.Action == "critic.mode.set" && a.Actor == "obsidra" && a.Reason == "pause critic" {
			foundModeAudit = true
		}
	}
	if !foundModeAudit {
		t.Fatalf("critic mode audit missing: %+v", audits)
	}
	// Shadow: records upheld, no finding mutation; replay is idempotent.
	rec = rsiMemoryCall(s.rsiCriticModePut, http.MethodPut, "/api/rsi/critic/mode", `{"mode":"shadow"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("set critic shadow = %d", rec.Code)
	}
	rec = rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/challenge", fid), `{"reason":"operator review","evidence":"current proof stands"}`, map[string]string{"id": fmt.Sprint(fid)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"verdict":"upheld"`) || !strings.Contains(rec.Body.String(), `"idempotent_replay":false`) || !strings.Contains(rec.Body.String(), `"status":"pending"`) {
		t.Fatalf("shadow challenge = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/challenge", fid), `{"reason":"second shadow challenge","evidence":"different"}`, map[string]string{"id": fmt.Sprint(fid)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"idempotent_replay":false`) {
		t.Fatalf("operator challenge appends history = %d body=%s", rec.Code, rec.Body.String())
	}
	f, _ := pg.GetFinding(fid)
	if f.Status != db.FindingPending {
		t.Fatalf("shadow challenge mutated status: %s", f.Status)
	}
	// On mode: overturn applies false_positive + audit; provider failure blocks closed.
	rec = rsiMemoryCall(s.rsiCriticModePut, http.MethodPut, "/api/rsi/critic/mode", `{"mode":"on"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("set critic on = %d", rec.Code)
	}
	// F1 (slice-6 review): on-mode requires a wired critic provider; absent one the
	// challenge fails closed with blocked and no finding mutation.
	rec = rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/challenge", fid), `{"reason":"counterevidence","evidence":"replay falsified the original claim"}`, map[string]string{"id": fmt.Sprint(fid)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"verdict":"blocked"`) || !strings.Contains(rec.Body.String(), "provider_unconfigured") || !strings.Contains(rec.Body.String(), `"status":"pending"`) {
		t.Fatalf("on-mode without provider = %d body=%s", rec.Code, rec.Body.String())
	}
	oldHook := s.criticChallengeFn
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		return db.CriticVerdictOverturn, "counterevidence falsifies finding", nil
	}
	rec = rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/challenge", fid), `{"reason":"counterevidence","evidence":"second replay falsified the original claim"}`, map[string]string{"id": fmt.Sprint(fid)})
	s.criticChallengeFn = oldHook
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"verdict":"overturn"`) || !strings.Contains(rec.Body.String(), `"status":"false_positive"`) || !strings.Contains(rec.Body.String(), `"idempotent_replay":false`) {
		t.Fatalf("on-mode overturn = %d body=%s", rec.Code, rec.Body.String())
	}
	// F2: identical operator challenge replay is idempotent (no second transition).
	s.criticChallengeFn = func(context.Context, string) (string, string, error) {
		return db.CriticVerdictOverturn, "counterevidence falsifies finding", nil
	}
	rec = rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/challenge", fid), `{"reason":"counterevidence","evidence":"second replay falsified the original claim"}`, map[string]string{"id": fmt.Sprint(fid)})
	s.criticChallengeFn = oldHook
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"idempotent_replay":true`) {
		t.Fatalf("operator replay idempotency = %d body=%s", rec.Code, rec.Body.String())
	}
	f, _ = pg.GetFinding(fid)
	if f.Status != db.FindingFalsePositive {
		t.Fatalf("on-mode overturn status = %s", f.Status)
	}
	rec = rsiMemoryCall(s.rsiCriticReviewsList, http.MethodGet, fmt.Sprintf("/api/rsi/critic/reviews?finding_id=%d", fid), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"verdict":"overturn"`) || !strings.Contains(rec.Body.String(), `"verdict":"upheld"`) {
		t.Fatalf("reviews list = %d body=%s", rec.Code, rec.Body.String())
	}
	// Provider failure -> blocked fail-closed, no mutation.
	fid2, _ := pg.AddFinding(task.ID, 0, "xss", "provider failure finding", "medium", "summary", "evidence", "worker", nil)
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid2) })
	oldFn := s.criticChallengeFn
	s.criticChallengeFn = func(context.Context, string) (string, string, error) { return "", "", errors.New("provider down") }
	rec = rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/challenge", fid2), `{"reason":"provider test"}`, map[string]string{"id": fmt.Sprint(fid2)})
	s.criticChallengeFn = oldFn
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"verdict":"blocked"`) || !strings.Contains(rec.Body.String(), `"status":"pending"`) || !strings.Contains(rec.Body.String(), "provider_error") {
		t.Fatalf("provider failure challenge = %d body=%s", rec.Code, rec.Body.String())
	}
	f2, _ := pg.GetFinding(fid2)
	if f2.Status != db.FindingPending {
		t.Fatalf("blocked challenge mutated finding: %s", f2.Status)
	}
	// Acceptance endpoint exposes binding + reviews.
	rec = rsiMemoryCall(s.rsiFindingAcceptance, http.MethodGet, fmt.Sprintf("/api/rsi/findings/%d/acceptance", fid), "", map[string]string{"id": fmt.Sprint(fid)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"acceptance"`) || !strings.Contains(rec.Body.String(), `"reviews"`) {
		t.Fatalf("acceptance endpoint = %d body=%s", rec.Code, rec.Body.String())
	}
	var acc struct {
		Acceptance db.ColdAcceptanceBinding `json:"acceptance"`
		Reviews    []db.CriticReview        `json:"reviews"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &acc); err != nil || acc.Acceptance.FindingID != fid || len(acc.Reviews) == 0 {
		t.Fatalf("acceptance payload = %s err=%v", rec.Body.String(), err)
	}
}
