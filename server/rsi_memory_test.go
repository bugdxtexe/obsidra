package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

func rsiMemoryCall(fn func(http.ResponseWriter, *http.Request), method, path, body string, vals map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range vals {
		req.SetPathValue(k, v)
	}
	rec := httptest.NewRecorder()
	fn(rec, req)
	return rec
}

func TestRSIMemoryHandlersValidateBeforeDB(t *testing.T) {
	s := &Server{}
	// Dreamer status works without DB; mutations fail closed.
	if rec := rsiMemoryCall(s.rsiDreamerStatus, http.MethodGet, "/api/rsi/dreamer", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode"`) {
		t.Fatalf("dreamer status no DB = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := rsiMemoryCall(s.rsiDreamerSetMode, http.MethodPut, "/api/rsi/dreamer/mode", `{"mode":"bogus"}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad dreamer mode = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiDreamerSetMode, http.MethodPut, "/api/rsi/dreamer/mode", `{"mode":"shadow"}`, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("dreamer mode no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiMemoryProposalsList, http.MethodGet, "/api/rsi/memory/proposals?task_id=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("proposals bad task_id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiMemoryProposalsList, http.MethodGet, "/api/rsi/memory/proposals?status=bogus", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("proposals bad status = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiMemoryProposalsList, http.MethodGet, "/api/rsi/memory/proposals", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("proposals no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiMemoryProposalGet, http.MethodGet, "/api/rsi/memory/proposals/abc", "", map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("proposal get bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiMemoryProposalGet, http.MethodGet, "/api/rsi/memory/proposals/1", "", map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("proposal get no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiMemoryProposalAction(db.MemoryProposalReject), http.MethodPost, "/api/rsi/memory/proposals/1/reject", `{}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("reject without reason = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiMemoryProposalAction(db.MemoryProposalApprove), http.MethodPost, "/api/rsi/memory/proposals/1/approve", `{"reason":"ok"}`, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("approve no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiBlindspotsList, http.MethodGet, "/api/rsi/blindspots?status=bogus", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("blindspots bad status = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiBlindspotsList, http.MethodGet, "/api/rsi/blindspots", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("blindspots no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiBlindspotCreate, http.MethodPost, "/api/rsi/blindspots", `{"summary":"  "}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("blindspot create empty summary = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiBlindspotCreate, http.MethodPost, "/api/rsi/blindspots", `{"summary":"gap"}`, nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("blindspot create no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiBlindspotTransition, http.MethodPost, "/api/rsi/blindspots/1/transition", `{"status":"bogus"}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("blindspot transition bad status = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiBlindspotTransition, http.MethodPost, "/api/rsi/blindspots/1/transition", `{"status":"reviewed"}`, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("blindspot transition no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiMemoryHealth, http.MethodGet, "/api/rsi/memory/health", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("health no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiKBList, http.MethodGet, "/api/rsi/kb?limit=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("kb list bad limit = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiKBList, http.MethodGet, "/api/rsi/kb", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("kb list no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiKBGet, http.MethodGet, "/api/rsi/kb/abc", "", map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("kb get bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiKBLifecycle("retire"), http.MethodPost, "/api/rsi/kb/1/retire", `{}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("kb retire missing reason = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiKBLifecycle("retire"), http.MethodPost, "/api/rsi/kb/1/retire", `{"reason":"old"}`, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("kb retire no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLegislationList, http.MethodGet, "/api/rsi/legislation?status=bogus", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("legislation bad status = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLegislationPatch, http.MethodPatch, "/api/rsi/legislation/1", `{"expires_at":"not-a-time"}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("legislation bad expiry = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLegislationDismiss, http.MethodPost, "/api/rsi/legislation/1/dismiss", `{}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("legislation dismiss missing reason = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLegislationRollback, http.MethodPost, "/api/rsi/legislation/1/rollback", `{}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("legislation rollback missing reason = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLegislationList, http.MethodGet, "/api/rsi/legislation", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("legislation list no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLearningsList, http.MethodGet, "/api/rsi/learnings?company_id=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("learnings bad filter = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLearningScope, http.MethodPost, "/api/rsi/learnings/1/scope", `{"scope_kind":"bogus"}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("learning scope bad kind = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLearningExpire, http.MethodPost, "/api/rsi/learnings/1/expire", `{}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("learning expire missing reason = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLearningsList, http.MethodGet, "/api/rsi/learnings", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("learnings list no DB = %d", rec.Code)
	}
}

func TestRSIMemoryEndpointsWithDB(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	t.Setenv("OBSIDRA_DREAMER", "")
	t.Setenv("OBSIDRA_CRITIC", "")
	rsiCleanupSetting(t, pg, db.SettingRSIDreamerMode)
	rsiCleanupSetting(t, pg, db.SettingRSIAutomationPaused)

	// Dreamer mode setting + global pause effect.
	rec := rsiMemoryCall(s.rsiDreamerSetMode, http.MethodPut, "/api/rsi/dreamer/mode", `{"mode":"shadow","reason":"fixture"}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"effective_mode":"shadow"`) || !strings.Contains(rec.Body.String(), `"source":"setting"`) {
		t.Fatalf("set dreamer mode = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := rsiMemoryCall(s.rsiDreamerSetMode, http.MethodPut, "/api/rsi/dreamer/mode", `{"mode":"bogus"}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("set bad mode = %d", rec.Code)
	}
	if err := pg.SetSetting(db.SettingRSIAutomationPaused, "true"); err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiDreamerStatus, http.MethodGet, "/api/rsi/dreamer", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"effective_mode":"off"`) || !strings.Contains(rec.Body.String(), `"paused":true`) {
		t.Fatalf("paused dreamer status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := s.effectiveDreamerMode(ctx); got != "off" {
		t.Fatalf("effectiveDreamerMode paused = %q, want off", got)
	}
	_ = pg.SetSetting(db.SettingRSIAutomationPaused, "false")
	if got := s.effectiveDreamerMode(ctx); got != "shadow" {
		t.Fatalf("effectiveDreamerMode unpaused = %q, want shadow", got)
	}
	_ = pg.SetSetting(db.SettingRSIDreamerMode, "off")

	// Create a task + exploration for proposal/blindspot/health tests.
	task, err := pg.CreateTask("rsi memory endpoints", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	// Blindspots: create + dedupe + transition.
	// T130: inject a synthetic sentinel into DB settings; operator responses must not echo it.
	_ = pg.SetSetting("rsi_test_sentinel", "SENTINEL_MEMORY_SECRET_130")
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key='rsi_test_sentinel'`)
	})
	rec = rsiMemoryCall(s.rsiBlindspotCreate, http.MethodPost, "/api/rsi/blindspots",
		fmt.Sprintf(`{"summary":"missing replay evidence","category":"missing_evidence","task_id":%d}`, task.ID), nil)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"occurrences":1`) {
		t.Fatalf("blindspot create = %d body=%s", rec.Code, rec.Body.String())
	}
	rsiAssertNoSentinel(t, rec.Body.String(), "SENTINEL_MEMORY_SECRET_130")
	var bsOut struct {
		Blindspot db.Blindspot `json:"blindspot"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bsOut)
	if bsOut.Blindspot.ID == 0 {
		t.Fatalf("blindspot decode = %s", rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiBlindspotCreate, http.MethodPost, "/api/rsi/blindspots",
		fmt.Sprintf(`{"summary":"missing replay evidence","category":"missing_evidence","task_id":%d}`, task.ID), nil)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"occurrences":2`) {
		t.Fatalf("blindspot dedupe = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiBlindspotsList, http.MethodGet, fmt.Sprintf("/api/rsi/blindspots?task_id=%d", task.ID), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"missing replay evidence"`) {
		t.Fatalf("blindspot list = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiBlindspotTransition, http.MethodPost, fmt.Sprintf("/api/rsi/blindspots/%d/transition", bsOut.Blindspot.ID),
		`{"status":"resolved","note":"replayed"}`, map[string]string{"id": fmt.Sprint(bsOut.Blindspot.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"resolved"`) {
		t.Fatalf("blindspot transition = %d body=%s", rec.Code, rec.Body.String())
	}

	// Proposals: create, approve (fact), reject (retract), withdraw.
	rawPayload := json.RawMessage(fmt.Sprintf(`{"summary":"dreamer inferred claim %d","claim_key":"dreamer inferred claim %d"}`, time.Now().UnixNano(), time.Now().UnixNano()))
	p1, _, err := pg.CreateMemoryProposal(ctx, db.MemoryProposalInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Kind: "fact", Payload: rawPayload})
	if err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiMemoryProposalsList, http.MethodGet, fmt.Sprintf("/api/rsi/memory/proposals?task_id=%d&status=pending", task.ID), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fmt.Sprintf(`"id":%d`, p1.ID)) {
		t.Fatalf("proposal list = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiMemoryProposalGet, http.MethodGet, fmt.Sprintf("/api/rsi/memory/proposals/%d", p1.ID), "", map[string]string{"id": fmt.Sprint(p1.ID)})
	if rec.Code != http.StatusOK {
		t.Fatalf("proposal get = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiMemoryProposalAction(db.MemoryProposalApprove), http.MethodPost, fmt.Sprintf("/api/rsi/memory/proposals/%d/approve", p1.ID), `{"reason":"reviewed"}`, map[string]string{"id": fmt.Sprint(p1.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"applied"`) {
		t.Fatalf("proposal approve = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiMemoryProposalAction(db.MemoryProposalReject), http.MethodPost, fmt.Sprintf("/api/rsi/memory/proposals/%d/reject", p1.ID), `{"reason":"wrong claim"}`, map[string]string{"id": fmt.Sprint(p1.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"rejected"`) {
		t.Fatalf("proposal reject applied = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiMemoryProposalAction(db.MemoryProposalReject), http.MethodPost, fmt.Sprintf("/api/rsi/memory/proposals/%d/reject", p1.ID), `{"reason":"again"}`, map[string]string{"id": fmt.Sprint(p1.ID)})
	if rec.Code != http.StatusConflict {
		t.Fatalf("reject rejected = %d body=%s", rec.Code, rec.Body.String())
	}
	p2, _, err := pg.CreateMemoryProposal(ctx, db.MemoryProposalInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Kind: "fact", Payload: json.RawMessage(`{"summary":"withdraw me"}`)})
	if err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiMemoryProposalAction(db.MemoryProposalWithdraw), http.MethodPost, fmt.Sprintf("/api/rsi/memory/proposals/%d/withdraw", p2.ID), `{}`, map[string]string{"id": fmt.Sprint(p2.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"withdrawn"`) {
		t.Fatalf("proposal withdraw = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiMemoryProposalGet, http.MethodGet, "/api/rsi/memory/proposals/99999999", "", map[string]string{"id": "99999999"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing proposal = %d", rec.Code)
	}

	// Memory health.
	rec = rsiMemoryCall(s.rsiMemoryHealth, http.MethodGet, fmt.Sprintf("/api/rsi/memory/health?task_id=%d", task.ID), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"proposals_rejected":1`) || !strings.Contains(rec.Body.String(), `"blindspots_total":1`) {
		t.Fatalf("memory health = %d body=%s", rec.Code, rec.Body.String())
	}
	rsiAssertNoSentinel(t, rec.Body.String(), "SENTINEL_MEMORY_SECRET_130")
	rec = rsiMemoryCall(s.rsiMemoryHealth, http.MethodGet, "/api/rsi/memory/health", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kb_active"`) {
		t.Fatalf("global memory health = %d body=%s", rec.Code, rec.Body.String())
	}

	// KB lifecycle endpoints.
	kbID, err := pg.AddKBEntry(ctx, db.KBEntry{Title: "Endpoint KB " + fmt.Sprint(time.Now().UnixNano()), Description: "endpoint test", Detail: "detail", Tags: []string{"idor"}})
	if err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiKBList, http.MethodGet, "/api/rsi/kb?q=endpoint", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fmt.Sprintf(`"id":%d`, kbID)) {
		t.Fatalf("kb list = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiKBGet, http.MethodGet, fmt.Sprintf("/api/rsi/kb/%d", kbID), "", map[string]string{"id": fmt.Sprint(kbID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"usage"`) {
		t.Fatalf("kb get = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiKBLifecycle("retire"), http.MethodPost, fmt.Sprintf("/api/rsi/kb/%d/retire", kbID), `{"reason":"superseded"}`, map[string]string{"id": fmt.Sprint(kbID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"retired"`) {
		t.Fatalf("kb retire = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiKBLifecycle("reactivate"), http.MethodPost, fmt.Sprintf("/api/rsi/kb/%d/reactivate", kbID), `{"reason":"still needed"}`, map[string]string{"id": fmt.Sprint(kbID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"active"`) {
		t.Fatalf("kb reactivate = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiKBGet, http.MethodGet, "/api/rsi/kb/99999999", "", map[string]string{"id": "99999999"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing kb = %d", rec.Code)
	}

	// Legislation endpoints: dismiss, apply+rollback, expiry patch.
	legDismiss, _, err := pg.InsertLegislationProposal(ctx, db.LegislationProposal{Title: "Endpoint Dismiss " + fmt.Sprint(time.Now().UnixNano()), Description: "desc"})
	if err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiLegislationList, http.MethodGet, "/api/rsi/legislation?status=pending", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fmt.Sprintf(`"id":%d`, legDismiss)) {
		t.Fatalf("legislation list = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiLegislationPatch, http.MethodPatch, fmt.Sprintf("/api/rsi/legislation/%d", legDismiss),
		fmt.Sprintf(`{"expires_at":%q,"reason":"expire soon"}`, time.Now().UTC().Add(2*time.Hour).Format(time.RFC3339)), map[string]string{"id": fmt.Sprint(legDismiss)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"expires_at"`) {
		t.Fatalf("legislation patch = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiLegislationDismiss, http.MethodPost, fmt.Sprintf("/api/rsi/legislation/%d/dismiss", legDismiss), `{"reason":"duplicate"}`, map[string]string{"id": fmt.Sprint(legDismiss)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"dismissed"`) {
		t.Fatalf("legislation dismiss = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiLegislationDismiss, http.MethodPost, fmt.Sprintf("/api/rsi/legislation/%d/dismiss", legDismiss), `{"reason":"again"}`, map[string]string{"id": fmt.Sprint(legDismiss)})
	if rec.Code != http.StatusConflict {
		t.Fatalf("double dismiss = %d body=%s", rec.Code, rec.Body.String())
	}
	legApply, _, err := pg.InsertLegislationProposal(ctx, db.LegislationProposal{Title: "Endpoint Rollback " + fmt.Sprint(time.Now().UnixNano()), Description: "desc", Commands: []string{"echo ok"}})
	if err != nil {
		t.Fatal(err)
	}
	applied, err := pg.ApplyLegislationProposal(ctx, legApply, "operator", nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiLegislationRollback, http.MethodPost, fmt.Sprintf("/api/rsi/legislation/%d/rollback", legApply), `{"reason":"bad advice"}`, map[string]string{"id": fmt.Sprint(legApply)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"rolled_back"`) || !strings.Contains(rec.Body.String(), `"status":"retired"`) {
		t.Fatalf("legislation rollback = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiLegislationGet, http.MethodGet, fmt.Sprintf("/api/rsi/legislation/%d", legDismiss), "", map[string]string{"id": fmt.Sprint(legDismiss)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"dismiss_reason":"duplicate"`) {
		t.Fatalf("legislation get = %d body=%s", rec.Code, rec.Body.String())
	}
	if applied.AppliedKBID == 0 {
		t.Fatal("applied legislation missing kb id")
	}

	// Learnings endpoints: scope change (company) and expire.
	var companyID int64
	if err := pg.QueryRowContext(ctx, `INSERT INTO companies(name,nkey) VALUES($1,$2) RETURNING id`, "Endpoint Co "+fmt.Sprint(time.Now().UnixNano()), "endpointco"+fmt.Sprint(time.Now().UnixNano())).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	l, err := pg.AdmitTargetLearning(ctx, db.TargetLearning{
		TaskID: task.ID, Host: "api.lab.local", Kind: db.LearningKindFact, Line: "endpoint learning line",
		EvidenceExchangeID: "ex-endpoint", DeathCondition: db.DeathCondition{Host: "api.lab.local", ContradictCodes: []int{403}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiLearningsList, http.MethodGet, fmt.Sprintf("/api/rsi/learnings?task_id=%d", task.ID), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "endpoint learning line") {
		t.Fatalf("learnings list = %d body=%s", rec.Code, rec.Body.String())
	}
	// F4/F11: real task_scope must authorize the company before a task learning can move.
	if _, err := pg.ExecContext(ctx, `INSERT INTO task_scope(task_id,kind,company_id,source) VALUES($1,'company',$2,'manual')`, task.ID, companyID); err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiLearningScope, http.MethodPost, fmt.Sprintf("/api/rsi/learnings/%d/scope", l.ID),
		fmt.Sprintf(`{"scope_kind":"company","company_id":%d,"reason":"share with company"}`, companyID), map[string]string{"id": fmt.Sprint(l.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"scope_kind":"company"`) {
		t.Fatalf("learning scope = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiLearningExpire, http.MethodPost, fmt.Sprintf("/api/rsi/learnings/%d/expire", l.ID), `{"reason":"no longer valid"}`, map[string]string{"id": fmt.Sprint(l.ID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"expired"`) {
		t.Fatalf("learning expire = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiLearningExpire, http.MethodPost, fmt.Sprintf("/api/rsi/learnings/%d/expire", l.ID), `{"reason":"again"}`, map[string]string{"id": fmt.Sprint(l.ID)})
	if rec.Code != http.StatusConflict {
		t.Fatalf("double learning expire = %d body=%s", rec.Code, rec.Body.String())
	}
}
