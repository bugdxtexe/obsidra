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

func TestRSIFeedbackHandlersValidateBeforeDB(t *testing.T) {
	s := &Server{}
	if rec := rsiMemoryCall(s.rsiLessonsList, http.MethodGet, "/api/rsi/lessons?status=bogus", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("lessons bad status = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLessonsList, http.MethodGet, "/api/rsi/lessons?kind=bogus", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("lessons bad kind = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLessonsList, http.MethodGet, "/api/rsi/lessons?before_id=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("lessons bad before = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLessonsList, http.MethodGet, "/api/rsi/lessons", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("lessons no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLessonLifecycle("retire"), http.MethodPost, "/api/rsi/lessons/1/retire", `{}`, map[string]string{"id": "1"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("retire missing reason = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLessonLifecycle("retire"), http.MethodPost, "/api/rsi/lessons/abc/retire", `{"reason":"x"}`, map[string]string{"id": "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("retire bad id = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLessonLifecycle("retire"), http.MethodPost, "/api/rsi/lessons/1/retire", `{"reason":"x"}`, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("retire no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiLessonLifecycle("restore"), http.MethodPost, "/api/rsi/lessons/1/restore", `{}`, map[string]string{"id": "1"}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("restore no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiSkillEffectiveness, http.MethodGet, "/api/rsi/skills/effectiveness?limit=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("effectiveness bad limit = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiSkillEffectiveness, http.MethodGet, "/api/rsi/skills/effectiveness?agent_key="+strings.Repeat("a", 121), "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("effectiveness long agent = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiSkillEffectiveness, http.MethodGet, "/api/rsi/skills/effectiveness", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("effectiveness no DB = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiSkillRoutingDecisions, http.MethodGet, "/api/rsi/skill-routing-decisions?task_id=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("decisions bad task = %d", rec.Code)
	}
	if rec := rsiMemoryCall(s.rsiSkillRoutingDecisions, http.MethodGet, "/api/rsi/skill-routing-decisions", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("decisions no DB = %d", rec.Code)
	}
}

func TestRSIFeedbackEndpointsWithDB(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	task, err := pg.CreateTask("lesson api task feedback", "goal for lesson api task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	// Seed a lesson matching the task context.
	key := fmt.Sprintf("fb:server:%d", time.Now().UnixNano())
	var lessonID int64
	if err := pg.QueryRowContext(ctx, `INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,status) VALUES($1,'caution','lesson api task feedback','probe lesson api task',$2) RETURNING id`, key, "candidate").Scan(&lessonID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(ctx, `INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail) VALUES($1,'finding',9001,'fixture evidence')`, lessonID); err != nil {
		t.Fatal(err)
	}
	// Record usage + improved outcome to show aggregates.
	if err := pg.RecordLessonSelection(ctx, task.ID, []db.LessonSelection{{LessonID: lessonID, Rank: 1, Relevance: 0.8, Basis: "cue match"}}, "inject"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.RecordLessonOutcome(ctx, task.ID, lessonID, "inject", "improved", "finding", nil, "operator"); err != nil {
		t.Fatal(err)
	}
	rec := rsiMemoryCall(s.rsiLessonsList, http.MethodGet, "/api/rsi/lessons?status=candidate", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("lessons list = %d body=%s", rec.Code, rec.Body.String())
	}
	var lessonsOut struct {
		Lessons []map[string]any `json:"lessons"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &lessonsOut); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range lessonsOut.Lessons {
		if int64(l["id"].(float64)) != lessonID {
			continue
		}
		found = true
		for _, k := range []string{"usage", "effectiveness", "retirement", "exposure_count", "improved_count", "feedback_score", "used_count"} {
			if _, ok := l[k]; !ok {
				t.Fatalf("lesson view missing %q: %#v", k, l)
			}
		}
		if l["status"] != "candidate" {
			t.Fatalf("lesson status = %v", l["status"])
		}
	}
	if !found {
		t.Fatalf("seeded lesson %d missing from list: %s", lessonID, rec.Body.String())
	}
	t.Setenv("OBSIDRA_RSI_TEST_SENTINEL", "SENTINEL_FEEDBACK_SECRET")
	rsiAssertNoSentinel(t, rec.Body.String(), "SENTINEL_FEEDBACK_SECRET")
	// Existing task-lessons handler keeps its shape with additive fields.
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+fmt.Sprint(task.ID)+"/lessons", nil)
	req.SetPathValue("id", fmt.Sprint(task.ID))
	trec := httptest.NewRecorder()
	s.taskLessons(trec, req)
	if trec.Code != http.StatusOK || !strings.Contains(trec.Body.String(), `"lessons"`) || !strings.Contains(trec.Body.String(), `"block"`) || !strings.Contains(trec.Body.String(), `"count"`) || !strings.Contains(trec.Body.String(), `"improved_count"`) {
		t.Fatalf("task lessons additive shape = %d body=%s", trec.Code, trec.Body.String())
	}
	// Retire requires reason, succeeds once, audits, restore returns to candidate.
	if rec := rsiMemoryCall(s.rsiLessonLifecycle("retire"), http.MethodPost, fmt.Sprintf("/api/rsi/lessons/%d/retire", lessonID), `{}`, map[string]string{"id": fmt.Sprint(lessonID)}); rec.Code != http.StatusBadRequest {
		t.Fatalf("retire missing reason = %d", rec.Code)
	}
	rec = rsiMemoryCall(s.rsiLessonLifecycle("retire"), http.MethodPost, fmt.Sprintf("/api/rsi/lessons/%d/retire", lessonID), `{"reason":"operator review"}`, map[string]string{"id": fmt.Sprint(lessonID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"retired"`) || !strings.Contains(rec.Body.String(), `"retired_reason":"operator review"`) {
		t.Fatalf("retire lesson = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiLessonLifecycle("retire"), http.MethodPost, fmt.Sprintf("/api/rsi/lessons/%d/retire", lessonID), `{"reason":"again"}`, map[string]string{"id": fmt.Sprint(lessonID)})
	if rec.Code != http.StatusConflict {
		t.Fatalf("double retire = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiLessonLifecycle("restore"), http.MethodPost, fmt.Sprintf("/api/rsi/lessons/%d/restore", lessonID), `{"reason":"restore for test"}`, map[string]string{"id": fmt.Sprint(lessonID)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"candidate"`) {
		t.Fatalf("restore lesson = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiLessonLifecycle("retire"), http.MethodPost, "/api/rsi/lessons/99999999/retire", `{"reason":"missing"}`, map[string]string{"id": "99999999"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing retire = %d", rec.Code)
	}
	audits, _, err := pg.ListRSIAudit(ctx, db.RSIAuditFilter{ObjectKind: "lesson"})
	if err != nil || len(audits) < 2 {
		t.Fatalf("lesson audit rows = %+v err=%v", audits, err)
	}

	// Skill routing decision + effectiveness endpoints.
	agentKey := fmt.Sprintf("work#fb%d", time.Now().UnixNano())
	dec, err := pg.RecordSkillRoutingDecision(ctx, db.SkillRoutingDecisionInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, AgentKey: agentKey, Context: "idor api",
		Selected: []db.SelectedSkill{{Skill: "idor", Score: 0.9}}, Rejected: []db.RejectedSkill{{Skill: "xss", Reason: "lower_rank"}},
		Outcome: "improved", RecordUsage: true,
	})
	if err != nil {
		t.Fatalf("record routing decision: %v", err)
	}
	rec = rsiMemoryCall(s.rsiSkillRoutingDecisions, http.MethodGet, fmt.Sprintf("/api/rsi/skill-routing-decisions?task_id=%d&agent_key=%s", task.ID, strings.ReplaceAll(agentKey, "#", "%23")), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"decisions"`) || !strings.Contains(rec.Body.String(), fmt.Sprintf(`"id":%d`, dec.ID)) {
		t.Fatalf("routing decisions = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = rsiMemoryCall(s.rsiSkillEffectiveness, http.MethodGet, "/api/rsi/skills/effectiveness?agent_key="+strings.ReplaceAll(agentKey, "#", "%23"), "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"skill":"idor"`) || !strings.Contains(rec.Body.String(), `"selected":1`) || !strings.Contains(rec.Body.String(), `"improved":1`) || !strings.Contains(rec.Body.String(), `"score":1`) {
		t.Fatalf("skill effectiveness = %d body=%s", rec.Code, rec.Body.String())
	}
}
