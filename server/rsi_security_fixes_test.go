package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"obsidra/db"
)

func TestEffectiveDreamerModeFailsClosedOnPauseReadError(t *testing.T) {
	// F5: unreadable pause state must suppress Dreamer even when env says on.
	t.Setenv("OBSIDRA_DREAMER", "on")
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database: %v", err)
	}
	tmp, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	// Close the DB so pause/setting reads fail, then call effectiveDreamerMode.
	_ = tmp.Close()
	s := &Server{m: &Manager{pg: tmp}}
	if got := s.effectiveDreamerMode(context.Background()); got != db.RSIDreamerModeOff {
		t.Fatalf("effectiveDreamerMode with unreadable pause = %q, want off (fail closed)", got)
	}
}

func TestSlice5LessonRetireNULReasonRejectedAndSentinelAbsent(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	task, err := pg.CreateTask("lesson nul reason task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	var lid int64
	if err := pg.QueryRowContext(ctx, `INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,status) VALUES($1,'caution','nul cue','nul action','candidate') RETURNING id`, "fb:nul:"+task.Name).Scan(&lid); err != nil {
		t.Fatal(err)
	}
	// F11: NUL in reason is a 400, not a 500.
	rec := rsiMemoryCall(s.rsiLessonLifecycle("retire"), http.MethodPost, "/api/rsi/lessons/"+fmt.Sprint(lid)+"/retire", "{\"reason\":\"bad\\u0000reason\"}", map[string]string{"id": fmt.Sprint(lid)})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("NUL retire reason = %d body=%s", rec.Code, rec.Body.String())
	}
	// Audit reason sentinel must never appear in operator responses.
	secret := "SENTINEL_LESSON_AUDIT_SECRET"
	if _, err := db.AppendRSIAudit(ctx, pg, db.RSIAuditEntry{Actor: "obsidra", Action: "test.sentinel", ObjectKind: "lesson", ObjectID: fmt.Sprint(lid), Reason: secret}); err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiLessonsList, http.MethodGet, "/api/rsi/lessons?status=candidate", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("lessons list = %d", rec.Code)
	}
	rsiAssertNoSentinel(t, rec.Body.String(), secret)
	// Lesson response has no audit secret even when audit row exists.
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if _, ok := body["lessons"]; !ok {
		t.Fatalf("lessons response shape = %s", rec.Body.String())
	}
}
