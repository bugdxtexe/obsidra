package server

import (
	"database/sql"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type taskClockState struct {
	paused        bool
	pausedAt      sql.NullTime
	activeSince   sql.NullTime
	activeSeconds float64
}

func readTaskClock(t *testing.T, m *Manager, id string) taskClockState {
	t.Helper()
	var state taskClockState
	if err := m.pg.QueryRow(`SELECT paused, paused_at, active_since, active_seconds FROM tasks WHERE id=$1`, id).
		Scan(&state.paused, &state.pausedAt, &state.activeSince, &state.activeSeconds); err != nil {
		t.Fatalf("read task clock: %v", err)
	}
	return state
}

func fetchTaskDTO(t *testing.T, s *Server, id string) TaskDTO {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+id, nil)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.getTask(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET task %s: status=%d body=%s", id, rec.Code, rec.Body.String())
	}
	var dto TaskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatalf("decode task %s: %v", id, err)
	}
	return dto
}

// TestTaskControlPauseFreezesClockAndDetailReportsIt covers the UI pause path.
// ApplyTaskPause (unlike DB.SetPaused) used to flip the paused flag without
// banking the running span or stamping paused_at, and getTask never hydrated the
// timing fields, so a paused task's header kept counting up and its budget kept
// counting down.
func TestTaskControlPauseFreezesClockAndDetailReportsIt(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTask("pause clock", "freeze the elapsed timer", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := newAdmissionTestServer(m, nil)

	time.Sleep(1100 * time.Millisecond)
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	pausedClock := readTaskClock(t, m, task.ID)
	if !pausedClock.paused || !pausedClock.pausedAt.Valid || pausedClock.activeSince.Valid {
		t.Fatalf("pause left an open clock: %+v", pausedClock)
	}
	if pausedClock.activeSeconds < 1 {
		t.Fatalf("pause did not bank active time: %+v", pausedClock)
	}

	pausedDTO := fetchTaskDTO(t, s, task.ID)
	if !pausedDTO.Paused || pausedDTO.PausedUnix == 0 || pausedDTO.ActiveSince != 0 || pausedDTO.ActiveSeconds < 1 {
		t.Fatalf("paused task detail missing frozen timing: paused=%v paused_unix=%d active_since=%d active_seconds=%v",
			pausedDTO.Paused, pausedDTO.PausedUnix, pausedDTO.ActiveSince, pausedDTO.ActiveSeconds)
	}

	// Wall time passing while paused must not move either the elapsed clock or
	// the paused timestamp the detail page uses for its budget countdown.
	time.Sleep(1100 * time.Millisecond)
	stillPausedDTO := fetchTaskDTO(t, s, task.ID)
	if stillPausedDTO.PausedUnix != pausedDTO.PausedUnix ||
		math.Abs(stillPausedDTO.ActiveSeconds-pausedDTO.ActiveSeconds) > 0.001 {
		t.Fatalf("paused timing moved while idle: %+v -> %+v", pausedDTO, stillPausedDTO)
	}

	resumed, err := s.applyTaskControl(task, "resume")
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if resumed.Queued {
		t.Fatalf("resume queued unexpectedly: %+v", resumed)
	}
	resumedClock := readTaskClock(t, m, task.ID)
	if resumedClock.paused || resumedClock.pausedAt.Valid || !resumedClock.activeSince.Valid {
		t.Fatalf("resume did not reopen the clock: %+v", resumedClock)
	}
	if math.Abs(resumedClock.activeSeconds-pausedClock.activeSeconds) > 0.001 {
		t.Fatalf("resume changed banked active time: %+v -> %+v", pausedClock, resumedClock)
	}
	resumedDTO := fetchTaskDTO(t, s, task.ID)
	if resumedDTO.Paused || resumedDTO.PausedUnix != 0 || resumedDTO.ActiveSince == 0 {
		t.Fatalf("resumed task detail still looks paused: %+v", resumedDTO)
	}

	time.Sleep(1100 * time.Millisecond)
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatalf("second pause: %v", err)
	}
	secondPause := readTaskClock(t, m, task.ID)
	if secondPause.activeSeconds < pausedClock.activeSeconds+1 {
		t.Fatalf("resumed span was not banked on the second pause: %+v -> %+v", pausedClock, secondPause)
	}
}
