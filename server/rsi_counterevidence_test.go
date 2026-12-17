package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// T099: POST /api/rsi/findings/{id}/counterevidence records durable
// counterevidence (event + audit) without mutating finding status; empty or
// missing input is rejected, missing finding is 404.
func TestCounterevidenceEndpointRecordsEvent(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	task, err := pg.CreateTask("counterevidence endpoint task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "counterevidence endpoint finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/counterevidence", fid), nil)
	req.SetPathValue("id", fmt.Sprint(fid))
	req.Header.Set("Content-Type", "application/json")
	req.Body = http.NoBody
	// Use a fresh request with JSON body for the success path.
	body := `{"reason":"replay shows payload rejected","evidence":"bound response mismatch"}`
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/counterevidence", fid), strings.NewReader(body))
	req.SetPathValue("id", fmt.Sprint(fid))
	s.rsiFindingCounterevidence(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("counterevidence status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		OK      bool  `json:"ok"`
		EventID int64 `json:"event_id"`
		Finding int64 `json:"finding_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.OK || out.EventID <= 0 || out.Finding != fid {
		t.Fatalf("counterevidence response = %+v err=%v", out, err)
	}
	var events, audits int
	_ = pg.QueryRowContext(ctx, `SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='counterevidence'`, fid).Scan(&events)
	_ = pg.QueryRowContext(ctx, `SELECT count(*) FROM rsi_audit_log WHERE action='finding.counterevidence' AND object_kind='finding' AND object_id=$1`, fmt.Sprint(fid)).Scan(&audits)
	if events != 1 || audits != 1 {
		t.Fatalf("counterevidence event/audit counts = %d/%d, want 1/1", events, audits)
	}
	// Status is not mutated by recording counterevidence.
	f, _ := pg.GetFinding(fid)
	if f == nil || f.Status != "pending" {
		t.Fatalf("finding status mutated by counterevidence: %+v", f)
	}
	// Empty reason/evidence → 400.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/rsi/findings/%d/counterevidence", fid), strings.NewReader(`{"reason":"","evidence":""}`))
	req.SetPathValue("id", fmt.Sprint(fid))
	s.rsiFindingCounterevidence(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty counterevidence status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Missing finding → 404.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/rsi/findings/99999999/counterevidence", strings.NewReader(`{"reason":"missing"}`))
	req.SetPathValue("id", "99999999")
	s.rsiFindingCounterevidence(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing finding counterevidence status=%d body=%s", rec.Code, rec.Body.String())
	}
}
