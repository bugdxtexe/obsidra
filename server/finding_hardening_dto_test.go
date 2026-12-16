package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// T098/T102: finding list and detail responses expose additive advisory risk
// tier and cold-review acceptance binding/validity fields.
func TestFindingResponsesExposeRiskTierAndColdBinding(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	task, err := pg.CreateTask("finding dto hardening", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "dto hardening finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })

	// Defaults: unclassified, legacy unbound (valid=false).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/exploration/findings/%d", fid), nil)
	req.SetPathValue("id", fmt.Sprint(fid))
	s.getFinding(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get finding = %d body=%s", rec.Code, rec.Body.String())
	}
	var dto FindingDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.RiskTier != "" || dto.ColdAcceptanceValid || !dto.ColdAcceptanceLegacy || dto.ColdAcceptedEvidenceVersion != 0 {
		t.Fatalf("unbound finding hardening fields = %+v", dto)
	}
	// Classify tier and bind cold review acceptance.
	if _, _, err := pg.SetFindingRiskTier(ctx, fid, "R3", "confirmed cross-tenant", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(ctx, `INSERT INTO finding_cold_reviews(finding_id,role,verdict,summary) VALUES($1,'cold_triager','accepted','cold read')`, fid); err != nil {
		t.Fatal(err)
	}
	b, err := pg.RecordColdAcceptanceBinding(ctx, fid, "operator", "bind for dto test")
	if err != nil || !b.Valid {
		t.Fatalf("bind = %+v err=%v", b, err)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/exploration/findings/%d", fid), nil)
	req.SetPathValue("id", fmt.Sprint(fid))
	s.getFinding(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get finding bound = %d body=%s", rec.Code, rec.Body.String())
	}
	dto = FindingDTO{}
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.RiskTier != "R3" || !dto.ColdAcceptanceValid || dto.ColdAcceptanceLegacy || dto.ColdAcceptedEvidenceVersion != 0 || dto.ColdAcceptedPacketHash == "" || dto.ColdAcceptedAt == "" {
		t.Fatalf("bound finding hardening fields = %+v", dto)
	}
	// List endpoint exposes the same additive fields.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/exploration/findings?limit=200", nil)
	s.findings(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list findings = %d body=%s", rec.Code, rec.Body.String())
	}
	var listOut struct {
		Items []FindingDTO `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatalf("list decode: %v body=%.200s", err, rec.Body.String())
	}
	found := false
	for _, it := range listOut.Items {
		if it.FindingID == fmt.Sprint(fid) {
			found = true
			if it.RiskTier != "R3" || !it.ColdAcceptanceValid || it.ColdAcceptedPacketHash == "" {
				t.Fatalf("list item hardening fields = %+v", it)
			}
		}
	}
	if !found {
		t.Fatalf("finding %d missing from list: %+v", fid, listOut.Items)
	}
}
