package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func resetLLMRecordsSettings(t *testing.T, e *insightEnv) {
	t.Helper()
	t.Cleanup(func() {
		_ = e.pg.SetSetting(settingLLMRecordsRetentionDays, strconv.Itoa(defaultLLMRecordsRetentionDays))
		_ = e.pg.SetSetting(settingLLMRecordsMaxRows, strconv.Itoa(defaultLLMRecordsMaxRows))
	})
}

func TestLLMRecordsGCSettingsAreClamped(t *testing.T) {
	e := newInsightEnv(t)
	resetLLMRecordsSettings(t, e)
	cases := []struct {
		key  string
		raw  string
		read func() int
		want int
	}{
		{settingLLMRecordsRetentionDays, "", e.s.llmRecordsRetentionDays, defaultLLMRecordsRetentionDays},
		{settingLLMRecordsRetentionDays, "abc", e.s.llmRecordsRetentionDays, defaultLLMRecordsRetentionDays},
		{settingLLMRecordsRetentionDays, "0", e.s.llmRecordsRetentionDays, minLLMRecordsRetentionDays},
		{settingLLMRecordsRetentionDays, "99999", e.s.llmRecordsRetentionDays, maxLLMRecordsRetentionDays},
		{settingLLMRecordsMaxRows, "", e.s.llmRecordsMaxRows, defaultLLMRecordsMaxRows},
		{settingLLMRecordsMaxRows, "7", e.s.llmRecordsMaxRows, minLLMRecordsMaxRows},
		{settingLLMRecordsMaxRows, "5000000", e.s.llmRecordsMaxRows, maxLLMRecordsMaxRows},
		{settingLLMRecordsMaxRows, "250", e.s.llmRecordsMaxRows, 250},
	}
	for _, c := range cases {
		if err := e.pg.SetSetting(c.key, c.raw); err != nil {
			t.Fatal(err)
		}
		if got := c.read(); got != c.want {
			t.Errorf("%s=%q read back as %d, want %d", c.key, c.raw, got, c.want)
		}
	}
}

func TestLLMRecordsSettingsEndpointValidatesAndReports(t *testing.T) {
	e := newInsightEnv(t)
	resetLLMRecordsSettings(t, e)
	e.s.registerLLMRecords(e.mux)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/settings/llm-records", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET llm-records = %d (%s)", rec.Code, rec.Body.String())
	}
	var view llmRecordsStatsView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if view.RetentionDays != defaultLLMRecordsRetentionDays || view.MaxRows != defaultLLMRecordsMaxRows {
		t.Fatalf("limits = %dd/%d, want defaults", view.RetentionDays, view.MaxRows)
	}
	if view.ApproxBytes <= 0 {
		t.Fatalf("approx_bytes = %d, want table size", view.ApproxBytes)
	}
	// A bad max_rows must not partially apply a good retention change.
	body := `{"retention_days":3,"max_rows":1}`
	rec = httptest.NewRecorder()
	e.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/settings/llm-records", strings.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid PUT = %d (%s), want 400", rec.Code, rec.Body.String())
	}
	if got := e.s.llmRecordsRetentionDays(); got != defaultLLMRecordsRetentionDays {
		t.Fatalf("retention changed despite rejected PUT: %d", got)
	}
	body = `{"retention_days":3,"max_rows":500}`
	rec = httptest.NewRecorder()
	e.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/settings/llm-records", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("valid PUT = %d (%s)", rec.Code, rec.Body.String())
	}
	if e.s.llmRecordsRetentionDays() != 3 || e.s.llmRecordsMaxRows() != 500 {
		t.Fatalf("PUT did not persist: %d/%d", e.s.llmRecordsRetentionDays(), e.s.llmRecordsMaxRows())
	}
}
