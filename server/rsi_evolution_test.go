package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRSIParseCandidateCreateRequest(t *testing.T) {
	if _, err := parseCandidateCreateRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"title":"t","target":"planner-prompt"}`))); err == nil || !strings.Contains(err.Error(), "hypothesis") {
		t.Fatalf("missing hypothesis err = %v", err)
	}
	if _, err := parseCandidateCreateRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"title":"t"`))); err == nil {
		t.Fatal("malformed JSON must error")
	}
	if _, err := parseCandidateCreateRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("a", rsiCandidateCreateMaxBytes+1)))); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized body err = %v", err)
	}
	c, err := parseCandidateCreateRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"title":"  title  ","target":" worker-prompt ","hypothesis":" h ","patch":{"a":1},"created_by":" op "}`)))
	if err != nil {
		t.Fatalf("valid body: %v", err)
	}
	if c.Title != "title" || c.Target != "worker-prompt" || c.Hypothesis != "h" || c.CreatedBy != "op" || string(c.Patch) != `{"a":1}` {
		t.Fatalf("parsed candidate = %+v patch=%q", c, c.Patch)
	}
	if c.Status != "" {
		t.Fatalf("handler must not accept a caller status: %q", c.Status)
	}
}

func TestRSIParseCandidateTransitionRequest(t *testing.T) {
	if _, _, _, err := parseCandidateTransitionRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"to":"benchmarked"}`))); err == nil || !strings.Contains(err.Error(), "decided_by") {
		t.Fatalf("missing decided_by err = %v", err)
	}
	if _, _, _, err := parseCandidateTransitionRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"to":"bogus","decided_by":"op"}`))); err == nil || !strings.Contains(err.Error(), "unknown candidate status") {
		t.Fatalf("unknown status err = %v", err)
	}
	to, by, note, err := parseCandidateTransitionRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"to":" shadow ","decided_by":" op ","note":" note "}`)))
	if err != nil || to != "shadow" || by != "op" || note != "note" {
		t.Fatalf("valid transition = %q %q %q %v", to, by, note, err)
	}
}

func TestRSIParseSnapshotRequest(t *testing.T) {
	cases := []struct {
		name string
		body string
		days int
	}{
		{"empty body", "", 30},
		{"empty object", `{}`, 30},
		{"explicit zero defaults", `{"days":0}`, 30},
		{"negative clamps to 1", `{"days":-5}`, 1},
		{"too large clamps to 365", `{"days":9999}`, 365},
		{"valid days", `{"days":7,"generated_by":" operator "}`, 7},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
		got, err := parseSnapshotRequest(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got.Days != tc.days {
			t.Fatalf("%s: days = %d, want %d", tc.name, got.Days, tc.days)
		}
	}
	if _, err := parseSnapshotRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{`))); err == nil {
		t.Fatal("malformed JSON must error")
	}
	long := `{"generated_by":"` + strings.Repeat("x", 121) + `"}`
	if _, err := parseSnapshotRequest(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(long))); err == nil {
		t.Fatal("oversized generated_by must error")
	}
}

func TestRSIParseLimit(t *testing.T) {
	if got, err := parseRSILimit("", 10, 100); err != nil || got != 10 {
		t.Fatalf("default limit = %d %v", got, err)
	}
	if got, _ := parseRSILimit(" 25 ", 10, 100); got != 25 {
		t.Fatalf("limit = %d", got)
	}
	if got, _ := parseRSILimit("0", 10, 100); got != 1 {
		t.Fatalf("limit clamp low = %d", got)
	}
	if got, _ := parseRSILimit("9999", 10, 100); got != 100 {
		t.Fatalf("limit clamp high = %d", got)
	}
	if _, err := parseRSILimit("abc", 10, 100); err == nil {
		t.Fatal("non-integer limit must error")
	}
}

func TestRSIHandlersValidateBeforeDB(t *testing.T) {
	s := &Server{}
	transition := func(id, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/"+id+"/transition", strings.NewReader(body))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.rsiCandidateTransition(rec, req)
		return rec
	}

	cases := []struct {
		name string
		run  func() *httptest.ResponseRecorder
	}{
		{"candidate list unknown status", func() *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			s.rsiCandidateList(rec, httptest.NewRequest(http.MethodGet, "/api/rsi/candidates?status=bogus", nil))
			return rec
		}},
		{"candidate list bad limit", func() *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			s.rsiCandidateList(rec, httptest.NewRequest(http.MethodGet, "/api/rsi/candidates?limit=abc", nil))
			return rec
		}},
		{"capability list bad limit", func() *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			s.rsiCapabilityList(rec, httptest.NewRequest(http.MethodGet, "/api/rsi/capability?limit=abc", nil))
			return rec
		}},
		{"candidate create missing hypothesis", func() *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			s.rsiCandidateCreate(rec, httptest.NewRequest(http.MethodPost, "/api/rsi/candidates", strings.NewReader(`{"title":"t","target":"planner-prompt"}`)))
			return rec
		}},
		{"transition missing decided_by", func() *httptest.ResponseRecorder {
			return transition("7", `{"to":"benchmarked"}`)
		}},
		{"transition unknown status", func() *httptest.ResponseRecorder {
			return transition("7", `{"to":"bogus","decided_by":"op"}`)
		}},
		{"transition invalid id", func() *httptest.ResponseRecorder {
			return transition("abc", `{"to":"benchmarked","decided_by":"op"}`)
		}},
		{"snapshot malformed body", func() *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			s.rsiCapabilitySnapshot(rec, httptest.NewRequest(http.MethodPost, "/api/rsi/capability/snapshot", strings.NewReader(`{`)))
			return rec
		}},
	}
	for _, tc := range cases {
		if rec := tc.run(); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d body=%s, want 400", tc.name, rec.Code, rec.Body.String())
		}
	}
}

func TestRSIHandlersWithoutDBReturn503(t *testing.T) {
	s := &Server{}
	run := func(fn func(http.ResponseWriter, *http.Request), req *http.Request) int {
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec.Code
	}
	if code := run(s.rsiCandidateList, httptest.NewRequest(http.MethodGet, "/api/rsi/candidates", nil)); code != http.StatusServiceUnavailable {
		t.Fatalf("candidate list without DB = %d, want 503", code)
	}
	if code := run(s.rsiCapabilityList, httptest.NewRequest(http.MethodGet, "/api/rsi/capability", nil)); code != http.StatusServiceUnavailable {
		t.Fatalf("capability list without DB = %d, want 503", code)
	}
	if code := run(s.rsiCandidateCreate, httptest.NewRequest(http.MethodPost, "/api/rsi/candidates", strings.NewReader(`{"title":"t","target":"planner-prompt","hypothesis":"h"}`))); code != http.StatusServiceUnavailable {
		t.Fatalf("candidate create without DB = %d, want 503", code)
	}
	if code := run(s.rsiCapabilitySnapshot, httptest.NewRequest(http.MethodPost, "/api/rsi/capability/snapshot", strings.NewReader(`{}`))); code != http.StatusServiceUnavailable {
		t.Fatalf("snapshot create without DB = %d, want 503", code)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/rsi/candidates/7/transition", strings.NewReader(`{"to":"benchmarked","decided_by":"op"}`))
	req.SetPathValue("id", "7")
	if code := run(s.rsiCandidateTransition, req); code != http.StatusServiceUnavailable {
		t.Fatalf("transition without DB = %d, want 503", code)
	}
}
