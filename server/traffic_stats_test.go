package server

import "testing"

func TestSummarizeDriftReportsChangedTemplatesOnly(t *testing.T) {
	samples := []driftSample{
		{Template: "/api/v1/estate", Body: []byte(`{"records":[1]}`)},
		{Template: "/api/v1/estate", Body: []byte(`{"records":[1]}`)}, // stable: same hash
		{Template: "/api/v1/renewals", Body: []byte(`{"queue":[1]}`)},
		{Template: "/api/v1/renewals", Body: []byte(`{"queue":[1,2]}`)}, // drift
		{Template: "/api/v1/renewals", Body: []byte(`{"queue":[2]}`)},   // drift
		{Template: "/api/v1/teams", Body: []byte(`{"teams":[]}`)},
	}
	rows := summarizeDrift(samples, 10)
	if len(rows) != 1 {
		t.Fatalf("drift rows = %d, want 1: %v", len(rows), rows)
	}
	r := rows[0]
	if r["template"] != "/api/v1/renewals" || r["distinct_bodies"] != 3 || r["samples"] != 3 {
		t.Fatalf("drift row = %v", r)
	}
	if none := summarizeDrift([]driftSample{{Template: "/x", Body: []byte("a")}}, 10); len(none) != 0 {
		t.Fatalf("stable template reported as drift: %v", none)
	}
	if lim := summarizeDrift(samples, 0); len(lim) != 1 {
		t.Fatalf("unlimited summarizeDrift = %v", lim)
	}
}
