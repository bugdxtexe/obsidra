package server

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSummarizeDriftReportsChangedTemplatesOnly(t *testing.T) {
	samples := []driftSample{
		{Host: "api.example.test", Template: "/api/v1/estate", Body: []byte(`{"records":[1]}`)},
		{Host: "api.example.test", Template: "/api/v1/estate", Body: []byte(`{"records":[1]}`)}, // stable: same hash
		{Host: "api.example.test", Template: "/api/v1/renewals", Body: []byte(`{"queue":[1]}`)},
		{Host: "api.example.test", Template: "/api/v1/renewals", Body: []byte(`{"queue":[1,2]}`)}, // drift
		{Host: "api.example.test", Template: "/api/v1/renewals", Body: []byte(`{"queue":[2]}`)},   // drift
		{Host: "other.example.test", Template: "/api/v1/renewals", Body: []byte(`{"queue":[1]}`)},
		{Host: "other.example.test", Template: "/api/v1/renewals", Body: []byte(`{"queue":[2]}`)}, // drift on a different host
		{Host: "api.example.test", Template: "/api/v1/teams", Body: []byte(`{"teams":[]}`)},
	}
	rows := summarizeDrift(samples, 10)
	if len(rows) != 2 {
		t.Fatalf("drift rows = %d, want 2 (host-separated): %v", len(rows), rows)
	}
	r := rows[0]
	if r["host"] != "api.example.test" || r["template"] != "/api/v1/renewals" || r["distinct_bodies"] != 3 || r["samples"] != 3 {
		t.Fatalf("drift row = %v", r)
	}
	if rows[1]["host"] != "other.example.test" || rows[1]["distinct_bodies"] != 2 || rows[1]["samples"] != 2 {
		t.Fatalf("second host drift row = %v", rows[1])
	}
	if none := summarizeDrift([]driftSample{{Host: "api.example.test", Template: "/x", Body: []byte("a")}}, 10); len(none) != 0 {
		t.Fatalf("stable template reported as drift: %v", none)
	}
	if lim := summarizeDrift(samples, 0); len(lim) != 2 {
		t.Fatalf("unlimited summarizeDrift = %v", lim)
	}
}

func insertStatsExchange(t *testing.T, s *Server, id, host, template string, ts int64, body string) {
	t.Helper()
	if len(body) < 30 {
		body += strings.Repeat(" ", 30-len(body))
	}
	db := s.m.traffic.DB()
	if _, err := db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
		VALUES(?,?,?,'GET',?,?,200,'application/json',0,?,'')`,
		id, ts, host, template, "http://"+host+template, len(body)); err != nil {
		t.Fatalf("insert exchange %s: %v", id, err)
	}
	if _, err := db.Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body)
		VALUES(?,'GET / HTTP/1.1','HTTP/1.1 200 OK',?,?)`, id, []byte{}, []byte(body)); err != nil {
		t.Fatalf("insert exchange body %s: %v", id, err)
	}
}

func TestTrafficTaskStatsExpandsScopesAndSeparatesDriftHosts(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatalf("finding task: %+v err=%v", finding, err)
	}
	taskID := *finding.TaskID
	as := s.m.Assets()
	for _, scope := range []struct{ kind, value string }{
		{"root_domain", "example.test"},
		{"subdomain", "exact.example.test"},
		{"ip", "10.9.8.7"},
		{"cidr", "10.20.0.0/24"},
	} {
		if _, err := as.AddAgentScope(taskID, scope.kind, scope.value, "traffic stats fixture", "manual"); err != nil {
			t.Fatalf("add scope %s %s: %v", scope.kind, scope.value, err)
		}
	}
	companyName := fmt.Sprintf("Traffic Stats Company %d", time.Now().UnixNano())
	companyID, _, err := s.m.pg.Companies().UpsertCompany(companyName, "")
	if err != nil {
		t.Fatal(err)
	}
	var companyAssetID int64
	if err := s.m.pg.QueryRow(`INSERT INTO assets(type,domain,root_domain,company_id,company_source)
		VALUES('root_domain','corp.example.test','corp.example.test',$1,'explicit') RETURNING id`, companyID).Scan(&companyAssetID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM task_scope_exclusion WHERE task_id=$1`, taskID)
		_, _ = s.m.pg.Exec(`DELETE FROM task_scope WHERE task_id=$1`, taskID)
		_, _ = s.m.pg.Exec(`DELETE FROM assets WHERE id=$1`, companyAssetID)
		_, _ = s.m.pg.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	})
	if _, err := as.AddAgentScope(taskID, "company", strconv.FormatInt(companyID, 10), "company scope fixture", "manual"); err != nil {
		t.Fatalf("add company scope: %v", err)
	}
	if err := as.AddScopeExclusion(taskID, "excluded.example.test", "traffic stats exclusion fixture", "manual"); err != nil {
		t.Fatalf("add scope exclusion: %v", err)
	}
	ts := time.Now().Unix() + 1
	seq := 0
	add := func(host, tpl, body string) {
		seq++
		insertStatsExchange(t, s, fmt.Sprintf("stats-%d-%d", time.Now().UnixNano(), seq), host, tpl, ts, body)
	}
	// Allowed by root_domain subtree, exact subdomain, ip, cidr and company.
	add("api.example.test", "/shared", `{"v":1}`)
	add("api.example.test", "/shared", `{"v":2}`)
	add("exact.example.test", "/shared", `{"v":"a"}`)
	add("exact.example.test", "/shared", `{"v":"b"}`)
	add("10.9.8.7", "/ip", `{"ok":true}`)
	add("10.20.0.9", "/cidr", `{"ok":true}`)
	add("corp.example.test", "/company", `{"ok":true}`)
	// Outside the declared scope: must not contribute to totals or drift.
	add("sub.exact.other.test", "/shared", `{"out":1}`)
	add("sub.exact.other.test", "/shared", `{"out":2}`)
	add("outside.test", "/outside", `{"out":1}`)
	add("outside.test", "/outside", `{"out":2}`)
	add("excluded.example.test", "/excluded", `{"out":true}`)

	stats, err := trafficTaskStats(s.m.pg, s.m.traffic, taskID)
	if err != nil || stats == nil {
		t.Fatalf("trafficTaskStats: %+v err=%v", stats, err)
	}
	if stats["total"] != 7 {
		t.Fatalf("total in-scope exchanges = %v, want 7 (stats=%+v)", stats["total"], stats)
	}
	drift, _ := stats["state_drift"].([]map[string]any)
	if len(drift) != 2 {
		t.Fatalf("host-separated drift rows = %v, want 2", stats["state_drift"])
	}
	hosts := map[string]bool{}
	for _, row := range drift {
		hosts[fmt.Sprint(row["host"])] = true
		if row["template"] != "/shared" || row["distinct_bodies"] != 2 || row["samples"] != 2 {
			t.Fatalf("unexpected drift row: %v", row)
		}
	}
	if !hosts["api.example.test"] || !hosts["exact.example.test"] {
		t.Fatalf("drift rows not keyed by host+template: %v", drift)
	}
	if stats["state_drift_templates"] != 2 || stats["state_samples"] != 7 {
		t.Fatalf("drift totals = %v / samples %v, want 2 / 7 (all in-scope GET 200 bodies sampled)", stats["state_drift_templates"], stats["state_samples"])
	}
}

func TestTrafficTaskStatsComputesDriftTotalBeforeLimit(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatalf("finding task: %+v err=%v", finding, err)
	}
	taskID := *finding.TaskID
	if _, err := s.m.Assets().AddAgentScope(taskID, "root_domain", "limit.example.test", "drift limit fixture", "manual"); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix() + 1
	for i := 0; i < 12; i++ {
		host := fmt.Sprintf("h%d.limit.example.test", i)
		insertStatsExchange(t, s, fmt.Sprintf("drift-%d-a-%d", time.Now().UnixNano(), i), host, "/drift", ts, fmt.Sprintf(`{"host":%d,"v":1}`, i))
		insertStatsExchange(t, s, fmt.Sprintf("drift-%d-b-%d", time.Now().UnixNano(), i), host, "/drift", ts, fmt.Sprintf(`{"host":%d,"v":2}`, i))
	}
	stats, err := trafficTaskStats(s.m.pg, s.m.traffic, taskID)
	if err != nil || stats == nil {
		t.Fatalf("trafficTaskStats: %+v err=%v", stats, err)
	}
	drift, _ := stats["state_drift"].([]map[string]any)
	if len(drift) != 10 {
		t.Fatalf("limited state_drift rows = %d, want 10", len(drift))
	}
	if stats["state_drift_templates"] != 12 {
		t.Fatalf("state_drift_templates = %v, want 12 (total computed before limit)", stats["state_drift_templates"])
	}
	if stats["total"] != 24 || stats["state_samples"] != 24 {
		t.Fatalf("totals = %v / samples %v, want 24 / 24", stats["total"], stats["state_samples"])
	}
}
