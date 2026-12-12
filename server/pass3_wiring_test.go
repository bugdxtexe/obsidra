package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/db"
	"obsidra/traffic"
)

// AG-4: the resolver handed to ToolSet.SetTrafficURLResolver must resolve a
// traffic exchange id to its recorded URL, and report (\"\", false) for unknown
// ids / a missing store without panicking.
func TestTrafficURLResolverForStore(t *testing.T) {
	if url, ok := trafficURLResolverFor(nil)("anything"); ok || url != "" {
		t.Fatalf("nil-store resolver = (%q,%v), want (\"\",false)", url, ok)
	}

	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("open traffic store: %v", err)
	}
	const id = "pass3-ag4-exchange"
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, 1, "api.example.test", "GET", "/v1/items/1", "http://api.example.test/v1/items/1", 200, "application/json", 0, 0, ""); err != nil {
		t.Fatalf("seed exchange: %v", err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`,
		id, "GET /v1/items/1 HTTP/1.1", "HTTP/1.1 200 OK", []byte{}, []byte{}); err != nil {
		t.Fatalf("seed bodies: %v", err)
	}

	resolve := trafficURLResolverFor(tr)
	if url, ok := resolve(id); !ok || url != "http://api.example.test/v1/items/1" {
		t.Fatalf("resolve(%s) = (%q,%v), want recorded URL", id, url, ok)
	}
	if url, ok := resolve("no-such-exchange"); ok || url != "" {
		t.Fatalf("resolve(unknown) = (%q,%v), want (\"\",false)", url, ok)
	}
}

// DB-11: canonical-ingest drops (typed reason, nil error) and real errors must
// aggregate into per-cycle counts instead of vanishing or logging per row.
func TestIngestDropCountsAggregate(t *testing.T) {
	drops := ingestDropCounts{}
	drops.record(db.IngestDropNoisePath, nil)
	drops.record(db.IngestDropNoisePath, nil)
	drops.record(db.IngestDropOutOfScope, nil)
	drops.record(db.IngestDropNone, nil) // success: not a drop
	drops.record("", errors.New("boom"))

	if drops[db.IngestDropNoisePath] != 2 || drops[db.IngestDropOutOfScope] != 1 {
		t.Fatalf("drops = %v, want noise_path=2 out_of_scope=1", drops)
	}
	if drops[db.IngestDropReason("error")] != 1 {
		t.Fatalf("drops[error] = %d, want 1 (%v)", drops[db.IngestDropReason("error")], drops)
	}
	if drops[db.IngestDropNone] != 0 {
		t.Fatalf("successes must not be counted as drops: %v", drops)
	}
}

// DB-11: the promotion helper must surface typed drop reasons to the caller's
// aggregate while keeping its promoted/anyOK contract.
func TestUpsertCandidateRecordsCanonicalDrops(t *testing.T) {
	drops := ingestDropCounts{}
	c := traffic.CapturedEndpoint{URL: "http://api.example.test/x.js", Method: "GET", Host: "api.example.test"}
	ingest := func(taskID int64, assetID *int64, rawURL, method string, params []map[string]any) (db.IngestDropReason, error) {
		return db.IngestDropNoisePath, nil
	}
	ok := upsertCandidateAcrossTasksWithCanonical(c, []int64{101, 202},
		func(req db.UpsertEndpointReq) (int64, error) { return 55, nil }, ingest, drops)
	if !ok {
		t.Fatal("upsert itself succeeded; helper must report anyOK")
	}
	if drops[db.IngestDropNoisePath] != 2 {
		t.Fatalf("drops = %v, want noise_path=2 (one per task)", drops)
	}
}

// DB-11 leftovers (pass-4): no non-test server/ caller may use the
// IngestCanonicalEndpointWithAuth / IngestCanonicalEndpoint wrappers, which
// hide typed drop reasons behind (0, nil). Server callers use
// IngestCanonicalEndpointWithAuthResult and aggregate the reason (see
// mobile_tools.go ingestDropCounts; traffic_discovery.go is the traffic
// lane's, already on the Result variant). Intentionally left: NONE in
// server/. The wrappers themselves live in db/ (db lane owns rewiring
// IngestCanonicalEndpoint's internal delegation).
func TestPass4ServerNoWrapperIngestCallers(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var hits []string
	resultCallers := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "IngestCanonicalEndpointWithAuthResult(") {
				resultCallers++
				continue
			}
			if strings.Contains(line, "IngestCanonicalEndpointWithAuth(") || strings.Contains(line, "IngestCanonicalEndpoint(") {
				hits = append(hits, name+":"+strings.TrimSpace(line))
			}
		}
	}
	if len(hits) > 0 {
		t.Fatalf("%d wrapper ingest callers in server/ (want 0; use IngestCanonicalEndpointWithAuthResult):\n%s", len(hits), strings.Join(hits, "\n"))
	}
	if resultCallers == 0 {
		t.Fatal("scan found no IngestCanonicalEndpointWithAuthResult callers in server/ — scan is broken")
	}
}

// TR-13: scope hosts handed to ClearHostPoliciesForTask come from the task's
// scope rows (domains only; empty means "clear all of this task's hosts").
func TestTaskScopeHosts(t *testing.T) {
	scopes := []db.TaskScope{
		{Kind: "root_domain", Domain: "example.test"},
		{Kind: "subdomain", Domain: "api.example.test"},
		{Kind: "company", CompanyID: ptrInt64(9)},
		{Kind: "root_domain", Domain: "  "},
	}
	got := taskScopeHosts(scopes)
	if len(got) != 2 || got[0] != "example.test" || got[1] != "api.example.test" {
		t.Fatalf("taskScopeHosts = %v, want [example.test api.example.test]", got)
	}
	if got := taskScopeHosts(nil); len(got) != 0 {
		t.Fatalf("taskScopeHosts(nil) = %v, want empty", got)
	}
}

// TR-13: clearing must be a safe no-op when the traffic store / pg are absent
// (unit tests, capture disabled) and must not panic for unknown tasks.
func TestClearTaskHostPoliciesNilSafe(t *testing.T) {
	m := &Manager{}
	m.clearTaskHostPolicies(424242) // no traffic, no pg: must not panic
	m2 := &Manager{traffic: &traffic.Traffic{}}
	m2.clearTaskHostPolicies(424242) // traffic present, pg nil: clears all-for-task, must not panic
}

// AG-15: the capture-off finding downgrade only fires when production agent
// construction wires SetCaptureEnabled; the agent-side mechanism alone
// (nil resolver = allow) silently disables it. Pin the wiring by source
// scan so a future refactor cannot unwire it unnoticed.
func TestCaptureEnabledWiredInAgentsForTask(t *testing.T) {
	b, err := os.ReadFile("task_llm.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, marker := range []string{"wk.SetCaptureEnabled(", "pl.SetCaptureEnabled(", "main.SetCaptureEnabled("} {
		if !strings.Contains(src, marker) {
			t.Errorf("task_llm.go missing %s — AG-15 capture downgrade would be unwired in production", marker)
		}
	}
	if !strings.Contains(src, "TrafficEnabled()") {
		t.Error("task_llm.go capture wiring does not consult Manager.TrafficEnabled()")
	}
}
