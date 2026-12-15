package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func completeArtifactForTest() DiscoveryArtifact {
	return DiscoveryArtifact{
		WordlistRun: DiscoveryWordlistRun{
			Wordlist:      "skills/api-recon/wordlists/api.txt",
			EntriesTested: 500,
			Discovered:    []string{"/api/v1/contacts"},
			TrafficIDs:    []string{"tx-wordlist-1", "tx-wordlist-2"},
		},
		NestedPaths:          []string{"/api/v1/contacts/{id}"},
		ParametersTested:     []string{"id"},
		MethodMatrix:         []string{"GET", "POST"},
		StaticDocsJSReviewed: []string{"/openapi.json"},
	}
}

// A bare self-attested entries_tested integer must not satisfy check (a):
// the count needs evidence refs (traffic/exchange IDs or tool-output refs).
func TestDiscoveryArtifactRequiresEvidenceRefsNotBareCount(t *testing.T) {
	art := completeArtifactForTest()
	art.WordlistRun.TrafficIDs = nil
	art.WordlistRun.ToolOutputRefs = nil
	missing := art.MissingChecks()
	joined := strings.Join(missing, ";")
	if !strings.Contains(joined, "(a)") {
		t.Fatalf("bare entries_tested without evidence refs must fail check (a), missing=%v", missing)
	}

	art.WordlistRun.ToolOutputRefs = []string{"wordlist-run-2026-001"}
	if missing := art.MissingChecks(); len(missing) != 0 {
		t.Fatalf("tool_output_refs must back the count, missing=%v", missing)
	}
}

// Hostless claims must not be vouched by another host's artifact, and a
// claimed host must match the artifact host exactly.
func TestDiscoveryCoverageMatchesHostExactly(t *testing.T) {
	withHost := []storedDiscoveryCoverage{{surface: "https://api.lab.local/", host: "api.lab.local"}}
	hostless := []storedDiscoveryCoverage{{surface: "some surface", host: ""}}

	if discoveryCoverageMatches(withHost, nil) {
		t.Fatal("hostless claim must NOT match a host-bound artifact")
	}
	if !discoveryCoverageMatches(hostless, nil) {
		t.Fatal("hostless claim must match a hostless artifact")
	}
	if !discoveryCoverageMatches(withHost, []string{"api.lab.local"}) {
		t.Fatal("exact host claim must match the artifact host")
	}
	if discoveryCoverageMatches(withHost, []string{"other.lab.local"}) {
		t.Fatal("different host claim must not match")
	}
	if discoveryCoverageMatches(withHost, []string{"api.lab.local", "other.lab.local"}) {
		t.Fatal("every claimed host must match; one unmatched host must fail the claim")
	}
	if discoveryCoverageMatches(hostless, []string{"api.lab.local"}) {
		t.Fatal("hosted claim must not match a hostless artifact")
	}
}

// The fact scan must paginate past the old fixed 500 cap: an artifact older
// than 500 newer facts still vouches for its host's exhaustion claim.
func TestDiscoveryCoveragePaginatesPastFactCap(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	art := completeArtifactForTest()
	if _, err := recordDiscoveryCoverageFact(ts.ts, 0, "https://api.lab.local/", art); err != nil {
		t.Fatalf("record artifact fact: %v", err)
	}
	for i := 0; i < 505; i++ {
		if _, err := ts.ts.AddNode(db.KindFact, map[string]any{"summary": "filler"}, 0, "confirmed", "worker", nil); err != nil {
			t.Fatalf("add filler fact: %v", err)
		}
	}
	if !hasCompleteDiscoveryCoverageForClaim(ts.ts, "route space exhausted on https://api.lab.local/") {
		t.Fatal("paginated scan must find the artifact beyond the first 500 facts")
	}
}

// When an exchange verifier is wired, cited traffic IDs must actually exist.
func TestRecordCoverageVerifiesCitedTrafficIDs(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	ts.exchangeVerifier = func(_ context.Context, exchangeID string) bool {
		return exchangeID == "tx-real"
	}
	cov := ts.recordCoverage()
	payload := func(trafficID string) string {
		return `{"surface":"https://api.lab.local/","risk_area":"route_discovery","outcome":"no_issue_found","evidence":"sweep","discovery_artifact":{"wordlist_run":{"wordlist":"w.txt","entries_tested":500,"traffic_ids":["` + trafficID + `"]},"nested_paths":["/a/{id}"],"parameters_tested":["id"],"method_matrix":["GET"],"static_docs_js_reviewed":["/openapi.json"]}}`
	}
	res, err := cov.Call(context.Background(), json.RawMessage(payload("tx-invented")), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "tx-invented") {
		t.Fatalf("invented traffic_id must be refused, got err=%v res=%s", err, res.Flatten())
	}
	res, err = cov.Call(context.Background(), json.RawMessage(payload("tx-real")), nil)
	if err != nil || res.IsError {
		t.Fatalf("real traffic_id must be accepted, got err=%v res=%s", err, res.Flatten())
	}
}

// Live task 83 work#8 sent wordlist_run.discovered as a count (153). The old
// []string decoder rejected the whole call with an unmarshal error. A numeric
// count (and string) must be tolerated without loosening the five checks.
func TestRecordCoverageToleratesNumericDiscoveredCount(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	cov := ts.recordCoverage()
	payload := `{"surface":"https://store.atom.com.mm/mytmapi/","risk_area":"route_discovery","outcome":"no_issue_found","evidence":"sweep","discovery_artifact":{
		"wordlist_run":{"wordlist":"APK-derived api_annotations.txt (153 paths)","entries_tested":165,"discovered":153,"traffic_ids":["tx-1","tx-2"]},
		"nested_paths":["/mytmapi/v1/en/balance-transfer"],
		"parameters_tested":["msisdn"],
		"method_matrix":["GET","POST"],
		"static_docs_js_reviewed":["APK Retrofit annotations"]
	}}`
	res, err := cov.Call(context.Background(), json.RawMessage(payload), nil)
	if err != nil || res.IsError {
		t.Fatalf("numeric discovered count must be accepted: err=%v res=%s", err, res.Flatten())
	}
	var run DiscoveryWordlistRun
	if err := json.Unmarshal([]byte(`{"wordlist":"w","entries_tested":165,"discovered":153,"traffic_ids":["t"]}`), &run); err != nil {
		t.Fatalf("numeric discovered unmarshal: %v", err)
	}
	if len(run.Discovered) != 1 || run.Discovered[0] != "153" {
		t.Fatalf("numeric discovered = %v, want [153]", run.Discovered)
	}
}
