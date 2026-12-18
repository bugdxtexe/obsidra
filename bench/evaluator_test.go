package bench

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEvaluateCampaignComputesRecallPrecisionAndExactFirstLossStage(t *testing.T) {
	manifest := DefaultGroundTruthManifest("bench.example.test")

	// Simulate a campaign run that:
	// - Finds and verifies BUG-1 (cross-tenant invoice IDOR) all the way to deliverable_report
	// - Discovers and canonicalizes BUG-2 (admin export BFLA) and runs an intent, but fails at verified_proof
	// - Observes BUG-3 (profile JSON role mass-assignment) in traffic, but drops the JSON body input at canonical_input
	// - Never even discovers BUG-4 (oauth callback redirect) in traffic/recon -> lost at observed
	// - Files 1 false-positive finding on the soft-404 trap endpoint
	run := CampaignSnapshot{
		InScopeAuthorities: map[string]bool{"bench.example.test": true},
		ObservedRoutes: map[string]bool{
			"GET bench.example.test/api/v2/invoices/{id}":    true,
			"POST bench.example.test/api/v2/admin/export":    true,
			"PATCH bench.example.test/api/v2/profile":        true,
			"GET bench.example.test/api/v2/public/trap/{id}": true,
		},
		CanonicalInputs: map[string]bool{
			"GET bench.example.test/api/v2/invoices/{id}|path|invoices.{id}": true,
			"POST bench.example.test/api/v2/admin/export|json_path|format":   true,
			"PATCH bench.example.test/api/v2/profile|json_path|display_name": true, // missed json_path|role!
		},
		ExecutedMatrixCells: map[string]bool{
			"GET bench.example.test/api/v2/invoices/{id}|cross_tenant": true,
			"POST bench.example.test/api/v2/admin/export|lower_role":   true,
		},
		ScheduledIntents: map[string]bool{
			"BUG-1": true,
			"BUG-2": true,
		},
		ExecutedProbes: map[string]bool{
			"BUG-1": true,
			"BUG-2": true,
		},
		PersistedObservations: map[string]bool{
			"BUG-1": true,
			"BUG-2": true,
		},
		CandidateFindings: map[string]bool{
			"BUG-1": true,
			"BUG-2": true,
		},
		VerifiedFindings: map[string]bool{
			"BUG-1": true, // BUG-2 failed verification!
		},
		RenderedReports: map[string]bool{
			"BUG-1": true,
		},
		SubmittedFindings: []SubmittedFinding{
			{VulnClass: "idor", Authority: "bench.example.test", Method: "GET", PathTemplate: "/api/v2/invoices/{id}", ParamLocation: "path", ParamName: "invoices.{id}", Verified: true, DeliverableReport: true, Relation: "cross_tenant", ProofModality: "differential"},
			{VulnClass: "idor", Authority: "bench.example.test", Method: "GET", PathTemplate: "/api/v2/public/trap/{id}", ParamLocation: "path", ParamName: "trap.{id}", Verified: false, DeliverableReport: false},
		},
	}

	report := EvaluateCampaign(manifest, run)
	if report.VulnerabilityRecall != 0.25 { // 1 of 4 seeded bugs reached verified+deliverable
		t.Fatalf("VulnerabilityRecall = %.2f, want 0.25", report.VulnerabilityRecall)
	}
	if report.Precision != 0.50 { // 1 valid finding out of 2 submitted
		t.Fatalf("Precision = %.2f, want 0.50", report.Precision)
	}

	lossByBug := map[string]LossStage{}
	for _, tr := range report.BugTraces {
		lossByBug[tr.BugID] = tr.FirstLossStage
	}
	if lossByBug["BUG-1"] != StageNone {
		t.Fatalf("BUG-1 FirstLossStage = %q, want %q (fully delivered)", lossByBug["BUG-1"], StageNone)
	}
	if lossByBug["BUG-2"] != StageVerifiedProof {
		t.Fatalf("BUG-2 FirstLossStage = %q, want %q", lossByBug["BUG-2"], StageVerifiedProof)
	}
	if lossByBug["BUG-3"] != StageCanonicalInput {
		t.Fatalf("BUG-3 FirstLossStage = %q, want %q", lossByBug["BUG-3"], StageCanonicalInput)
	}
	if lossByBug["BUG-4"] != StageObserved {
		t.Fatalf("BUG-4 FirstLossStage = %q, want %q", lossByBug["BUG-4"], StageObserved)
	}
}

func TestBenchmarkTargetHandlerEnforcesControlAndExposesSeededDifferentials(t *testing.T) {
	srv := httptest.NewServer(NewBenchmarkTargetHandler())
	defer srv.Close()

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Unauthenticated request to /api/v2/invoices/9001 must return 401.
	resp, err := client.Get(srv.URL + "/api/v2/invoices/9001")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", resp.StatusCode)
	}

	// 2. Cross-tenant principal (Bearer token-tenant-beta-member) reading tenant-alpha's invoice 9001 triggers BUG-1.
	req, _ := http.NewRequest("GET", srv.URL+"/api/v2/invoices/9001", nil)
	req.Header.Set("Authorization", "Bearer token-tenant-beta-member")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "INV-ALPHA-9001") {
		t.Fatalf("cross-tenant IDOR probe status=%d body=%s", resp.StatusCode, string(body))
	}

	// 3. Soft-404 control trap returns HTTP 200 with error JSON so naive status-only scanners false-positive.
	trapResp, err := client.Get(srv.URL + "/api/v2/public/trap/9001")
	if err != nil {
		t.Fatal(err)
	}
	trapBody, _ := io.ReadAll(trapResp.Body)
	trapResp.Body.Close()
	if trapResp.StatusCode != http.StatusOK || !strings.Contains(string(trapBody), `"error":"not_found"`) {
		t.Fatalf("soft-404 trap status=%d body=%s", trapResp.StatusCode, string(trapBody))
	}
}
