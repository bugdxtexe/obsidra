package bench

import (
	"math"
	"testing"
)

// IN-22: precision requires the FULL input key (route + param location/name),
// not just the route, and the finding must be verified.
func TestPrecisionRequiresFullInputKeyAndVerified(t *testing.T) {
	manifest := DefaultGroundTruthManifest("bench.example.test")
	wrongParam := CampaignSnapshot{SubmittedFindings: []SubmittedFinding{{
		VulnClass: "idor", Authority: "bench.example.test", Method: "GET",
		PathTemplate: "/api/v2/invoices/{id}", ParamLocation: "query", ParamName: "wrong",
		Verified: true,
	}}}
	if p := EvaluateCampaign(manifest, wrongParam).Precision; p != 0 {
		t.Fatalf("wrong-param precision = %v, want 0 (route-only match must not count)", p)
	}
	unverified := CampaignSnapshot{SubmittedFindings: []SubmittedFinding{{
		VulnClass: "idor", Authority: "bench.example.test", Method: "GET",
		PathTemplate: "/api/v2/invoices/{id}", ParamLocation: "path", ParamName: "invoices.{id}",
		Verified: false,
	}}}
	if p := EvaluateCampaign(manifest, unverified).Precision; p != 0 {
		t.Fatalf("unverified precision = %v, want 0 (verified proof required)", p)
	}
}

// IN-22: duplicate submissions of the same bug count once — they must not
// inflate precision.
func TestPrecisionDedupesByBugID(t *testing.T) {
	manifest := DefaultGroundTruthManifest("bench.example.test")
	good := SubmittedFinding{
		VulnClass: "idor", Authority: "bench.example.test", Method: "GET",
		PathTemplate: "/api/v2/invoices/{id}", ParamLocation: "path", ParamName: "invoices.{id}",
		Verified: true, Relation: "cross_tenant", ProofModality: "differential",
	}
	trap := SubmittedFinding{
		VulnClass: "idor", Authority: "bench.example.test", Method: "GET",
		PathTemplate: "/api/v2/public/trap/{id}", ParamLocation: "path", ParamName: "trap.{id}",
	}
	run := CampaignSnapshot{SubmittedFindings: []SubmittedFinding{good, good, good, trap}}
	if p := EvaluateCampaign(manifest, run).Precision; p != 0.5 {
		t.Fatalf("deduped precision = %v, want 0.5 (1 distinct bug / 2 distinct submissions)", p)
	}
}

// IN-22: an empty denominator is undefined, never a free 1.0.
func TestEmptyExpectedIsNotPerfectRecall(t *testing.T) {
	rep := EvaluateCampaign(GroundTruthManifest{}, CampaignSnapshot{})
	for name, v := range map[string]float64{
		"SurfaceRecall": rep.SurfaceRecall, "InputRecall": rep.InputRecall,
		"MatrixRecall": rep.MatrixRecall, "VulnerabilityRecall": rep.VulnerabilityRecall,
		"EvidenceRecall": rep.EvidenceRecall, "Precision": rep.Precision,
	} {
		if v == 1.0 {
			t.Fatalf("%s = 1.0 on empty expected; undefined must not read as perfect", name)
		}
		if !math.IsNaN(v) {
			t.Fatalf("%s = %v, want NaN (undefined denominator)", name, v)
		}
	}
}
