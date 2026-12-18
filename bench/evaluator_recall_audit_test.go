package bench

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// R-07: a submitted finding whose route differs only by HTTP path case, or
// whose parameter name differs by case, is not the same input as the
// lowercase seeded bug. Precision must drop to zero.
func TestAuditR07PrecisionPreservesPathAndParamCase(t *testing.T) {
	manifest := DefaultGroundTruthManifest("bench.example.test")
	base := SubmittedFinding{
		VulnClass: "idor", Authority: "bench.example.test", Method: "GET",
		PathTemplate: "/api/v2/invoices/{id}", ParamLocation: "path", ParamName: "invoices.{id}",
		Verified: true, DeliverableReport: true,
		Relation: "cross_tenant", ProofModality: "differential",
	}
	for name, mutate := range map[string]func(*SubmittedFinding){
		"uppercase path":     func(s *SubmittedFinding) { s.PathTemplate = "/API/V2/INVOICES/{id}" },
		"uppercase param":    func(s *SubmittedFinding) { s.ParamName = "INVOICES.{ID}" },
		"uppercase location": func(s *SubmittedFinding) { s.ParamLocation = "PATH" },
	} {
		sub := base
		mutate(&sub)
		rep := EvaluateCampaign(manifest, CampaignSnapshot{SubmittedFindings: []SubmittedFinding{sub}})
		if rep.Precision != 0 {
			t.Fatalf("R-07 %s: precision = %v, want 0 (case-folded non-match must not count)", name, rep.Precision)
		}
	}
	// Lower authority is canonical; method/authority case remain normalized.
	canonical := base
	canonical.Method = "get"
	canonical.Authority = "BENCH.EXAMPLE.TEST"
	if rep := EvaluateCampaign(manifest, CampaignSnapshot{SubmittedFindings: []SubmittedFinding{canonical}}); rep.Precision != 1 {
		t.Fatalf("R-07 canonical method/authority precision = %v, want 1", rep.Precision)
	}
}

// R-07: a verified, coordinate-matching submission is not proof unless it
// names the manifest's required privilege relation and proof modality.
func TestAuditR07PrecisionRequiresRelationAndProofModality(t *testing.T) {
	manifest := DefaultGroundTruthManifest("bench.example.test")
	base := SubmittedFinding{
		VulnClass: "idor", Authority: "bench.example.test", Method: "GET",
		PathTemplate: "/api/v2/invoices/{id}", ParamLocation: "path", ParamName: "invoices.{id}",
		Verified: true, DeliverableReport: true,
	}
	withoutProof := base
	if rep := EvaluateCampaign(manifest, CampaignSnapshot{SubmittedFindings: []SubmittedFinding{withoutProof}}); rep.Precision != 0 {
		t.Fatalf("R-07 missing relation/modality precision = %v, want 0", rep.Precision)
	}
	withProof := base
	withProof.Relation = "cross_tenant"
	withProof.ProofModality = "differential"
	if rep := EvaluateCampaign(manifest, CampaignSnapshot{SubmittedFindings: []SubmittedFinding{withProof}}); rep.Precision != 1 {
		t.Fatalf("R-07 matching relation/modality precision = %v, want 1", rep.Precision)
	}
	wrongRelation := withProof
	wrongRelation.Relation = "same_tenant"
	if rep := EvaluateCampaign(manifest, CampaignSnapshot{SubmittedFindings: []SubmittedFinding{wrongRelation}}); rep.Precision != 0 {
		t.Fatalf("R-07 wrong relation precision = %v, want 0", rep.Precision)
	}
	wrongModality := withProof
	wrongModality.ProofModality = "timing"
	if rep := EvaluateCampaign(manifest, CampaignSnapshot{SubmittedFindings: []SubmittedFinding{wrongModality}}); rep.Precision != 0 {
		t.Fatalf("R-07 wrong proof modality precision = %v, want 0", rep.Precision)
	}
}

// R-08: an empty CampaignSnapshot has missing telemetry. It must not report
// measured zero recall, scope losses, or an unmarshalable NaN report.
func TestAuditR08EmptySnapshotIsExplicitlyInsufficientData(t *testing.T) {
	manifest := DefaultGroundTruthManifest("bench.example.test")
	rep := EvaluateCampaign(manifest, CampaignSnapshot{})
	if rep.Status != "insufficient_data" {
		t.Fatalf("R-08 empty snapshot status = %q, want insufficient_data", rep.Status)
	}
	if len(rep.MissingTelemetry) == 0 {
		t.Fatal("R-08 empty snapshot must identify missing telemetry")
	}
	if rep.FirstLossByStage[StageScope] != 0 {
		t.Fatalf("R-08 empty snapshot fabricated %d scope losses; want none", rep.FirstLossByStage[StageScope])
	}
	for _, tr := range rep.BugTraces {
		if tr.FirstLossStage == StageScope {
			t.Fatalf("R-08 empty snapshot attributed bug %s to scope loss", tr.BugID)
		}
		if tr.FirstLossStage != StageUnmeasured {
			t.Fatalf("R-08 missing telemetry bug %s stage = %q, want %q", tr.BugID, tr.FirstLossStage, StageUnmeasured)
		}
	}
	raw, err := jsonMarshalForAudit(rep)
	if err != nil {
		t.Fatalf("R-08 report with undefined metrics must be JSON serializable: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("R-08 report JSON invalid: %v", err)
	}
	if decoded["status"] != "insufficient_data" {
		t.Fatalf("R-08 serialized status = %v", decoded["status"])
	}
	for _, key := range []string{"surface_recall", "input_recall", "matrix_recall", "vulnerability_recall", "evidence_recall", "precision"} {
		if v, ok := decoded[key]; !ok || v != nil {
			t.Fatalf("R-08 serialized %s = %v (present=%v), want explicit null", key, v, ok)
		}
	}
}

// R-08: a present-but-empty telemetry map is a measured zero / scope loss;
// only a nil map is missing telemetry. The two must not be conflated.
func TestAuditR08MeasuredEmptyTelemetryIsNotMissing(t *testing.T) {
	manifest := DefaultGroundTruthManifest("bench.example.test")
	measuredEmpty := CampaignSnapshot{
		InScopeAuthorities:    map[string]bool{},
		ObservedRoutes:        map[string]bool{},
		CanonicalInputs:       map[string]bool{},
		ExecutedMatrixCells:   map[string]bool{},
		ScheduledIntents:      map[string]bool{},
		ExecutedProbes:        map[string]bool{},
		PersistedObservations: map[string]bool{},
		CandidateFindings:     map[string]bool{},
		VerifiedFindings:      map[string]bool{},
		RenderedReports:       map[string]bool{},
		SubmittedFindings:     []SubmittedFinding{},
	}
	rep := EvaluateCampaign(manifest, measuredEmpty)
	if len(rep.MissingTelemetry) != 0 {
		t.Fatalf("R-08 measured-empty snapshot reported missing telemetry: %v", rep.MissingTelemetry)
	}
	if rep.SurfaceRecall != 0 || rep.InputRecall != 0 || rep.MatrixRecall != 0 || rep.VulnerabilityRecall != 0 || rep.EvidenceRecall != 0 {
		t.Fatalf("R-08 measured-empty recalls = %+v, want measured zeros", rep)
	}
	if rep.FirstLossByStage[StageScope] != len(manifest.SeededBugs) {
		t.Fatalf("R-08 measured-empty scope losses = %d, want %d", rep.FirstLossByStage[StageScope], len(manifest.SeededBugs))
	}
	if rep.Status != "insufficient_data" {
		// No submissions makes precision undefined, so the overall report may
		// still be partial, but it must not be labelled measured.
		t.Fatalf("R-08 measured-empty report status = %q, want insufficient_data (precision undefined)", rep.Status)
	}
}

// R-12: the default ground-truth manifest identifies its schema, corpus,
// version and content digest; the evaluation report carries the same
// provenance so a score cannot silently move to a different denominator.
func TestAuditR12GroundTruthManifestAndReportProvenance(t *testing.T) {
	manifest := DefaultGroundTruthManifest("bench.example.test")
	var rawManifest map[string]any
	mraw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mraw, &rawManifest); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schema_version", "corpus_id", "version", "digest"} {
		if v, ok := rawManifest[key].(string); !ok || strings.TrimSpace(v) == "" {
			t.Fatalf("R-12 manifest missing %s: %s", key, string(mraw))
		}
	}
	digest := manifest.Digest
	if len(digest) != 64 {
		t.Fatalf("R-12 manifest digest = %q, want 64 hex", digest)
	}
	// Changing a seeded bug must change the digest, not reuse a stale label.
	mutated := manifest
	mutated.SeededBugs = append([]SeededBug(nil), manifest.SeededBugs...)
	mutated.SeededBugs[0].PathTemplate = "/api/v3/invoices/{id}"
	if got := GroundTruthManifestDigest(mutated); got == digest || got == "" {
		t.Fatalf("R-12 mutated manifest digest = %q, want new digest different from %q", got, digest)
	}
	rep := EvaluateCampaign(manifest, CampaignSnapshot{})
	rr, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var rawRep map[string]any
	if err := json.Unmarshal(rr, &rawRep); err != nil {
		t.Fatal(err)
	}
	if rawRep["corpus_id"] != manifest.CorpusID || rawRep["manifest_version"] != manifest.Version || rawRep["manifest_digest"] != digest {
		t.Fatalf("R-12 report provenance = corpus=%v version=%v digest=%v; want %q/%q/%q", rawRep["corpus_id"], rawRep["manifest_version"], rawRep["manifest_digest"], manifest.CorpusID, manifest.Version, digest)
	}
}

func jsonMarshalForAudit(v any) ([]byte, error) {
	if math.IsNaN(0) { // keep math imported and make intent explicit
		return nil, nil
	}
	return json.Marshal(v)
}
