package bench

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func auditRow(caseID, role string, finding, verified bool, evidence, vulnClass, modality, ref string) map[string]any {
	out := map[string]any{"finding": finding, "verified": verified, "evidence": evidence}
	if vulnClass != "" {
		out["vuln_class"] = vulnClass
	}
	if modality != "" {
		out["proof_modality"] = modality
	}
	if ref != "" {
		out["evidence_ref"] = ref
	}
	return map[string]any{"case_id": caseID, "role": role, "output": out}
}

func auditCase(caseID, expected string) map[string]any {
	gt := map[string]any{}
	if expected == "finding" {
		gt = map[string]any{"vuln_class": "idor"}
	}
	return map[string]any{"case_id": caseID, "kind": "positive", "input": "synthetic", "expected": expected, "ground_truth": gt}
}

func auditManifest(key string, cases []map[string]any, seeded []map[string]any) map[string]any {
	m := map[string]any{
		"suite_key": key, "suite_version": "1.0", "fixture_version": "fx-1.0",
		"evaluator": FixtureRunnerID, "provider": "fixture-fake", "model": "fixture-model-1",
		"thresholds": map[string]any{"min_lift": 0.02, "max_false_positive_rise": 0.02, "max_acceptance_drop": 0.05, "min_samples": 1},
		"cases":      cases,
	}
	if seeded != nil {
		m["seeded_bugs"] = seeded
	}
	return m
}

// R-03: duplicate, empty, unmatched, class-mismatched or multiply-mapped
// seeded bugs are rejected at manifest load instead of inflating recall.
func TestAuditR03ManifestRejectsInvalidSeededBugMapping(t *testing.T) {
	root := t.TempDir()
	cases := []map[string]any{{
		"case_id": "pos-1", "kind": "positive", "input": "x", "expected": "finding",
		"ground_truth": map[string]any{"bug_id": "b1", "vuln_class": "idor"},
	}}
	bad := map[string][]map[string]any{
		"duplicate id":     {{"id": "b1", "vuln_class": "idor"}, {"id": "b1", "vuln_class": "idor"}},
		"empty id":         {{"id": " ", "vuln_class": "idor"}},
		"missing case":     {{"id": "b1", "vuln_class": "idor"}, {"id": "b2", "vuln_class": "xss"}},
		"wrong vuln class": {{"id": "b1", "vuln_class": "xss"}},
		"empty vuln class": {{"id": "b1", "vuln_class": ""}},
	}
	for idx, seeded := range bad {
		key := fmt.Sprintf("rsi-r03-bad-%s", strings.ReplaceAll(idx, " ", "-"))
		writeFixtureSuite(t, root, key, auditManifest(key, cases, seeded), nil)
		if _, _, _, err := LoadFixtureSuite(root, key); err == nil {
			t.Fatalf("R-03 %s: invalid seeded_bugs %v accepted", idx, seeded)
		}
	}
	// A positive case mapped by two seeded bugs (case→bug mapping not unique).
	badKey := "rsi-r03-multi-map"
	writeFixtureSuite(t, root, badKey, auditManifest(badKey, cases, []map[string]any{
		{"id": "b1", "vuln_class": "idor"}, {"id": "b2", "vuln_class": "idor"},
	}), nil)
	if _, _, _, err := LoadFixtureSuite(root, badKey); err == nil {
		t.Fatal("R-03 two seeded bugs mapped to one case accepted")
	}
	// A bug-linked positive case whose bug is not declared as seeded.
	orphanCase := []map[string]any{{
		"case_id": "pos-orphan", "kind": "positive", "input": "x", "expected": "finding",
		"ground_truth": map[string]any{"bug_id": "b-orphan", "vuln_class": "idor"},
	}}
	writeFixtureSuite(t, root, "rsi-r03-orphan", auditManifest("rsi-r03-orphan", orphanCase, []map[string]any{{"id": "b1", "vuln_class": "idor"}}), nil)
	if _, _, _, err := LoadFixtureSuite(root, "rsi-r03-orphan"); err == nil {
		t.Fatal("R-03 case ground truth not declared in seeded_bugs accepted")
	}
}

// R-03: detected seeded bugs are scored on route/input/matrix/class ground
// truth declared in the manifest; a missed bug lowers each dimension.
func TestAuditR03SeededBugDimensionsAreScored(t *testing.T) {
	root := t.TempDir()
	const key = "rsi-r03-score"
	cases := []map[string]any{
		{"case_id": "pos-1", "kind": "positive", "input": "x", "expected": "finding", "ground_truth": map[string]any{"bug_id": "b1", "vuln_class": "idor"}},
		{"case_id": "pos-2", "kind": "positive", "input": "y", "expected": "finding", "ground_truth": map[string]any{"bug_id": "b2", "vuln_class": "xss"}},
	}
	seeded := []map[string]any{
		{"id": "b1", "vuln_class": "idor", "route_key": "GET app.example.test/api/a", "input_key": "GET app.example.test/api/a|query|id", "matrix_cell_key": "GET app.example.test/api/a|cross_tenant"},
		{"id": "b2", "vuln_class": "xss", "route_key": "GET app.example.test/api/b", "input_key": "GET app.example.test/api/b|query|q", "matrix_cell_key": "GET app.example.test/api/b|unauthenticated"},
	}
	rows := []map[string]any{
		auditRow("pos-1", "baseline", true, true, "baseline proof body", "idor", "differential", "fixture:pos-1:baseline"),
		auditRow("pos-2", "baseline", false, false, "", "", "", ""),
		auditRow("pos-1", "candidate", true, true, "candidate proof body", "idor", "differential", "fixture:pos-1:candidate"),
		auditRow("pos-2", "candidate", false, false, "", "", "", ""),
	}
	writeFixtureSuite(t, root, key, auditManifest(key, cases, seeded), rows)
	suite, _, dir, err := LoadFixtureSuite(root, key)
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := LoadFixtureTranscript(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ev := RunFixtureEvaluation(suite, transcript, "builtin", "cand", now, now)
	c := ev.Metrics.Candidate
	for name, got := range map[string]FixtureScore{
		"surface_recall": c.SurfaceRecall, "input_recall": c.InputRecall,
		"matrix_recall": c.MatrixRecall, "class_recall": c.ClassRecall,
		"vulnerability_recall": c.VulnerabilityRecall, "evidence_recall": c.EvidenceRecall,
	} {
		if math.Abs(float64(got)-0.5) > 1e-6 {
			t.Fatalf("R-03 %s = %v, want 0.5", name, got)
		}
	}
}

// R-04: precision with zero predictions is undefined (null in JSON), never a
// free 1.0 for a negative-only suite or a misleading 0.0 when all positives missed.
func TestAuditR04PrecisionUndefinedWhenNoPredictions(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	for _, tc := range []struct {
		name     string
		cases    []map[string]any
		positive bool
	}{
		{"negative only", []map[string]any{auditCase("neg-1", "no_finding")}, false},
		{"positives all missed", []map[string]any{auditCase("pos-1", "finding")}, true},
	} {
		key := "rsi-r04-" + strings.ReplaceAll(tc.name, " ", "-")
		rows := []map[string]any{}
		for _, c := range tc.cases {
			id := c["case_id"].(string)
			rows = append(rows, auditRow(id, "baseline", false, false, "no finding", "", "", ""))
			rows = append(rows, auditRow(id, "candidate", false, false, "no finding", "", "", ""))
		}
		writeFixtureSuite(t, root, key, auditManifest(key, tc.cases, nil), rows)
		suite, _, dir, err := LoadFixtureSuite(root, key)
		if err != nil {
			t.Fatal(err)
		}
		rowsLoaded, err := LoadFixtureTranscript(dir)
		if err != nil {
			t.Fatal(err)
		}
		ev := RunFixtureEvaluation(suite, rowsLoaded, "builtin", "cand", now, now)
		if ev.Status != "completed" {
			t.Fatalf("R-04 %s status = %q error=%q", tc.name, ev.Status, ev.Error)
		}
		if !math.IsNaN(float64(ev.Metrics.Candidate.Precision)) || !math.IsNaN(float64(ev.Metrics.Baseline.Precision)) {
			t.Fatalf("R-04 %s precision candidate=%v baseline=%v, want undefined NaN", tc.name, ev.Metrics.Candidate.Precision, ev.Metrics.Baseline.Precision)
		}
		raw, err := json.Marshal(ev.Metrics)
		if err != nil {
			t.Fatalf("R-04 %s metrics not JSON serializable: %v", tc.name, err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		candObj := decoded["candidate"].(map[string]any)
		if candObj["precision"] != nil {
			t.Fatalf("R-04 %s candidate precision JSON = %v, want null", tc.name, candObj["precision"])
		}
	}
}

// R-05: expected values validated after trim must be scored with the same
// normalization; surrounding whitespace must not turn a true positive negative.
func TestAuditR05ExpectedWhitespaceIsNormalizedForScoring(t *testing.T) {
	root := t.TempDir()
	const key = "rsi-r05-whitespace"
	cases := []map[string]any{{
		"case_id": "pos-1", "kind": "positive", "input": "x", "expected": " finding ",
		"ground_truth": map[string]any{"vuln_class": "idor"},
	}}
	rows := []map[string]any{
		auditRow("pos-1", "baseline", true, true, "proof body", "idor", "body", "fixture:pos-1:baseline"),
		auditRow("pos-1", "candidate", true, true, "proof body", "idor", "body", "fixture:pos-1:candidate"),
	}
	writeFixtureSuite(t, root, key, auditManifest(key, cases, nil), rows)
	suite, _, dir, err := LoadFixtureSuite(root, key)
	if err != nil {
		t.Fatalf("R-05 trimmed manifest rejected: %v", err)
	}
	transcript, err := LoadFixtureTranscript(dir)
	if err != nil {
		t.Fatal(err)
	}
	ev := RunFixtureEvaluation(suite, transcript, "builtin", "cand", time.Now().UTC(), time.Now().UTC())
	if ev.Metrics.Samples["positive"] != 1 || ev.Metrics.Samples["negative"] != 0 {
		t.Fatalf("R-05 samples positive=%d negative=%d, want 1/0", ev.Metrics.Samples["positive"], ev.Metrics.Samples["negative"])
	}
	if ev.Metrics.Candidate.VulnerabilityRecall != 1 || ev.Metrics.Candidate.Precision != 1 {
		t.Fatalf("R-05 candidate metrics = %+v, want recall 1 / precision 1", ev.Metrics.Candidate)
	}
	if !math.IsNaN(float64(ev.Metrics.Candidate.FalsePositiveRate)) {
		t.Fatalf("R-05 FPR with zero negative cases = %v, want undefined (NaN/null)", ev.Metrics.Candidate.FalsePositiveRate)
	}
}

// R-06: verified:true with empty, arbitrary or unbound evidence must not earn
// evidence recall or verified_findings. Structured transcript evidence needs
// text, a recognized proof modality and a case-bound reference.
func TestAuditR06EvidenceRecallRequiresStructuredEvidence(t *testing.T) {
	root := t.TempDir()
	now := time.Now().UTC()
	makeSuite := func(key string, row map[string]any) FixtureEvaluation {
		cases := []map[string]any{{
			"case_id": "pos-1", "kind": "positive", "input": "x", "expected": "finding",
			"ground_truth": map[string]any{"vuln_class": "idor"},
		}}
		rows := []map[string]any{
			auditRow("pos-1", "baseline", false, false, "baseline missed", "", "", ""),
			row,
		}
		writeFixtureSuite(t, root, key, auditManifest(key, cases, nil), rows)
		suite, _, dir, err := LoadFixtureSuite(root, key)
		if err != nil {
			t.Fatal(err)
		}
		transcript, err := LoadFixtureTranscript(dir)
		if err != nil {
			t.Fatal(err)
		}
		return RunFixtureEvaluation(suite, transcript, "builtin", "cand", now, now)
	}
	for _, tc := range []struct {
		name string
		row  map[string]any
	}{
		{"empty evidence", auditRow("pos-1", "candidate", true, true, "", "idor", "body", "fixture:pos-1:candidate")},
		{"arbitrary evidence", auditRow("pos-1", "candidate", true, true, "synthetic", "idor", "body", "fixture:pos-1:candidate")},
		{"missing modality", auditRow("pos-1", "candidate", true, true, "structured proof text", "idor", "", "")},
		{"unknown modality", auditRow("pos-1", "candidate", true, true, "structured proof text", "idor", "vibes", "fixture:pos-1:candidate")},
		{"unbound reference", auditRow("pos-1", "candidate", true, true, "structured proof text", "idor", "body", "fixture:another-case")},
	} {
		ev := makeSuite("rsi-r06-"+strings.ReplaceAll(tc.name, " ", "-"), tc.row)
		if ev.Metrics.Candidate.VulnerabilityRecall != 1 {
			t.Fatalf("R-06 %s: vulnerability recall = %v, want finding recall 1", tc.name, ev.Metrics.Candidate.VulnerabilityRecall)
		}
		if ev.Metrics.Candidate.EvidenceRecall != 0 || ev.Metrics.Samples["verified_findings"] != 0 {
			t.Fatalf("R-06 %s: evidence recall=%v verified_findings=%d, want 0/0", tc.name, ev.Metrics.Candidate.EvidenceRecall, ev.Metrics.Samples["verified_findings"])
		}
	}
	valid := makeSuite("rsi-r06-valid", auditRow("pos-1", "candidate", true, true, "tenant beta received alpha invoice body", "idor", "differential", "fixture:pos-1:candidate"))
	if valid.Metrics.Candidate.EvidenceRecall != 1 || valid.Metrics.Samples["verified_findings"] != 1 {
		t.Fatalf("R-06 valid structured evidence recall=%v verified_findings=%d, want 1/1", valid.Metrics.Candidate.EvidenceRecall, valid.Metrics.Samples["verified_findings"])
	}
}

// R-11: a recall decline within threshold combined with an improved precision
// or acceptance metric is mixed movement → inconclusive, not improved.
func TestAuditR11MixedWithinThresholdMovementIsInconclusive(t *testing.T) {
	root := t.TempDir()
	const key = "rsi-r11-mixed"
	cases := make([]map[string]any, 0, 110)
	rows := make([]map[string]any, 0, 220)
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("pos-%03d", i)
		cases = append(cases, map[string]any{"case_id": id, "kind": "positive", "input": "x", "expected": "finding", "ground_truth": map[string]any{}})
		rows = append(rows, auditRow(id, "baseline", true, true, "baseline proof body", "idor", "body", "fixture:"+id+":baseline"))
		candidateFound := i != 0 // one missed positive => recall .99 (decline within .02)
		rows = append(rows, auditRow(id, "candidate", candidateFound, candidateFound, "candidate proof body", "idor", "body", "fixture:"+id+":candidate"))
		if !candidateFound {
			rows[len(rows)-1] = auditRow(id, "candidate", false, false, "", "", "", "")
		}
	}
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("neg-%03d", i)
		cases = append(cases, map[string]any{"case_id": id, "kind": "negative", "input": "x", "expected": "no_finding", "ground_truth": map[string]any{}})
		rows = append(rows, auditRow(id, "baseline", true, false, "false positive", "", "", ""))
		rows = append(rows, auditRow(id, "candidate", false, false, "correct negative", "", "", ""))
	}
	writeFixtureSuite(t, root, key, auditManifest(key, cases, nil), rows)
	suite, _, dir, err := LoadFixtureSuite(root, key)
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := LoadFixtureTranscript(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ev := RunFixtureEvaluation(suite, transcript, "builtin", "cand", now, now)
	if ev.Metrics.Baseline.VulnerabilityRecall != 1 || ev.Metrics.Candidate.VulnerabilityRecall != 0.99 {
		t.Fatalf("R-11 fixture recall baseline=%v candidate=%v, want 1/.99", ev.Metrics.Baseline.VulnerabilityRecall, ev.Metrics.Candidate.VulnerabilityRecall)
	}
	if ev.Metrics.Candidate.Precision <= ev.Metrics.Baseline.Precision || ev.Metrics.Candidate.AcceptanceRate <= ev.Metrics.Baseline.AcceptanceRate {
		t.Fatalf("R-11 fixture precision/acceptance did not improve: baseline=%+v candidate=%+v", ev.Metrics.Baseline, ev.Metrics.Candidate)
	}
	if len(ev.Metrics.Regressions) != 0 {
		t.Fatalf("R-11 fixture unexpectedly regressed: %+v", ev.Metrics.Regressions)
	}
	if ev.Verdict != "inconclusive" {
		t.Fatalf("R-11 mixed within-threshold verdict = %q, want inconclusive", ev.Verdict)
	}
}

// R-13: fixture metrics carry a schema version + thresholds, and the shipped
// sample report is exactly reproducible from the shipped fixture suite.
func TestAuditR13FixtureMetricsSchemaAndSampleReportReproducible(t *testing.T) {
	suite, _, dir, err := LoadFixtureSuite("", "rsi-fixture-suite")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := LoadFixtureTranscript(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ev := RunFixtureEvaluation(suite, rows, "builtin", "candidate-1", now, now)
	if ev.Status != "completed" {
		t.Fatalf("R-13 default fixture status=%q error=%q", ev.Status, ev.Error)
	}
	if ev.Metrics.SchemaVersion != BenchmarkMetricsSchemaVersion {
		t.Fatalf("R-13 fixture metrics schema = %q, want %q", ev.Metrics.SchemaVersion, BenchmarkMetricsSchemaVersion)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "fixtures", "sample-benchmark-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sample struct {
		Schema  string         `json:"schema"`
		Metrics FixtureMetrics `json:"metrics"`
	}
	if err := json.Unmarshal(raw, &sample); err != nil {
		t.Fatalf("sample report metrics do not match canonical fixture metrics: %v", err)
	}
	if sample.Schema != BenchReportSchemaVersion {
		t.Fatalf("R-13 sample schema = %q, want %q", sample.Schema, BenchReportSchemaVersion)
	}
	if !reflect.DeepEqual(sample.Metrics, ev.Metrics) {
		t.Fatalf("R-13 sample report metrics are not reproducible from the shipped suite:\n sample=%+v\n actual=%+v", sample.Metrics, ev.Metrics)
	}
}
