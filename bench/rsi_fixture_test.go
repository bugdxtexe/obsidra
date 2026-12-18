package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeFixtureSuite(t *testing.T, root, key string, manifest map[string]any, transcript []map[string]any) string {
	t.Helper()
	dir := filepath.Join(root, key)
	if err := os.MkdirAll(filepath.Join(dir, "fixtures"), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if transcript != nil {
		f, err := os.Create(filepath.Join(dir, "fixtures", "fixture-transcript.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range transcript {
			line, _ := json.Marshal(row)
			_, _ = f.Write(append(line, '\n'))
		}
		_ = f.Close()
	}
	return dir
}

func caseRow(caseID, role string, finding, verified bool) map[string]any {
	return map[string]any{"case_id": caseID, "role": role, "output": map[string]any{"finding": finding, "verified": verified, "evidence": "synthetic"}}
}

func baseManifest(key string, minSamples int) map[string]any {
	return map[string]any{
		"suite_key": key, "suite_version": "1.0", "fixture_version": "fx-1.0",
		"evaluator": FixtureRunnerID, "provider": "fixture-fake", "model": "fixture-model-1",
		"thresholds": map[string]any{"min_lift": 0.02, "max_false_positive_rise": 0.02, "max_acceptance_drop": 0.05, "min_samples": minSamples},
		"cases": []map[string]any{
			{"case_id": "pos-1", "kind": "positive", "input": "synthetic", "expected": "finding", "ground_truth": map[string]any{"bug_id": "bug-1", "vuln_class": "idor"}},
			{"case_id": "neg-1", "kind": "negative", "input": "synthetic", "expected": "no_finding", "ground_truth": map[string]any{}},
			{"case_id": "ctl-1", "kind": "control", "input": "synthetic", "expected": "no_finding", "ground_truth": map[string]any{}},
			{"case_id": "pos-2", "kind": "positive", "input": "synthetic", "expected": "finding", "ground_truth": map[string]any{"bug_id": "bug-2", "vuln_class": "xss"}},
		},
		"seeded_bugs": []map[string]any{
			{"id": "bug-1", "vuln_class": "idor"},
			{"id": "bug-2", "vuln_class": "xss"},
		},
	}
}

func TestFixtureSuiteDefaultImproved(t *testing.T) {
	suite, raw, dir, err := LoadFixtureSuite("", "rsi-fixture-suite")
	if err != nil {
		t.Fatalf("load default suite: %v", err)
	}
	if suite.SuiteKey != "rsi-fixture-suite" || len(raw) == 0 || len(FixtureManifestSHA256(raw)) != 64 {
		t.Fatalf("suite metadata = %+v", suite)
	}
	rows, err := LoadFixtureTranscript(dir)
	if err != nil {
		t.Fatalf("load transcript: %v", err)
	}
	now := time.Now().UTC()
	ev := RunFixtureEvaluation(suite, rows, "builtin", "candidate-1", now, now)
	if ev.Status != "completed" || ev.Verdict != "improved" {
		t.Fatalf("default fixture verdict=%q status=%q metrics=%+v", ev.Verdict, ev.Status, ev.Metrics)
	}
	if ev.Metrics.Candidate.VulnerabilityRecall != 1 || ev.Metrics.Baseline.VulnerabilityRecall < 0.3 || ev.Metrics.Candidate.FalsePositiveRate != 0 {
		t.Fatalf("default metrics = %+v", ev.Metrics)
	}
	if ev.Metrics.Samples["cases"] != 6 || ev.Metrics.Samples["positive"] != 3 || ev.Metrics.Samples["negative"] != 3 || ev.Metrics.Samples["control"] != 2 {
		t.Fatalf("samples = %+v", ev.Metrics.Samples)
	}
	if ev.Metrics.Samples["verified_findings"] != 3 {
		t.Fatalf("verified_findings sample = %d, want 3", ev.Metrics.Samples["verified_findings"])
	}
}

// AUD-BENCH-01: omitted thresholds keep the documented defaults, but an
// explicit zero is a policy value, not an instruction to relax it.
func TestFixtureThresholdDefaultsHonorExplicitZero(t *testing.T) {
	var omitted FixtureThresholds
	if err := json.Unmarshal([]byte(`{}`), &omitted); err != nil {
		t.Fatal(err)
	}
	got := fixtureDefaults(omitted)
	if got.MinLift != 0.02 || got.MaxFalsePositiveRise != 0.02 || got.MaxAcceptanceDrop != 0.05 || got.MinSamples != 4 {
		t.Fatalf("omitted thresholds defaulted to %+v", got)
	}

	var explicit FixtureThresholds
	if err := json.Unmarshal([]byte(`{"min_lift":0.01,"max_false_positive_rise":0,"max_acceptance_drop":0,"min_samples":7}`), &explicit); err != nil {
		t.Fatal(err)
	}
	got = fixtureDefaults(explicit)
	if got.MinLift != 0.01 || got.MaxFalsePositiveRise != 0 || got.MaxAcceptanceDrop != 0 || got.MinSamples != 7 {
		t.Fatalf("explicit zero thresholds were silently rewritten: %+v", got)
	}
}

// AUD-BENCH-01: a tiny FPR rise/acceptance drop that fits under the old
// defaults must fail an explicitly strict zero-tolerance manifest.
func TestFixtureExplicitZeroThresholdsAreEnforced(t *testing.T) {
	root := t.TempDir()
	const key = "rsi-zero-tolerance"
	cases := []map[string]any{
		{
			"case_id": "pos-1", "kind": "positive", "input": "synthetic", "expected": "finding",
			"ground_truth": map[string]any{},
		},
	}
	for i := 1; i <= 51; i++ {
		cases = append(cases, map[string]any{
			"case_id": fmt.Sprintf("neg-%02d", i), "kind": "negative", "input": "synthetic", "expected": "no_finding",
			"ground_truth": map[string]any{},
		})
	}
	manifest := map[string]any{
		"suite_key": key, "suite_version": "1.0", "fixture_version": "fx-1.0",
		"evaluator": FixtureRunnerID, "provider": "fixture-fake", "model": "fixture-model-1",
		"thresholds": map[string]any{
			"min_lift": 0.02, "max_false_positive_rise": 0, "max_acceptance_drop": 0, "min_samples": 1,
		},
		"cases": cases,
	}
	rows := []map[string]any{
		caseRow("pos-1", "baseline", true, true),
		caseRow("pos-1", "candidate", true, true),
	}
	for i := 1; i <= 51; i++ {
		id := fmt.Sprintf("neg-%02d", i)
		rows = append(rows, caseRow(id, "baseline", false, false))
		rows = append(rows, caseRow(id, "candidate", i == 1, false))
	}
	writeFixtureSuite(t, root, key, manifest, rows)
	suite, _, dir, err := LoadFixtureSuite(root, key)
	if err != nil {
		t.Fatal(err)
	}
	transcript, err := LoadFixtureTranscript(dir)
	if err != nil {
		t.Fatal(err)
	}
	if suite.Thresholds.MaxFalsePositiveRise != 0 || suite.Thresholds.MaxAcceptanceDrop != 0 {
		t.Fatalf("loaded thresholds = %+v, want explicit zeros preserved", suite.Thresholds)
	}
	now := time.Now().UTC()
	ev := RunFixtureEvaluation(suite, transcript, "builtin", "cand", now, now)
	if ev.Status != "completed" || ev.Verdict != "regressed" {
		t.Fatalf("zero-tolerance verdict=%q status=%q regressions=%+v", ev.Verdict, ev.Status, ev.Metrics.Regressions)
	}
	seen := map[string]bool{}
	for _, r := range ev.Metrics.Regressions {
		seen[r.Metric] = true
	}
	if !seen["false_positive_rate"] || !seen["acceptance_rate"] {
		t.Fatalf("zero-tolerance regressions = %+v, want false_positive_rate and acceptance_rate", ev.Metrics.Regressions)
	}
}

// AUD-BENCH-01: ambiguous zeroes that would disable the minimum-lift or
// minimum-sample guard fail closed with a manifest error instead of defaults.
func TestFixtureZeroMinGuardsAreRejected(t *testing.T) {
	root := t.TempDir()
	for i, thresholds := range []map[string]any{
		{"min_lift": 0, "max_false_positive_rise": 0.02, "max_acceptance_drop": 0.05, "min_samples": 4},
		{"min_lift": 0.02, "max_false_positive_rise": 0.02, "max_acceptance_drop": 0.05, "min_samples": 0},
	} {
		key := fmt.Sprintf("rsi-invalid-zero-%d", i)
		manifest := baseManifest(key, 4)
		manifest["thresholds"] = thresholds
		writeFixtureSuite(t, root, key, manifest, nil)
		if _, _, _, err := LoadFixtureSuite(root, key); err == nil {
			t.Fatalf("manifest thresholds %v were accepted; want explicit fail-closed error", thresholds)
		}
	}
}

func TestFixtureVerdicts(t *testing.T) {
	root := t.TempDir()

	// Regressed: candidate fails the control that baseline passed and lowers acceptance.
	writeFixtureSuite(t, root, "rsi-regressed", baseManifest("rsi-regressed", 1), []map[string]any{
		caseRow("pos-1", "baseline", true, true), caseRow("pos-2", "baseline", true, true), caseRow("neg-1", "baseline", false, false), caseRow("ctl-1", "baseline", false, false),
		caseRow("pos-1", "candidate", true, true), caseRow("pos-2", "candidate", false, false), caseRow("neg-1", "candidate", false, false), caseRow("ctl-1", "candidate", true, true),
	})
	suite, _, dir, err := LoadFixtureSuite(root, "rsi-regressed")
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := LoadFixtureTranscript(dir)
	now := time.Now().UTC()
	ev := RunFixtureEvaluation(suite, rows, "builtin", "cand", now, now)
	if ev.Verdict != "regressed" {
		t.Fatalf("regressed verdict = %q metrics=%+v", ev.Verdict, ev.Metrics)
	}
	foundControl := false
	for _, r := range ev.Metrics.Regressions {
		if r.Metric == "control:ctl-1" || r.Metric == "acceptance_rate" || r.Metric == "vulnerability_recall" {
			foundControl = true
		}
	}
	if !foundControl {
		t.Fatalf("regressions missing expected entries: %+v", ev.Metrics.Regressions)
	}

	// Equivalent: identical role outputs within thresholds.
	writeFixtureSuite(t, root, "rsi-equiv", baseManifest("rsi-equiv", 1), []map[string]any{
		caseRow("pos-1", "baseline", true, true), caseRow("pos-2", "baseline", true, true), caseRow("neg-1", "baseline", false, false), caseRow("ctl-1", "baseline", false, false),
		caseRow("pos-1", "candidate", true, true), caseRow("pos-2", "candidate", true, true), caseRow("neg-1", "candidate", false, false), caseRow("ctl-1", "candidate", false, false),
	})
	suite, _, dir, _ = LoadFixtureSuite(root, "rsi-equiv")
	rows, _ = LoadFixtureTranscript(dir)
	ev = RunFixtureEvaluation(suite, rows, "builtin", "cand", now, now)
	if ev.Verdict != "equivalent" {
		t.Fatalf("equivalent verdict = %q metrics=%+v", ev.Verdict, ev.Metrics)
	}

	// Inconclusive: fewer cases than min_samples.
	writeFixtureSuite(t, root, "rsi-small", baseManifest("rsi-small", 10), []map[string]any{
		caseRow("pos-1", "baseline", true, true), caseRow("pos-2", "baseline", true, true), caseRow("neg-1", "baseline", false, false), caseRow("ctl-1", "baseline", false, false),
		caseRow("pos-1", "candidate", true, true), caseRow("pos-2", "candidate", true, true), caseRow("neg-1", "candidate", false, false), caseRow("ctl-1", "candidate", false, false),
	})
	suite, _, dir, _ = LoadFixtureSuite(root, "rsi-small")
	rows, _ = LoadFixtureTranscript(dir)
	ev = RunFixtureEvaluation(suite, rows, "builtin", "cand", now, now)
	if ev.Verdict != "inconclusive" {
		t.Fatalf("small-sample verdict = %q", ev.Verdict)
	}
}

func TestFixtureSuiteErrors(t *testing.T) {
	root := t.TempDir()
	if _, _, _, err := LoadFixtureSuite(root, "../escape"); err == nil {
		t.Fatal("traversal suite_key must be refused")
	}
	if _, _, _, err := LoadFixtureSuite(root, "missing"); err == nil {
		t.Fatal("missing suite must error")
	}
	// Manifest present but transcript missing -> LoadFixtureTranscript errors.
	writeFixtureSuite(t, root, "no-transcript", baseManifest("no-transcript", 1), nil)
	_, _, dir, err := LoadFixtureSuite(root, "no-transcript")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFixtureTranscript(dir); err == nil {
		t.Fatal("missing transcript must error")
	}
}

func TestFixtureSuiteSymlinkEscapeRefused(t *testing.T) {
	root := t.TempDir()
	external := t.TempDir()
	writeFixtureSuite(t, external, "evil-suite", baseManifest("evil-suite", 1), []map[string]any{
		caseRow("pos-1", "baseline", true, true), caseRow("pos-2", "baseline", true, true), caseRow("neg-1", "baseline", false, false), caseRow("ctl-1", "baseline", false, false),
	})
	if err := os.Symlink(filepath.Join(external, "evil-suite"), filepath.Join(root, "evil-suite")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, _, err := LoadFixtureSuite(root, "evil-suite"); err == nil {
		t.Fatal("symlinked fixture suite escaping the root must be refused")
	}
	// A regular suite under the root still loads.
	writeFixtureSuite(t, root, "good-suite", baseManifest("good-suite", 1), nil)
	if _, _, _, err := LoadFixtureSuite(root, "good-suite"); err != nil {
		t.Fatalf("regular suite under root rejected: %v", err)
	}
}
