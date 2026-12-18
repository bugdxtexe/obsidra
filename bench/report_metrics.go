package bench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// Canonical benchmark metric vocabulary. R-09/EVAL-03/R-13: imported reports,
// recorded benchmark runs and promotion all validate the same finite,
// range-checked, count-consistent shape and derive the verdict from metrics.

var benchmarkMetricKeys = map[string]bool{
	"surface_recall": true, "input_recall": true, "matrix_recall": true, "class_recall": true,
	"vulnerability_recall": true, "evidence_recall": true, "precision": true,
	"acceptance_rate": true, "false_positive_rate": true,
	"cost_usd": true, "latency_ms": true, "cost_ratio": true, "latency_ratio": true,
	"verified_findings": true,
}

var benchmarkCoreMetricKeys = []string{
	"vulnerability_recall", "evidence_recall", "precision", "acceptance_rate", "false_positive_rate",
}

var benchmarkSampleKeys = map[string]bool{
	"cases": true, "positive": true, "negative": true, "control": true,
	"baseline": true, "candidate": true, "verified_findings": true,
}

var benchmarkFailureKeys = map[string]bool{"baseline": true, "candidate": true, "total": true}

var benchmarkRegressionKeys = map[string]bool{"metric": true, "baseline": true, "candidate": true, "threshold": true, "severity": true}

// NormalizedBenchmarkMetrics is the canonical stored metrics envelope shared by
// fixture-runner output, imported reports and benchmark registry validation.
type NormalizedBenchmarkMetrics struct {
	SchemaVersion string              `json:"schema_version"`
	Baseline      map[string]float64  `json:"baseline"`
	Candidate     map[string]float64  `json:"candidate"`
	Delta         map[string]float64  `json:"delta"`
	Samples       map[string]int64    `json:"samples"`
	Failures      map[string]int64    `json:"failures"`
	Regressions   []FixtureRegression `json:"regressions"`
	Thresholds    FixtureThresholds   `json:"thresholds"`
}

// DefaultBenchmarkThresholds returns the documented fixture/import thresholds.
func DefaultBenchmarkThresholds() FixtureThresholds { return fixtureDefaults(FixtureThresholds{}) }

func parseMetricValue(raw json.RawMessage) (float64, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || strings.HasPrefix(trimmed, "\"") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		return 0, fmt.Errorf("must be a finite number")
	}
	f, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("must be a finite number")
	}
	return f, nil
}

func validateMetricRange(key string, v float64) error {
	switch key {
	case "vulnerability_recall", "evidence_recall", "precision", "acceptance_rate", "false_positive_rate",
		"surface_recall", "input_recall", "matrix_recall", "class_recall":
		if v < 0 || v > 1 {
			return fmt.Errorf("must be between 0 and 1")
		}
	case "cost_usd", "latency_ms", "cost_ratio", "latency_ratio":
		if v < 0 {
			return fmt.Errorf("must be non-negative")
		}
	case "verified_findings":
		if v < 0 || v != math.Trunc(v) {
			return fmt.Errorf("must be a non-negative integer")
		}
	default:
		return fmt.Errorf("is not allowlisted")
	}
	return nil
}

func parseMetricMap(raw json.RawMessage, label string) (map[string]float64, []string, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, nil, fmt.Errorf("%s must be an object", label)
	}
	out := map[string]float64{}
	keys := make([]string, 0, len(obj))
	for key, val := range obj {
		if !benchmarkMetricKeys[key] {
			return nil, nil, fmt.Errorf("%s metric %q is not allowlisted", label, key)
		}
		f, err := parseMetricValue(val)
		if err != nil {
			return nil, nil, fmt.Errorf("%s metric %s %v", label, key, err)
		}
		if err := validateMetricRange(key, f); err != nil {
			return nil, nil, fmt.Errorf("%s metric %s %v", label, key, err)
		}
		out[key] = f
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return out, keys, nil
}

func parseCount(raw json.RawMessage, label string) (int64, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || strings.HasPrefix(trimmed, "\"") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		return 0, fmt.Errorf("%s must be a non-negative integer", label)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return 0, fmt.Errorf("%s must be a non-negative integer", label)
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("%s must be a non-negative integer", label)
	}
	i, err := n.Int64()
	if err != nil || i < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", label)
	}
	return i, nil
}

func validateThresholds(th FixtureThresholds) error {
	th = fixtureDefaults(th)
	if th.MinLift <= 0 {
		return fmt.Errorf("thresholds.min_lift must be positive")
	}
	if th.MaxFalsePositiveRise < 0 || th.MaxAcceptanceDrop < 0 {
		return fmt.Errorf("thresholds allowed rise/drop must be non-negative")
	}
	if th.MinSamples <= 0 {
		return fmt.Errorf("thresholds.min_samples must be positive")
	}
	return nil
}

func parseThresholds(raw json.RawMessage) (FixtureThresholds, error) {
	var th FixtureThresholds
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return fixtureDefaults(th), nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return th, fmt.Errorf("thresholds must be an object")
	}
	for key := range obj {
		switch key {
		case "min_lift", "max_false_positive_rise", "max_acceptance_drop", "min_samples":
		default:
			return th, fmt.Errorf("thresholds.%s is not recognized", key)
		}
	}
	if err := json.Unmarshal(raw, &th); err != nil {
		return th, fmt.Errorf("thresholds: %v", err)
	}
	th = fixtureDefaults(th)
	if err := validateThresholds(th); err != nil {
		return th, err
	}
	return th, nil
}

func ratioValue(bv, cv float64) float64 {
	if bv <= 0 {
		if cv <= 0 {
			return 1
		}
		return cv
	}
	return cv / bv
}

func near(a, b float64) bool {
	return math.Abs(a-b) <= 5e-6
}

// deriveBenchmarkVerdict applies the fixture verdict semantics to normalized
// baseline/candidate metrics. Mixed within-threshold movement is inconclusive
// (R-11); a verdict can never claim improvement over adverse recall movement.
func deriveBenchmarkVerdict(baseline, candidate map[string]float64, samplesCases int64, regressions []FixtureRegression, th FixtureThresholds) string {
	th = fixtureDefaults(th)
	listedBlocking := false
	for _, r := range regressions {
		switch strings.ToLower(strings.TrimSpace(r.Severity)) {
		case "blocking", "regression":
			listedBlocking = true
		}
	}
	regressed := listedBlocking ||
		candidate["false_positive_rate"] > baseline["false_positive_rate"]+th.MaxFalsePositiveRise+1e-9 ||
		candidate["acceptance_rate"] < baseline["acceptance_rate"]-th.MaxAcceptanceDrop-1e-9 ||
		candidate["vulnerability_recall"] < baseline["vulnerability_recall"]-th.MinLift-1e-9 ||
		candidate["evidence_recall"] < baseline["evidence_recall"]-th.MinLift-1e-9
	improved := candidate["vulnerability_recall"] >= baseline["vulnerability_recall"]+th.MinLift-1e-9 ||
		candidate["evidence_recall"] >= baseline["evidence_recall"]+th.MinLift-1e-9 ||
		candidate["precision"] >= baseline["precision"]+th.MinLift-1e-9 ||
		candidate["acceptance_rate"] >= baseline["acceptance_rate"]+th.MinLift-1e-9
	adverseWithin := candidate["vulnerability_recall"] < baseline["vulnerability_recall"]-1e-9 ||
		candidate["evidence_recall"] < baseline["evidence_recall"]-1e-9 ||
		candidate["acceptance_rate"] < baseline["acceptance_rate"]-1e-9 ||
		candidate["false_positive_rate"] > baseline["false_positive_rate"]+1e-9
	switch {
	case regressed:
		return "regressed"
	case samplesCases < int64(th.MinSamples):
		return "inconclusive"
	case improved && adverseWithin:
		return "inconclusive"
	case improved:
		return "improved"
	case adverseWithin:
		return "inconclusive"
	default:
		return "equivalent"
	}
}

// ValidateBenchmarkMetrics validates either:
//   - the legacy flat report metrics shape (candidate metric keys, baseline_*
//     companions, samples/failures/regressions), or
//   - the canonical nested metrics shape emitted by the fixture runner
//     (schema_version, baseline, candidate, delta, samples, failures,
//     regressions, thresholds).
//
// It returns the canonical nested shape used at rest. thresholdsRaw, when
// supplied, is the report envelope's optional top-level thresholds policy.
func ValidateBenchmarkMetrics(verdict string, raw json.RawMessage, thresholdsRaw json.RawMessage) (*NormalizedBenchmarkMetrics, error) {
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	switch verdict {
	case "improved", "regressed", "inconclusive", "equivalent", "blocked":
	default:
		return nil, fmt.Errorf("verdict is required and must be improved, regressed, inconclusive, equivalent or blocked")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, fmt.Errorf("metrics must be a non-empty JSON object")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return nil, fmt.Errorf("metrics must be a valid JSON object")
	}

	thresholds := fixtureDefaults(FixtureThresholds{})
	thresholdsProvided := false
	if len(bytes.TrimSpace(thresholdsRaw)) > 0 && string(bytes.TrimSpace(thresholdsRaw)) != "null" {
		var err error
		thresholds, err = parseThresholds(thresholdsRaw)
		if err != nil {
			return nil, err
		}
		thresholdsProvided = true
	}
	if rawTh, ok := top["thresholds"]; ok {
		if thresholdsProvided {
			return nil, fmt.Errorf("thresholds must be declared either in the report envelope or metrics, not both")
		}
		var err error
		thresholds, err = parseThresholds(rawTh)
		if err != nil {
			return nil, err
		}
		thresholdsProvided = true
	}
	_ = thresholdsProvided
	if err := validateThresholds(thresholds); err != nil {
		return nil, err
	}
	thresholds = fixtureDefaults(thresholds)

	out := &NormalizedBenchmarkMetrics{
		SchemaVersion: BenchmarkMetricsSchemaVersion,
		Baseline:      map[string]float64{},
		Candidate:     map[string]float64{},
		Delta:         map[string]float64{},
		Samples:       map[string]int64{},
		Failures:      map[string]int64{},
		Regressions:   []FixtureRegression{},
		Thresholds:    thresholds,
	}

	_, hasNestedBaseline := top["baseline"]
	_, hasNestedCandidate := top["candidate"]
	_, hasDelta := top["delta"]
	nested := hasNestedBaseline || hasNestedCandidate || hasDelta
	var declaredDelta map[string]float64
	if nested {
		if !hasNestedBaseline || !hasNestedCandidate {
			return nil, fmt.Errorf("metrics nested shape requires both baseline and candidate metric objects")
		}
		if rawSchema, ok := top["schema_version"]; ok {
			var schema string
			if err := json.Unmarshal(rawSchema, &schema); err != nil || strings.TrimSpace(schema) != BenchmarkMetricsSchemaVersion {
				return nil, fmt.Errorf("metrics.schema_version must be %q", BenchmarkMetricsSchemaVersion)
			}
		} else {
			return nil, fmt.Errorf("metrics.schema_version is required for nested metrics (want %q)", BenchmarkMetricsSchemaVersion)
		}
		base, _, err := parseMetricMap(top["baseline"], "baseline")
		if err != nil {
			return nil, err
		}
		cand, _, err := parseMetricMap(top["candidate"], "candidate")
		if err != nil {
			return nil, err
		}
		if len(base) == 0 || len(cand) == 0 {
			return nil, fmt.Errorf("metrics baseline and candidate must not be empty")
		}
		out.Baseline, out.Candidate = base, cand
		if rawDelta, ok := top["delta"]; ok {
			declaredDelta = map[string]float64{}
			var dm map[string]json.RawMessage
			if err := json.Unmarshal(rawDelta, &dm); err != nil {
				return nil, fmt.Errorf("metrics.delta must be an object")
			}
			for key, val := range dm {
				if !benchmarkMetricKeys[key] || key == "verified_findings" {
					return nil, fmt.Errorf("metrics.delta key %q is not an allowlisted derived metric", key)
				}
				f, err := parseMetricValue(val)
				if err != nil {
					return nil, fmt.Errorf("metrics.delta.%s %v", key, err)
				}
				declaredDelta[key] = f
			}
		}
	} else {
		for rawKey, rawVal := range top {
			switch rawKey {
			case "samples", "failures", "regressions", "thresholds":
				continue
			case "schema_version":
				var schema string
				if err := json.Unmarshal(rawVal, &schema); err != nil || strings.TrimSpace(schema) != BenchmarkMetricsSchemaVersion {
					return nil, fmt.Errorf("metrics.schema_version must be %q", BenchmarkMetricsSchemaVersion)
				}
				continue
			}
			key := strings.TrimPrefix(rawKey, "baseline_")
			if !benchmarkMetricKeys[key] {
				return nil, fmt.Errorf("metrics key %q is not allowlisted", rawKey)
			}
			f, err := parseMetricValue(rawVal)
			if err != nil {
				return nil, fmt.Errorf("metrics.%s %v", rawKey, err)
			}
			if err := validateMetricRange(key, f); err != nil {
				return nil, fmt.Errorf("metrics.%s %v", rawKey, err)
			}
			if rawKey == key {
				out.Candidate[key] = f
			} else {
				out.Baseline[key] = f
			}
		}
		if len(out.Candidate) == 0 {
			return nil, fmt.Errorf("metrics must include at least one allowlisted numeric candidate metric")
		}
	}

	// Samples/failures/regressions are structural in both shapes.
	rawSamples, ok := top["samples"]
	if !ok {
		return nil, fmt.Errorf("metrics.samples object with numeric cases is required")
	}
	var sampleObj map[string]json.RawMessage
	if err := json.Unmarshal(rawSamples, &sampleObj); err != nil || sampleObj == nil {
		return nil, fmt.Errorf("metrics.samples must be an object")
	}
	for key, val := range sampleObj {
		if !benchmarkSampleKeys[key] {
			return nil, fmt.Errorf("metrics.samples.%s is not allowlisted", key)
		}
		n, err := parseCount(val, "samples."+key)
		if err != nil {
			return nil, err
		}
		out.Samples[key] = n
	}
	cases, ok := out.Samples["cases"]
	if !ok || cases <= 0 {
		return nil, fmt.Errorf("metrics.samples.cases must be a positive integer")
	}
	if pos, hasPos := out.Samples["positive"]; hasPos {
		if neg, hasNeg := out.Samples["negative"]; hasNeg {
			if pos+neg != cases {
				return nil, fmt.Errorf("metrics.samples positive (%d) + negative (%d) must equal cases (%d)", pos, neg, cases)
			}
		} else {
			return nil, fmt.Errorf("metrics.samples.positive requires metrics.samples.negative")
		}
	} else if _, hasNeg := out.Samples["negative"]; hasNeg {
		return nil, fmt.Errorf("metrics.samples.negative requires metrics.samples.positive")
	}
	if ctl, ok := out.Samples["control"]; ok {
		neg, hasNeg := out.Samples["negative"]
		if !hasNeg || ctl > neg {
			return nil, fmt.Errorf("metrics.samples.control (%d) must be a subset of negative cases", ctl)
		}
	}
	for _, role := range []string{"baseline", "candidate"} {
		if n, ok := out.Samples[role]; ok && n > cases {
			return nil, fmt.Errorf("metrics.samples.%s (%d) cannot exceed cases (%d)", role, n, cases)
		}
	}
	if vf, ok := out.Samples["verified_findings"]; ok {
		if pos, hasPos := out.Samples["positive"]; hasPos && vf > pos {
			return nil, fmt.Errorf("metrics.samples.verified_findings (%d) cannot exceed positive cases (%d)", vf, pos)
		}
		if candRows, ok := out.Samples["candidate"]; ok && vf > candRows {
			return nil, fmt.Errorf("metrics.samples.verified_findings (%d) cannot exceed candidate samples (%d)", vf, candRows)
		}
	}

	if rawFailures, ok := top["failures"]; ok {
		failTrim := bytes.TrimSpace(rawFailures)
		if len(failTrim) > 0 && failTrim[0] == '{' {
			var failObj map[string]json.RawMessage
			if err := json.Unmarshal(rawFailures, &failObj); err != nil {
				return nil, fmt.Errorf("metrics.failures must be a non-negative integer or object")
			}
			for key, val := range failObj {
				if !benchmarkFailureKeys[key] {
					return nil, fmt.Errorf("metrics.failures.%s is not allowlisted", key)
				}
				n, err := parseCount(val, "failures."+key)
				if err != nil {
					return nil, err
				}
				out.Failures[key] = n
			}
		} else {
			n, err := parseCount(rawFailures, "failures")
			if err != nil {
				return nil, err
			}
			out.Failures["total"] = n
		}
	}
	for key, n := range out.Failures {
		if key != "total" && n > cases {
			return nil, fmt.Errorf("metrics.failures.%s (%d) cannot exceed cases (%d)", key, n, cases)
		}
		if key == "total" && n > 2*cases {
			return nil, fmt.Errorf("metrics.failures.total (%d) cannot exceed twice the cases (%d)", n, 2*cases)
		}
	}
	if fb, hb := out.Failures["baseline"]; hb {
		if fc, hc := out.Failures["candidate"]; hc {
			if ft, ht := out.Failures["total"]; ht && ft != fb+fc {
				return nil, fmt.Errorf("metrics.failures.total (%d) must equal baseline+candidate (%d)", ft, fb+fc)
			}
		}
	}

	if rawRegs, ok := top["regressions"]; ok && len(bytes.TrimSpace(rawRegs)) > 0 && string(bytes.TrimSpace(rawRegs)) != "null" {
		var list []map[string]json.RawMessage
		if err := json.Unmarshal(rawRegs, &list); err != nil {
			return nil, fmt.Errorf("metrics.regressions must be an array of regression objects")
		}
		if len(list) > 64 {
			return nil, fmt.Errorf("metrics.regressions exceeds 64 entries")
		}
		for _, entry := range list {
			for key := range entry {
				if !benchmarkRegressionKeys[key] {
					return nil, fmt.Errorf("metrics.regressions entry key %q is not allowlisted", key)
				}
			}
			var metric, severity string
			if rawM, ok := entry["metric"]; ok {
				_ = json.Unmarshal(rawM, &metric)
			}
			if rawS, ok := entry["severity"]; ok {
				_ = json.Unmarshal(rawS, &severity)
			}
			metric = strings.TrimSpace(metric)
			severity = strings.ToLower(strings.TrimSpace(severity))
			if metric == "" || len(metric) > 120 {
				return nil, fmt.Errorf("metrics.regressions metric must be 1..120 characters")
			}
			switch severity {
			case "blocking", "regression", "warning", "info":
			default:
				return nil, fmt.Errorf("metrics.regressions severity must be one of blocking, regression, warning, info")
			}
			var lane = map[string]float64{"baseline": 0, "candidate": 0, "threshold": 0}
			for _, key := range []string{"baseline", "candidate", "threshold"} {
				if rawV, ok := entry[key]; ok {
					f, err := parseMetricValue(rawV)
					if err != nil {
						return nil, fmt.Errorf("metrics.regressions.%s %v", key, err)
					}
					lane[key] = f
				}
			}
			out.Regressions = append(out.Regressions, FixtureRegression{
				Metric: metric, Baseline: lane["baseline"], Candidate: lane["candidate"], Threshold: lane["threshold"], Severity: severity,
			})
		}
	}

	if len(out.Candidate) == 0 {
		return nil, fmt.Errorf("metrics must include at least one allowlisted numeric candidate metric")
	}
	if verdict != "blocked" {
		for _, key := range benchmarkCoreMetricKeys {
			if _, ok := out.Candidate[key]; !ok {
				return nil, fmt.Errorf("metrics.%s is required for a %s verdict", key, verdict)
			}
			if _, ok := out.Baseline[key]; !ok {
				return nil, fmt.Errorf("metrics.baseline_%s (or baseline.%s) is required for a %s verdict", key, key, verdict)
			}
		}
		for key, cv := range out.Candidate {
			if key == "cost_ratio" || key == "latency_ratio" {
				continue
			}
			if _, ok := out.Baseline[key]; !ok {
				return nil, fmt.Errorf("metrics baseline evidence for %s is required alongside the candidate metric", key)
			}
			_ = cv
		}
		for _, role := range []string{"baseline", "candidate"} {
			metrics := out.Baseline
			if role == "candidate" {
				metrics = out.Candidate
			}
			if vr, ok := metrics["vulnerability_recall"]; ok {
				if er, ok := metrics["evidence_recall"]; ok && er > vr+1e-9 {
					return nil, fmt.Errorf("metrics.%s evidence_recall (%v) cannot exceed vulnerability_recall (%v)", role, er, vr)
				}
			}
			acceptanceKey := "acceptance_rate"
			failureKey := "candidate"
			if role == "baseline" {
				failureKey = "baseline"
			}
			if acc, ok := metrics[acceptanceKey]; ok {
				if failures, ok := out.Failures[failureKey]; ok {
					want := 1 - float64(failures)/float64(cases)
					if !near(acc, want) {
						return nil, fmt.Errorf("metrics.%s.%s (%v) is inconsistent with failures.%s=%d over %d cases (expected %v)", role, acceptanceKey, acc, failureKey, failures, cases, want)
					}
				}
			}
		}
	}

	// Compute the canonical delta from baseline/candidate values.
	for key, cv := range out.Candidate {
		bv, ok := out.Baseline[key]
		if !ok {
			continue
		}
		switch key {
		case "cost_ratio", "latency_ratio":
			// Explicit candidate ratios are already relative to baseline.
			out.Delta[key] = cv
		default:
			out.Delta[key] = cv - bv
		}
	}
	for _, pair := range []struct {
		base, cand, out string
	}{{"cost_usd", "cost_usd", "cost_ratio"}, {"latency_ms", "latency_ms", "latency_ratio"}} {
		_, explicit := out.Candidate[pair.out]
		cb, okb := out.Candidate[pair.cand]
		bb, okbb := out.Baseline[pair.base]
		if !explicit && okb && okbb {
			ratio := ratioValue(bb, cb)
			out.Delta[pair.out] = ratio
		}
	}
	for key, cv := range out.Candidate {
		if strings.HasSuffix(key, "_ratio") && cv >= 0 {
			// Direct ratio metrics are stored as supplied even without baselines.
			if _, ok := out.Delta[key]; !ok {
				out.Delta[key] = cv
			}
		}
	}
	for key, f := range out.Delta {
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("metrics derived delta for %s is not finite", key)
		}
	}
	if declaredDelta != nil {
		for key, got := range declaredDelta {
			want, ok := out.Delta[key]
			if !ok {
				return nil, fmt.Errorf("metrics.delta.%s cannot be derived from baseline/candidate metrics", key)
			}
			if !near(got, want) {
				return nil, fmt.Errorf("metrics.delta.%s (%v) does not match baseline/candidate derivation (%v)", key, got, want)
			}
		}
	}

	// Verdicts from registered evidence must be derived from, not merely
	// asserted alongside, the supplied metrics (EVAL-03). blocked is retained
	// as an honest non-passing outcome and never satisfies promotion.
	if verdict != "blocked" {
		derived := deriveBenchmarkVerdict(out.Baseline, out.Candidate, cases, out.Regressions, thresholds)
		if derived != verdict {
			return nil, fmt.Errorf("metrics verdict %q is inconsistent with metrics (derived %q; thresholds min_lift=%v max_false_positive_rise=%v max_acceptance_drop=%v min_samples=%v)", verdict, derived, thresholds.MinLift, thresholds.MaxFalsePositiveRise, thresholds.MaxAcceptanceDrop, thresholds.MinSamples)
		}
	}
	return out, nil
}
