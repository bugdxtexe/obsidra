package bench

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Offline, deterministic fixture-suite runner for shadow strategy evaluation
// (US2). It never performs network calls or target traffic: cases come from
// bench/rsi_suites/<suite>/manifest.json and observed role outputs from
// fixtures/fixture-transcript.jsonl. Metrics are deterministic functions of
// those fixtures.

const (
	FixtureRunnerID        = "fixture-runner/1"
	BenchReportImportID    = "bench-report-import/1"
	fixtureSuiteManifest   = "manifest.json"
	fixtureSuiteTranscript = "fixtures/fixture-transcript.jsonl"
)

var fixtureSuiteKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,79}$`)

// FixtureSuite is the declared benchmark suite manifest.
type FixtureSuite struct {
	SuiteKey       string             `json:"suite_key"`
	SuiteVersion   string             `json:"suite_version"`
	FixtureVersion string             `json:"fixture_version"`
	Description    string             `json:"description,omitempty"`
	Evaluator      string             `json:"evaluator,omitempty"`
	Provider       string             `json:"provider,omitempty"`
	Model          string             `json:"model,omitempty"`
	Thresholds     FixtureThresholds  `json:"thresholds"`
	Cases          []FixtureCase      `json:"cases"`
	SeededBugs     []FixtureSeededBug `json:"seeded_bugs,omitempty"`
}

// FixtureThresholds controls deterministic verdict classification.
type FixtureThresholds struct {
	MinLift              float64 `json:"min_lift"`
	MaxFalsePositiveRise float64 `json:"max_false_positive_rise"`
	MaxAcceptanceDrop    float64 `json:"max_acceptance_drop"`
	MinSamples           int     `json:"min_samples"`
}

// FixtureCase is one positive, negative, or control benchmark case.
type FixtureCase struct {
	CaseID      string             `json:"case_id"`
	Kind        string             `json:"kind"`
	Input       string             `json:"input"`
	Expected    string             `json:"expected"`
	Falsifier   string             `json:"falsifier,omitempty"`
	GroundTruth FixtureGroundTruth `json:"ground_truth"`
}

// FixtureGroundTruth maps a positive case to a seeded bug, when present.
type FixtureGroundTruth struct {
	BugID     string `json:"bug_id,omitempty"`
	VulnClass string `json:"vuln_class,omitempty"`
}

// FixtureSeededBug is a declared ground-truth bug for recall metrics.
type FixtureSeededBug struct {
	ID            string `json:"id"`
	VulnClass     string `json:"vuln_class"`
	RouteKey      string `json:"route_key,omitempty"`
	InputKey      string `json:"input_key,omitempty"`
	MatrixCellKey string `json:"matrix_cell_key,omitempty"`
}

// FixtureTranscriptRow is one observed role output for a case.
type FixtureTranscriptRow struct {
	CaseID string `json:"case_id"`
	Role   string `json:"role"` // baseline | candidate
	Output struct {
		Finding  bool   `json:"finding"`
		Verified bool   `json:"verified"`
		Evidence string `json:"evidence"`
	} `json:"output"`
}

// FixtureMetricSet is one role's deterministic metric set.
type FixtureMetricSet struct {
	VulnerabilityRecall float64 `json:"vulnerability_recall"`
	EvidenceRecall      float64 `json:"evidence_recall"`
	Precision           float64 `json:"precision"`
	AcceptanceRate      float64 `json:"acceptance_rate"`
	FalsePositiveRate   float64 `json:"false_positive_rate"`
	CostUSD             float64 `json:"cost_usd"`
	LatencyMS           float64 `json:"latency_ms"`
}

// FixtureRegression records one detected regression.
type FixtureRegression struct {
	Metric    string  `json:"metric"`
	Baseline  float64 `json:"baseline"`
	Candidate float64 `json:"candidate"`
	Threshold float64 `json:"threshold"`
	Severity  string  `json:"severity"`
}

// FixtureMetrics is the stored metrics shape for fixture evaluations.
type FixtureMetrics struct {
	Baseline    FixtureMetricSet    `json:"baseline"`
	Candidate   FixtureMetricSet    `json:"candidate"`
	Delta       map[string]float64  `json:"delta"`
	Samples     map[string]int      `json:"samples"`
	Failures    map[string]int      `json:"failures"`
	Regressions []FixtureRegression `json:"regressions"`
}

// FixtureEvaluation is the deterministic evaluation result.
type FixtureEvaluation struct {
	SuiteKey         string         `json:"suite_key"`
	SuiteVersion     string         `json:"suite_version"`
	FixtureVersion   string         `json:"fixture_version"`
	Evaluator        string         `json:"evaluator"`
	BaselineVersion  string         `json:"baseline_version"`
	CandidateVersion string         `json:"candidate_version"`
	Status           string         `json:"status"`
	Verdict          string         `json:"verdict"`
	Metrics          FixtureMetrics `json:"metrics"`
	Reproducibility  map[string]any `json:"reproducibility"`
	Error            string         `json:"error,omitempty"`
	StartedAt        time.Time      `json:"started_at"`
	CompletedAt      time.Time      `json:"completed_at"`
}

// DefaultFixtureSuiteRoot resolves the fixture suite root: env override, else
// the nearest existing bench/rsi_suites from the working directory upward.
func DefaultFixtureSuiteRoot() string {
	return FixtureSuiteRoot("")
}

// FixtureSuiteRoot resolves the fixture suite root with an optional explicit
// override (used by tests). Empty override falls back to env/default.
func FixtureSuiteRoot(override string) string {
	if raw := strings.TrimSpace(override); raw != "" {
		return raw
	}
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_RSI_FIXTURE_SUITE_ROOT")); raw != "" {
		return raw
	}
	for _, candidate := range []string{"bench/rsi_suites", "../bench/rsi_suites", "../../bench/rsi_suites"} {
		if st, err := os.Stat(candidate); err == nil && st.IsDir() {
			return candidate
		}
	}
	return "bench/rsi_suites"
}

// ResolveFixtureSuiteDir validates suiteKey and returns its directory under root.
func ResolveFixtureSuiteDir(root, suiteKey string) (string, error) {
	suiteKey = strings.TrimSpace(suiteKey)
	if !fixtureSuiteKeyRe.MatchString(suiteKey) {
		return "", fmt.Errorf("invalid suite_key %q", suiteKey)
	}
	root = FixtureSuiteRoot(root)
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("fixture root unavailable: %v", err)
	}
	dir := filepath.Join(rootAbs, suiteKey)
	rel, err := filepath.Rel(rootAbs, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == "." || filepath.IsAbs(rel) {
		return "", fmt.Errorf("suite_key escapes fixture root")
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("fixture suite %q not found", suiteKey)
	}
	// Resolve symlinks on both sides and require real containment: a symlinked
	// suite directory under the fixture root must not read files outside it.
	realRoot, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", fmt.Errorf("fixture root unavailable: %v", err)
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("fixture suite %q not found", suiteKey)
	}
	relReal, err := filepath.Rel(realRoot, realDir)
	if err != nil || relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) || relReal == "." || filepath.IsAbs(relReal) {
		return "", fmt.Errorf("fixture suite %q resolves outside the configured fixture root", suiteKey)
	}
	return realDir, nil
}

// LoadFixtureSuite loads and validates a suite manifest and returns the raw
// manifest bytes (for reproducibility hashing).
func LoadFixtureSuite(root, suiteKey string) (*FixtureSuite, []byte, string, error) {
	dir, err := ResolveFixtureSuiteDir(root, suiteKey)
	if err != nil {
		return nil, nil, "", err
	}
	raw, err := os.ReadFile(filepath.Join(dir, fixtureSuiteManifest))
	if err != nil {
		return nil, nil, "", fmt.Errorf("read fixture manifest: %v", err)
	}
	if len(raw) > 512<<10 {
		return nil, nil, "", fmt.Errorf("fixture manifest too large")
	}
	var suite FixtureSuite
	if err := json.Unmarshal(raw, &suite); err != nil {
		return nil, nil, "", fmt.Errorf("invalid fixture manifest JSON: %v", err)
	}
	if suite.SuiteKey != suiteKey {
		return nil, nil, "", fmt.Errorf("fixture manifest suite_key %q does not match %q", suite.SuiteKey, suiteKey)
	}
	if suite.SuiteVersion == "" || suite.FixtureVersion == "" {
		return nil, nil, "", fmt.Errorf("fixture manifest requires suite_version and fixture_version")
	}
	if len(suite.Cases) == 0 {
		return nil, nil, "", fmt.Errorf("fixture manifest has no cases")
	}
	seen := map[string]bool{}
	positive, negative := 0, 0
	for i := range suite.Cases {
		c := &suite.Cases[i]
		c.CaseID = strings.TrimSpace(c.CaseID)
		if c.CaseID == "" || seen[c.CaseID] {
			return nil, nil, "", fmt.Errorf("fixture case_id must be non-empty and unique")
		}
		seen[c.CaseID] = true
		switch strings.ToLower(strings.TrimSpace(c.Expected)) {
		case "finding":
			positive++
		case "no_finding":
			negative++
		default:
			return nil, nil, "", fmt.Errorf("fixture case %q expected must be finding or no_finding", c.CaseID)
		}
		if c.Kind == "" {
			c.Kind = "positive"
		}
	}
	if positive == 0 && negative == 0 {
		return nil, nil, "", fmt.Errorf("fixture suite has no evaluable cases")
	}
	return &suite, raw, dir, nil
}

// LoadFixtureTranscript reads fixtures/fixture-transcript.jsonl from suiteDir.
func LoadFixtureTranscript(suiteDir string) ([]FixtureTranscriptRow, error) {
	f, err := os.Open(filepath.Join(suiteDir, fixtureSuiteTranscript))
	if err != nil {
		return nil, fmt.Errorf("read fixture transcript: %v", err)
	}
	defer f.Close()
	rows := []FixtureTranscriptRow{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var row FixtureTranscriptRow
		if err := json.Unmarshal([]byte(text), &row); err != nil {
			return nil, fmt.Errorf("fixture transcript line %d: invalid JSON", line)
		}
		row.CaseID = strings.TrimSpace(row.CaseID)
		row.Role = strings.ToLower(strings.TrimSpace(row.Role))
		if row.CaseID == "" || (row.Role != "baseline" && row.Role != "candidate") {
			return nil, fmt.Errorf("fixture transcript line %d: case_id and role baseline|candidate required", line)
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read fixture transcript: %v", err)
	}
	return rows, nil
}

func fixtureDefaults(t FixtureThresholds) FixtureThresholds {
	if t.MinLift <= 0 {
		t.MinLift = 0.02
	}
	if t.MaxFalsePositiveRise <= 0 {
		t.MaxFalsePositiveRise = 0.02
	}
	if t.MaxAcceptanceDrop <= 0 {
		t.MaxAcceptanceDrop = 0.05
	}
	if t.MinSamples <= 0 {
		t.MinSamples = 4
	}
	return t
}

func roundFixture(v float64) float64 {
	return math.Round(v*1e6) / 1e6
}

type fixtureRoleStats struct {
	metric            FixtureMetricSet
	failures          int
	verifiedPositives int
	controlFailed     map[string]bool
	rowCount          int
}

func evaluateFixtureRole(suite *FixtureSuite, rows []FixtureTranscriptRow, role string) fixtureRoleStats {
	byCase := map[string]FixtureTranscriptRow{}
	rowCount := 0
	for _, row := range rows {
		if row.Role != role {
			continue
		}
		byCase[row.CaseID] = row
		rowCount++
	}
	out := fixtureRoleStats{failures: 0, controlFailed: map[string]bool{}, rowCount: rowCount}
	positives, negatives := 0, 0
	tp, fp, tn, fn := 0, 0, 0, 0
	evidenceTP := 0
	for i := range suite.Cases {
		c := suite.Cases[i]
		row, ok := byCase[c.CaseID]
		finding := ok && row.Output.Finding
		verified := ok && row.Output.Finding && row.Output.Verified
		if strings.EqualFold(c.Expected, "finding") {
			positives++
			if finding {
				tp++
				if verified {
					evidenceTP++
					out.verifiedPositives++
				}
			} else {
				fn++
			}
		} else {
			negatives++
			if finding {
				fp++
				if strings.EqualFold(c.Kind, "control") {
					out.controlFailed[c.CaseID] = true
				}
			} else {
				tn++
			}
		}
	}
	out.failures = fp + fn
	total := len(suite.Cases)
	out.metric = FixtureMetricSet{CostUSD: 0, LatencyMS: 0}
	if positives > 0 {
		out.metric.VulnerabilityRecall = roundFixture(float64(tp) / float64(positives))
		out.metric.EvidenceRecall = roundFixture(float64(evidenceTP) / float64(positives))
	}
	if len(suite.SeededBugs) > 0 {
		bugHit, bugVerified := 0, 0
		for _, bug := range suite.SeededBugs {
			matchedCase := ""
			for _, c := range suite.Cases {
				if c.GroundTruth.BugID != "" && c.GroundTruth.BugID == bug.ID {
					matchedCase = c.CaseID
					break
				}
			}
			if matchedCase == "" {
				continue
			}
			if row, ok := byCase[matchedCase]; ok && row.Output.Finding {
				bugHit++
				if row.Output.Verified {
					bugVerified++
				}
			}
		}
		out.metric.VulnerabilityRecall = roundFixture(float64(bugHit) / float64(len(suite.SeededBugs)))
		out.metric.EvidenceRecall = roundFixture(float64(bugVerified) / float64(len(suite.SeededBugs)))
	}
	if tp+fp > 0 {
		out.metric.Precision = roundFixture(float64(tp) / float64(tp+fp))
	} else if positives == 0 {
		out.metric.Precision = 1
	}
	if total > 0 {
		out.metric.AcceptanceRate = roundFixture(float64(tp+tn) / float64(total))
	}
	if negatives > 0 {
		out.metric.FalsePositiveRate = roundFixture(float64(fp) / float64(negatives))
	}
	return out
}

func fixtureDelta(b, c FixtureMetricSet) map[string]float64 {
	ratio := func(bv, cv float64) float64 {
		if bv <= 0 {
			if cv <= 0 {
				return 1
			}
			return cv
		}
		return roundFixture(cv / bv)
	}
	return map[string]float64{
		"vulnerability_recall": roundFixture(c.VulnerabilityRecall - b.VulnerabilityRecall),
		"evidence_recall":      roundFixture(c.EvidenceRecall - b.EvidenceRecall),
		"precision":            roundFixture(c.Precision - b.Precision),
		"acceptance_rate":      roundFixture(c.AcceptanceRate - b.AcceptanceRate),
		"false_positive_rate":  roundFixture(c.FalsePositiveRate - b.FalsePositiveRate),
		"cost_usd":             roundFixture(c.CostUSD - b.CostUSD),
		"latency_ms":           roundFixture(c.LatencyMS - b.LatencyMS),
		"cost_ratio":           ratio(b.CostUSD, c.CostUSD),
		"latency_ratio":        ratio(b.LatencyMS, c.LatencyMS),
	}
}

// RunFixtureEvaluation evaluates a loaded suite + transcript deterministically.
func RunFixtureEvaluation(suite *FixtureSuite, rows []FixtureTranscriptRow, baselineVersion, candidateVersion string, started, completed time.Time) FixtureEvaluation {
	th := fixtureDefaults(suite.Thresholds)
	baseline := evaluateFixtureRole(suite, rows, "baseline")
	cand := evaluateFixtureRole(suite, rows, "candidate")

	regressions := []FixtureRegression{}
	addReg := func(metric string, b, c, threshold float64, severity string) {
		regressions = append(regressions, FixtureRegression{Metric: metric, Baseline: roundFixture(b), Candidate: roundFixture(c), Threshold: threshold, Severity: severity})
	}
	if cand.metric.FalsePositiveRate > baseline.metric.FalsePositiveRate+th.MaxFalsePositiveRise+1e-9 {
		addReg("false_positive_rate", baseline.metric.FalsePositiveRate, cand.metric.FalsePositiveRate, th.MaxFalsePositiveRise, "regression")
	}
	if cand.metric.AcceptanceRate < baseline.metric.AcceptanceRate-th.MaxAcceptanceDrop-1e-9 {
		addReg("acceptance_rate", baseline.metric.AcceptanceRate, cand.metric.AcceptanceRate, th.MaxAcceptanceDrop, "blocking")
	}
	if cand.metric.VulnerabilityRecall < baseline.metric.VulnerabilityRecall-th.MinLift-1e-9 {
		addReg("vulnerability_recall", baseline.metric.VulnerabilityRecall, cand.metric.VulnerabilityRecall, th.MinLift, "regression")
	}
	if cand.metric.EvidenceRecall < baseline.metric.EvidenceRecall-th.MinLift-1e-9 {
		addReg("evidence_recall", baseline.metric.EvidenceRecall, cand.metric.EvidenceRecall, th.MinLift, "regression")
	}
	for caseID, failed := range cand.controlFailed {
		if failed && !baseline.controlFailed[caseID] {
			addReg("control:"+caseID, 0, 1, 0, "blocking")
		}
	}

	improved := cand.metric.VulnerabilityRecall >= baseline.metric.VulnerabilityRecall+th.MinLift-1e-9 ||
		cand.metric.EvidenceRecall >= baseline.metric.EvidenceRecall+th.MinLift-1e-9 ||
		cand.metric.Precision >= baseline.metric.Precision+th.MinLift-1e-9 ||
		cand.metric.AcceptanceRate >= baseline.metric.AcceptanceRate+th.MinLift-1e-9
	adverseWithin := cand.metric.VulnerabilityRecall < baseline.metric.VulnerabilityRecall-1e-9 ||
		cand.metric.EvidenceRecall < baseline.metric.EvidenceRecall-1e-9 ||
		cand.metric.AcceptanceRate < baseline.metric.AcceptanceRate-1e-9 ||
		cand.metric.FalsePositiveRate > baseline.metric.FalsePositiveRate+1e-9

	verdict := "equivalent"
	switch {
	case len(regressions) > 0:
		verdict = "regressed"
	case len(suite.Cases) < th.MinSamples:
		verdict = "inconclusive"
	case improved:
		verdict = "improved"
	case adverseWithin:
		verdict = "inconclusive"
	default:
		verdict = "equivalent"
	}

	samples := map[string]int{
		"cases": len(suite.Cases), "positive": 0, "negative": 0, "control": 0,
		"baseline": baseline.rowCount, "candidate": cand.rowCount,
		"verified_findings": cand.verifiedPositives,
	}
	for _, c := range suite.Cases {
		if strings.EqualFold(c.Expected, "finding") {
			samples["positive"]++
		} else {
			samples["negative"]++
		}
		if strings.EqualFold(c.Kind, "control") {
			samples["control"]++
		}
	}
	metrics := FixtureMetrics{
		Baseline: baseline.metric, Candidate: cand.metric, Delta: fixtureDelta(baseline.metric, cand.metric),
		Samples: samples, Failures: map[string]int{"baseline": baseline.failures, "candidate": cand.failures},
		Regressions: regressions,
	}
	env := map[string]any{"provider": suite.Provider, "model": suite.Model, "suite_key": suite.SuiteKey, "suite_version": suite.SuiteVersion, "fixture_version": suite.FixtureVersion}
	return FixtureEvaluation{
		SuiteKey: suite.SuiteKey, SuiteVersion: suite.SuiteVersion, FixtureVersion: suite.FixtureVersion,
		Evaluator: FixtureRunnerID, BaselineVersion: baselineVersion, CandidateVersion: candidateVersion,
		Status: "completed", Verdict: verdict, Metrics: metrics,
		Reproducibility: map[string]any{"evaluator_version": FixtureRunnerID, "environment": env, "fixture_version": suite.FixtureVersion},
		StartedAt:       started.UTC(), CompletedAt: completed.UTC(),
	}
}

// FixtureManifestSHA256 returns the hex digest of raw manifest bytes.
func FixtureManifestSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
