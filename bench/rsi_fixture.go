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
	"strconv"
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

const (
	// BenchReportSchemaVersion identifies the canonical imported bench-report envelope.
	BenchReportSchemaVersion = "obsidra.bench-report/1"
	// BenchmarkMetricsSchemaVersion identifies the canonical stored metrics shape
	// emitted both by the fixture runner and by the report importer.
	BenchmarkMetricsSchemaVersion = "obsidra.benchmark-metrics/1"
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
//
// JSON presence is tracked separately from numeric values: omitted fields get
// the documented defaults, while an explicit zero (notably a zero-tolerance
// false-positive/acceptance policy) is preserved instead of being relaxed.
type FixtureThresholds struct {
	MinLift              float64 `json:"min_lift"`
	MaxFalsePositiveRise float64 `json:"max_false_positive_rise"`
	MaxAcceptanceDrop    float64 `json:"max_acceptance_drop"`
	MinSamples           int     `json:"min_samples"`

	minLiftSet              bool
	maxFalsePositiveRiseSet bool
	maxAcceptanceDropSet    bool
	minSamplesSet           bool
}

// UnmarshalJSON records which threshold keys were present in the manifest.
// A plain float/int field cannot distinguish an omitted key from an explicit
// zero after decoding, which previously turned strict zero policies into
// permissive defaults.
func (t *FixtureThresholds) UnmarshalJSON(data []byte) error {
	type plain FixtureThresholds
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var parsed plain
	if err := json.Unmarshal(data, &parsed); err != nil {
		return err
	}
	*t = FixtureThresholds(parsed)
	for key, target := range map[string]*bool{
		"min_lift":                &t.minLiftSet,
		"max_false_positive_rise": &t.maxFalsePositiveRiseSet,
		"max_acceptance_drop":     &t.maxAcceptanceDropSet,
		"min_samples":             &t.minSamplesSet,
	} {
		value, ok := raw[key]
		if !ok {
			continue
		}
		if strings.TrimSpace(string(value)) == "null" {
			return fmt.Errorf("%s must be a number, not null", key)
		}
		*target = true
	}
	return nil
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
	ProofModality string `json:"proof_modality,omitempty"`
}

// FixtureTranscriptRow is one observed role output for a case.
type FixtureTranscriptRow struct {
	CaseID string `json:"case_id"`
	Role   string `json:"role"` // baseline | candidate
	Output struct {
		Finding       bool   `json:"finding"`
		Verified      bool   `json:"verified"`
		Evidence      string `json:"evidence"`
		VulnClass     string `json:"vuln_class,omitempty"`
		ProofModality string `json:"proof_modality,omitempty"`
		EvidenceRef   string `json:"evidence_ref,omitempty"`
	} `json:"output"`
}

// FixtureScore is an optional metric value. Undefined metrics (empty
// denominator, no predictions, missing telemetry) are NaN in memory and encode
// as explicit JSON null, never as a free 1.0 or misleading 0.0 (IN-22/R-04).
type FixtureScore float64

func (s FixtureScore) Defined() bool { return !math.IsNaN(float64(s)) && !math.IsInf(float64(s), 0) }

func (s FixtureScore) MarshalJSON() ([]byte, error) {
	if !s.Defined() {
		return []byte("null"), nil
	}
	return []byte(strconv.FormatFloat(float64(s), 'f', -1, 64)), nil
}

func (s *FixtureScore) UnmarshalJSON(raw []byte) error {
	if string(bytesTrimSpace(raw)) == "null" {
		*s = FixtureScore(math.NaN())
		return nil
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	*s = FixtureScore(f)
	return nil
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func fixtureScore(v float64) FixtureScore {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return FixtureScore(math.NaN())
	}
	return FixtureScore(v)
}

// FixtureMetricSet is one role's deterministic metric set.
type FixtureMetricSet struct {
	SurfaceRecall       FixtureScore `json:"surface_recall"`
	InputRecall         FixtureScore `json:"input_recall"`
	MatrixRecall        FixtureScore `json:"matrix_recall"`
	ClassRecall         FixtureScore `json:"class_recall"`
	VulnerabilityRecall FixtureScore `json:"vulnerability_recall"`
	EvidenceRecall      FixtureScore `json:"evidence_recall"`
	Precision           FixtureScore `json:"precision"`
	AcceptanceRate      FixtureScore `json:"acceptance_rate"`
	FalsePositiveRate   FixtureScore `json:"false_positive_rate"`
	CostUSD             FixtureScore `json:"cost_usd"`
	LatencyMS           FixtureScore `json:"latency_ms"`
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
	SchemaVersion string                  `json:"schema_version"`
	Baseline      FixtureMetricSet        `json:"baseline"`
	Candidate     FixtureMetricSet        `json:"candidate"`
	Delta         map[string]FixtureScore `json:"delta"`
	Samples       map[string]int          `json:"samples"`
	Failures      map[string]int          `json:"failures"`
	Regressions   []FixtureRegression     `json:"regressions"`
	Thresholds    FixtureThresholds       `json:"thresholds"`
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
	caseByBug := map[string]string{}
	caseClassByBug := map[string]string{}
	positive, negative := 0, 0
	for i := range suite.Cases {
		c := &suite.Cases[i]
		c.CaseID = strings.TrimSpace(c.CaseID)
		if c.CaseID == "" || seen[c.CaseID] {
			return nil, nil, "", fmt.Errorf("fixture case_id must be non-empty and unique")
		}
		seen[c.CaseID] = true
		c.Expected = strings.ToLower(strings.TrimSpace(c.Expected))
		switch c.Expected {
		case "finding":
			positive++
		case "no_finding":
			negative++
		default:
			return nil, nil, "", fmt.Errorf("fixture case %q expected must be finding or no_finding", c.CaseID)
		}
		c.Kind = strings.ToLower(strings.TrimSpace(c.Kind))
		if c.Kind == "" {
			c.Kind = "positive"
		}
		switch c.Kind {
		case "positive", "negative", "control":
		default:
			return nil, nil, "", fmt.Errorf("fixture case %q kind must be positive, negative or control", c.CaseID)
		}
		c.GroundTruth.BugID = strings.TrimSpace(c.GroundTruth.BugID)
		c.GroundTruth.VulnClass = strings.ToLower(strings.TrimSpace(c.GroundTruth.VulnClass))
		if c.GroundTruth.BugID != "" {
			if c.Expected != "finding" {
				return nil, nil, "", fmt.Errorf("fixture case %q maps bug_id %q but expected is %q, want finding", c.CaseID, c.GroundTruth.BugID, c.Expected)
			}
			if prev, ok := caseByBug[c.GroundTruth.BugID]; ok {
				return nil, nil, "", fmt.Errorf("fixture bug_id %q maps to multiple cases (%q and %q)", c.GroundTruth.BugID, prev, c.CaseID)
			}
			caseByBug[c.GroundTruth.BugID] = c.CaseID
			caseClassByBug[c.GroundTruth.BugID] = c.GroundTruth.VulnClass
		}
	}
	seenBugs := map[string]bool{}
	caseOwner := map[string]string{}
	for i := range suite.SeededBugs {
		b := &suite.SeededBugs[i]
		b.ID = strings.TrimSpace(b.ID)
		b.VulnClass = strings.ToLower(strings.TrimSpace(b.VulnClass))
		b.RouteKey = strings.TrimSpace(b.RouteKey)
		b.InputKey = strings.TrimSpace(b.InputKey)
		b.MatrixCellKey = strings.TrimSpace(b.MatrixCellKey)
		b.ProofModality = strings.ToLower(strings.TrimSpace(b.ProofModality))
		if b.ID == "" || seenBugs[b.ID] {
			return nil, nil, "", fmt.Errorf("fixture seeded_bugs id must be non-empty and unique (duplicate %q)", b.ID)
		}
		seenBugs[b.ID] = true
		if b.VulnClass == "" {
			return nil, nil, "", fmt.Errorf("fixture seeded bug %q requires vuln_class", b.ID)
		}
		caseID, ok := caseByBug[b.ID]
		if !ok {
			return nil, nil, "", fmt.Errorf("fixture seeded bug %q has no corresponding positive case", b.ID)
		}
		if owner, taken := caseOwner[caseID]; taken {
			return nil, nil, "", fmt.Errorf("fixture case %q maps to multiple seeded bugs (%q and %q)", caseID, owner, b.ID)
		}
		caseOwner[caseID] = b.ID
		caseClass := caseClassByBug[b.ID]
		if caseClass == "" {
			caseClass = b.VulnClass
			for j := range suite.Cases {
				if suite.Cases[j].GroundTruth.BugID == b.ID {
					suite.Cases[j].GroundTruth.VulnClass = caseClass
				}
			}
		} else if caseClass != b.VulnClass {
			return nil, nil, "", fmt.Errorf("fixture seeded bug %q class %q does not match case %q ground_truth.vuln_class %q", b.ID, b.VulnClass, caseID, caseClass)
		}
	}
	for bugID := range caseByBug {
		if !seenBugs[bugID] {
			return nil, nil, "", fmt.Errorf("fixture case ground_truth.bug_id %q is not declared in seeded_bugs", bugID)
		}
	}
	if positive == 0 && negative == 0 {
		return nil, nil, "", fmt.Errorf("fixture suite has no evaluable cases")
	}
	suite.Thresholds = fixtureDefaults(suite.Thresholds)
	if suite.Thresholds.MinLift <= 0 {
		return nil, nil, "", fmt.Errorf("fixture manifest thresholds: min_lift must be positive")
	}
	if suite.Thresholds.MaxFalsePositiveRise < 0 || suite.Thresholds.MaxAcceptanceDrop < 0 {
		return nil, nil, "", fmt.Errorf("fixture manifest thresholds: allowed rise/drop must be non-negative")
	}
	if suite.Thresholds.MinSamples <= 0 {
		return nil, nil, "", fmt.Errorf("fixture manifest thresholds: min_samples must be positive")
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
	if !t.minLiftSet && t.MinLift <= 0 {
		t.MinLift = 0.02
	}
	if !t.maxFalsePositiveRiseSet && t.MaxFalsePositiveRise <= 0 {
		t.MaxFalsePositiveRise = 0.02
	}
	if !t.maxAcceptanceDropSet && t.MaxAcceptanceDrop <= 0 {
		t.MaxAcceptanceDrop = 0.05
	}
	if !t.minSamplesSet && t.MinSamples <= 0 {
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

// fixtureEvidenceValid requires more than a boolean assertion: non-trivial
// evidence text, a recognized proof modality, and a case-bound reference. The
// fixture runner remains a synthetic smoke evaluator, but its evidence_recall
// now measures transcript evidence annotations instead of self-asserted trust.
func fixtureEvidenceValid(row FixtureTranscriptRow, bug *FixtureSeededBug) bool {
	if !row.Output.Finding || !row.Output.Verified {
		return false
	}
	evidence := strings.TrimSpace(row.Output.Evidence)
	if len([]rune(evidence)) < 12 || len(evidence) > 4096 {
		return false
	}
	modality := strings.ToLower(strings.TrimSpace(row.Output.ProofModality))
	switch modality {
	case "body", "header", "redirect", "oob", "timing", "differential":
	default:
		return false
	}
	if bug != nil && strings.TrimSpace(bug.ProofModality) != "" &&
		modality != strings.ToLower(strings.TrimSpace(bug.ProofModality)) {
		return false
	}
	ref := strings.TrimSpace(row.Output.EvidenceRef)
	if ref == "" || len(ref) > 256 || strings.ContainsAny(ref, " \t\r\n") || !strings.HasPrefix(ref, "fixture:") || !strings.Contains(ref, row.CaseID) {
		return false
	}
	return true
}

func fixtureRatio(numerator, denominator int) FixtureScore {
	if denominator <= 0 {
		return fixtureScore(math.NaN())
	}
	return fixtureScore(roundFixture(float64(numerator) / float64(denominator)))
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
		expected := strings.ToLower(strings.TrimSpace(c.Expected))
		kind := strings.ToLower(strings.TrimSpace(c.Kind))
		row, ok := byCase[c.CaseID]
		finding := ok && row.Output.Finding
		verified := ok && row.Output.Finding && row.Output.Verified
		if expected == "finding" {
			positives++
			if finding {
				tp++
				if verified && fixtureEvidenceValid(row, nil) {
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
				if kind == "control" {
					out.controlFailed[c.CaseID] = true
				}
			} else {
				tn++
			}
		}
	}
	out.failures = fp + fn
	total := len(suite.Cases)
	out.metric = FixtureMetricSet{CostUSD: fixtureScore(0), LatencyMS: fixtureScore(0)}

	// Seeded bugs are the declared denominator when present. Deduplicate by id
	// defensively (the loader already rejects duplicates) so a malformed suite
	// cannot inflate recall, and map each bug to one unambiguous positive case.
	seenBugIDs := map[string]bool{}
	caseByBug := map[string]FixtureCase{}
	dupCase := map[string]bool{}
	for _, c := range suite.Cases {
		bid := strings.TrimSpace(c.GroundTruth.BugID)
		if bid == "" {
			continue
		}
		if _, exists := caseByBug[bid]; exists {
			dupCase[bid] = true
			continue
		}
		caseByBug[bid] = c
	}
	seededUnique, bugsFound, bugsVerified := 0, 0, 0
	routeDeclared, routeHit := 0, 0
	inputDeclared, inputHit := 0, 0
	matrixDeclared, matrixHit := 0, 0
	classDeclared, classHit := 0, 0
	for i := range suite.SeededBugs {
		bug := &suite.SeededBugs[i]
		id := strings.TrimSpace(bug.ID)
		if id == "" || seenBugIDs[id] {
			continue
		}
		seenBugIDs[id] = true
		seededUnique++
		c, mapped := caseByBug[id]
		var row FixtureTranscriptRow
		hasRow := false
		if mapped && !dupCase[id] {
			row, hasRow = byCase[c.CaseID]
		}
		found := hasRow && row.Output.Finding
		verified := found && row.Output.Verified && fixtureEvidenceValid(row, bug)
		if found {
			bugsFound++
		}
		if verified {
			bugsVerified++
		}
		if strings.TrimSpace(bug.RouteKey) != "" {
			routeDeclared++
			if found {
				routeHit++
			}
		}
		if strings.TrimSpace(bug.InputKey) != "" {
			inputDeclared++
			if found {
				inputHit++
			}
		}
		if strings.TrimSpace(bug.MatrixCellKey) != "" {
			matrixDeclared++
			if found {
				matrixHit++
			}
		}
		if strings.TrimSpace(bug.VulnClass) != "" {
			classDeclared++
			if found && strings.EqualFold(strings.TrimSpace(row.Output.VulnClass), strings.TrimSpace(bug.VulnClass)) {
				classHit++
			}
		}
	}
	if seededUnique > 0 {
		out.metric.VulnerabilityRecall = fixtureRatio(bugsFound, seededUnique)
		out.metric.EvidenceRecall = fixtureRatio(bugsVerified, seededUnique)
	} else {
		out.metric.VulnerabilityRecall = fixtureRatio(tp, positives)
		out.metric.EvidenceRecall = fixtureRatio(evidenceTP, positives)
	}
	out.metric.SurfaceRecall = fixtureRatio(routeHit, routeDeclared)
	out.metric.InputRecall = fixtureRatio(inputHit, inputDeclared)
	out.metric.MatrixRecall = fixtureRatio(matrixHit, matrixDeclared)
	out.metric.ClassRecall = fixtureRatio(classHit, classDeclared)

	// IN-22/R-04: precision needs at least one prediction. Zero predictions is
	// undefined (null), never 1.0 for negative-only suites or 0.0 when missed.
	if tp+fp > 0 {
		out.metric.Precision = fixtureRatio(tp, tp+fp)
	} else {
		out.metric.Precision = fixtureScore(math.NaN())
	}
	out.metric.AcceptanceRate = fixtureRatio(tp+tn, total)
	out.metric.FalsePositiveRate = fixtureRatio(fp, negatives)
	return out
}

func fixtureDelta(b, c FixtureMetricSet) map[string]FixtureScore {
	ratio := func(bv, cv FixtureScore) FixtureScore {
		if !bv.Defined() || !cv.Defined() {
			return fixtureScore(math.NaN())
		}
		bf, cf := float64(bv), float64(cv)
		if bf <= 0 {
			if cf <= 0 {
				return fixtureScore(1)
			}
			return cv
		}
		return fixtureScore(roundFixture(cf / bf))
	}
	diff := func(bv, cv FixtureScore) FixtureScore {
		if !bv.Defined() || !cv.Defined() {
			return fixtureScore(math.NaN())
		}
		return fixtureScore(roundFixture(float64(cv) - float64(bv)))
	}
	return map[string]FixtureScore{
		"surface_recall":       diff(b.SurfaceRecall, c.SurfaceRecall),
		"input_recall":         diff(b.InputRecall, c.InputRecall),
		"matrix_recall":        diff(b.MatrixRecall, c.MatrixRecall),
		"class_recall":         diff(b.ClassRecall, c.ClassRecall),
		"vulnerability_recall": diff(b.VulnerabilityRecall, c.VulnerabilityRecall),
		"evidence_recall":      diff(b.EvidenceRecall, c.EvidenceRecall),
		"precision":            diff(b.Precision, c.Precision),
		"acceptance_rate":      diff(b.AcceptanceRate, c.AcceptanceRate),
		"false_positive_rate":  diff(b.FalsePositiveRate, c.FalsePositiveRate),
		"cost_usd":             diff(b.CostUSD, c.CostUSD),
		"latency_ms":           diff(b.LatencyMS, c.LatencyMS),
		"cost_ratio":           ratio(b.CostUSD, c.CostUSD),
		"latency_ratio":        ratio(b.LatencyMS, c.LatencyMS),
	}
}

// fixtureTranscriptCoverageError requires exactly one row per declared case and
// role. Missing rows must not be credited as true negatives, and duplicate rows
// must not silently let the last observation win or inflate sample counts.
func fixtureTranscriptCoverageError(suite *FixtureSuite, rows []FixtureTranscriptRow) error {
	known := make(map[string]bool, len(suite.Cases))
	for _, c := range suite.Cases {
		known[c.CaseID] = true
	}
	counts := make(map[[2]string]int, len(suite.Cases)*2)
	for _, row := range rows {
		if !known[row.CaseID] {
			return fmt.Errorf("fixture transcript references unknown case %q", row.CaseID)
		}
		counts[[2]string{row.CaseID, row.Role}]++
	}
	for _, c := range suite.Cases {
		for _, role := range []string{"baseline", "candidate"} {
			switch n := counts[[2]string{c.CaseID, role}]; {
			case n == 0:
				return fmt.Errorf("fixture transcript missing %s row for case %q", role, c.CaseID)
			case n > 1:
				return fmt.Errorf("fixture transcript duplicate %s rows for case %q (%d rows; want exactly 1)", role, c.CaseID, n)
			}
		}
	}
	return nil
}

// RunFixtureEvaluation evaluates a loaded suite + transcript deterministically.
// It fails closed to status "incomplete" when the transcript does not cover
// every manifest case exactly once per role.
func RunFixtureEvaluation(suite *FixtureSuite, rows []FixtureTranscriptRow, baselineVersion, candidateVersion string, started, completed time.Time) FixtureEvaluation {
	if err := fixtureTranscriptCoverageError(suite, rows); err != nil {
		return FixtureEvaluation{
			SuiteKey: suite.SuiteKey, SuiteVersion: suite.SuiteVersion, FixtureVersion: suite.FixtureVersion,
			Evaluator: FixtureRunnerID, BaselineVersion: baselineVersion, CandidateVersion: candidateVersion,
			Status: "incomplete", Error: err.Error(), StartedAt: started.UTC(), CompletedAt: completed.UTC(),
		}
	}
	th := fixtureDefaults(suite.Thresholds)
	baseline := evaluateFixtureRole(suite, rows, "baseline")
	cand := evaluateFixtureRole(suite, rows, "candidate")

	regressions := []FixtureRegression{}
	addReg := func(metric string, b, c, threshold float64, severity string) {
		regressions = append(regressions, FixtureRegression{Metric: metric, Baseline: roundFixture(b), Candidate: roundFixture(c), Threshold: threshold, Severity: severity})
	}
	bf := func(s FixtureScore) float64 { return float64(s) }
	if bf(cand.metric.FalsePositiveRate) > bf(baseline.metric.FalsePositiveRate)+th.MaxFalsePositiveRise+1e-9 {
		addReg("false_positive_rate", bf(baseline.metric.FalsePositiveRate), bf(cand.metric.FalsePositiveRate), th.MaxFalsePositiveRise, "regression")
	}
	if bf(cand.metric.AcceptanceRate) < bf(baseline.metric.AcceptanceRate)-th.MaxAcceptanceDrop-1e-9 {
		addReg("acceptance_rate", bf(baseline.metric.AcceptanceRate), bf(cand.metric.AcceptanceRate), th.MaxAcceptanceDrop, "blocking")
	}
	if bf(cand.metric.VulnerabilityRecall) < bf(baseline.metric.VulnerabilityRecall)-th.MinLift-1e-9 {
		addReg("vulnerability_recall", bf(baseline.metric.VulnerabilityRecall), bf(cand.metric.VulnerabilityRecall), th.MinLift, "regression")
	}
	if bf(cand.metric.EvidenceRecall) < bf(baseline.metric.EvidenceRecall)-th.MinLift-1e-9 {
		addReg("evidence_recall", bf(baseline.metric.EvidenceRecall), bf(cand.metric.EvidenceRecall), th.MinLift, "regression")
	}
	for caseID, failed := range cand.controlFailed {
		if failed && !baseline.controlFailed[caseID] {
			addReg("control:"+caseID, 0, 1, 0, "blocking")
		}
	}

	improved := bf(cand.metric.VulnerabilityRecall) >= bf(baseline.metric.VulnerabilityRecall)+th.MinLift-1e-9 ||
		bf(cand.metric.EvidenceRecall) >= bf(baseline.metric.EvidenceRecall)+th.MinLift-1e-9 ||
		bf(cand.metric.Precision) >= bf(baseline.metric.Precision)+th.MinLift-1e-9 ||
		bf(cand.metric.AcceptanceRate) >= bf(baseline.metric.AcceptanceRate)+th.MinLift-1e-9
	adverseWithin := bf(cand.metric.VulnerabilityRecall) < bf(baseline.metric.VulnerabilityRecall)-1e-9 ||
		bf(cand.metric.EvidenceRecall) < bf(baseline.metric.EvidenceRecall)-1e-9 ||
		bf(cand.metric.AcceptanceRate) < bf(baseline.metric.AcceptanceRate)-1e-9 ||
		bf(cand.metric.FalsePositiveRate) > bf(baseline.metric.FalsePositiveRate)+1e-9

	verdict := "equivalent"
	switch {
	case len(regressions) > 0:
		verdict = "regressed"
	case len(suite.Cases) < th.MinSamples:
		verdict = "inconclusive"
	case improved && adverseWithin:
		// R-11: a recall/acceptance decline inside threshold combined with a
		// precision/acceptance lift is mixed movement, not unambiguous lift.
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
		if strings.EqualFold(strings.TrimSpace(c.Expected), "finding") {
			samples["positive"]++
		} else {
			samples["negative"]++
		}
		if strings.EqualFold(strings.TrimSpace(c.Kind), "control") {
			samples["control"]++
		}
	}
	metrics := FixtureMetrics{
		SchemaVersion: BenchmarkMetricsSchemaVersion,
		Baseline:      baseline.metric, Candidate: cand.metric, Delta: fixtureDelta(baseline.metric, cand.metric),
		Samples: samples, Failures: map[string]int{"baseline": baseline.failures, "candidate": cand.failures},
		Regressions: regressions, Thresholds: th,
	}
	env := map[string]any{"provider": suite.Provider, "model": suite.Model, "suite_key": suite.SuiteKey, "suite_version": suite.SuiteVersion, "fixture_version": suite.FixtureVersion, "metrics_schema_version": BenchmarkMetricsSchemaVersion}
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
