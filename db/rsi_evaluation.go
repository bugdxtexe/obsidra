package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra/bench"
)

// RSI shadow-evaluation and strategy-activation layer (US2 / schema v64).
//
// Strategy versions are immutable artifact snapshots. rsi_strategy_targets is
// the current active/previous-known-good pointer per target (NULL = built-in).
// Promotion is human-only and requires a completed eligible shadow evaluation;
// rollback may be operator- or rule-triggered and fails safely without changing
// the active pointer when verification fails.

const (
	ShadowEvalPending    = "pending"
	ShadowEvalRunning    = "running"
	ShadowEvalCompleted  = "completed"
	ShadowEvalFailed     = "failed"
	ShadowEvalIncomplete = "incomplete"

	// ShadowEvaluatorFixtureRunner is the offline static-transcript mechanics
	// smoke runner. It has no dependency on the candidate patch and is
	// deliberately not registered as strategy evidence.
	ShadowEvaluatorFixtureRunner = "fixture-runner/1"
	// ShadowEvaluatorBenchReportImport is a subject-digest-bound imported
	// benchmark report. It is the currently registered candidate-bound
	// evaluator for promotion and automatic rollback decisions.
	ShadowEvaluatorBenchReportImport = "bench-report-import/1"

	StrategyActionPromote  = "promote"
	StrategyActionRollback = "rollback"

	RollbackTriggerOperator  = "operator"
	RollbackTriggerAutomatic = "automatic"

	RollbackOutcomePending   = "pending"
	RollbackOutcomeSucceeded = "succeeded"
	RollbackOutcomeFailed    = "failed"
)

var (
	// ErrEvaluationNotFound marks a missing shadow evaluation.
	ErrEvaluationNotFound = errors.New("shadow evaluation not found")
	// ErrInvalidEvaluation marks invalid evaluation input/results.
	ErrInvalidEvaluation = errors.New("invalid shadow evaluation")
	// ErrEvaluationTerminal marks an update to a terminal evaluation.
	ErrEvaluationTerminal = errors.New("shadow evaluation is terminal")
	// ErrPromotionEvaluationRequired marks a promotion attempt without an
	// eligible completed shadow evaluation.
	ErrPromotionEvaluationRequired = errors.New("completed shadow evaluation required for promotion")
	// ErrStrategyVersionNotFound marks a missing version.
	ErrStrategyVersionNotFound = errors.New("strategy version not found")
	// ErrInvalidStrategyVersion marks rejected version input/artifacts.
	ErrInvalidStrategyVersion = errors.New("invalid strategy version")
	// ErrStrategyTargetNotFound marks a missing target row.
	ErrStrategyTargetNotFound = errors.New("strategy target not found")
	// ErrNothingToRollback marks a rollback request when no active version exists.
	ErrNothingToRollback = errors.New("no active strategy version to roll back")
	// ErrInvalidRollback marks invalid rollback input/state.
	ErrInvalidRollback = errors.New("invalid strategy rollback")
	// ErrRollbackVerification marks rollback verification failure (target and
	// active pointer are left unchanged; a failed rollback row is recorded).
	ErrRollbackVerification = errors.New("strategy rollback verification failed")
	// ErrRollbackNotFound marks a missing rollback row.
	ErrRollbackNotFound = errors.New("strategy rollback not found")
	// ErrStrategyTargetChanged marks a rollback/promotion expectation that no
	// longer matches the locked target row (concurrent pointer change).
	ErrStrategyTargetChanged = errors.New("strategy target active state changed")
	// ErrAutoRollbackAlreadyApplied marks an automatic rollback that already
	// succeeded for the same evaluation (idempotency guard).
	ErrAutoRollbackAlreadyApplied = errors.New("automatic rollback already applied for this evaluation")
	// ErrEvaluationConcurrent marks a terminal transition lost to a concurrent
	// completion (terminal immutability under contention).
	ErrEvaluationConcurrent = errors.New("shadow evaluation was completed concurrently")
)

const (
	strategyVersionLabelMax   = 120
	strategyArtifactPromptMax = 64 << 10
	strategyArtifactSkillMax  = 512 << 10
	strategyArtifactToolMax   = 64 << 10
	strategyRollbackReasonMax = 2000
	strategyPolicyKeysMax     = 16
)

var strategyTargetNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
var strategyAWSAccessKeyRe = regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`)
var strategyGitHubTokenRe = regexp.MustCompile(`(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}`)
var strategySlackTokenRe = regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)
var strategyOpenAIKeyRe = regexp.MustCompile(`sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}`)
var strategyPEMRe = regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----`)
var strategyBearerRe = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/-]{20,}`)
var strategyJWTRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)

func screenStrategyText(s string) bool {
	lower := strings.ToLower(s)
	for _, marker := range []string{"aws_secret_access_key", "begin private key", "begin rsa private key", "begin openssh private key"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return strategyAWSAccessKeyRe.MatchString(s) || strategyGitHubTokenRe.MatchString(s) ||
		strategySlackTokenRe.MatchString(s) || strategyOpenAIKeyRe.MatchString(s) ||
		strategyPEMRe.MatchString(s) || strategyBearerRe.MatchString(s) || strategyJWTRe.MatchString(s)
}

func screenStrategyArtifactValue(v any) error {
	switch x := v.(type) {
	case string:
		if screenStrategyText(x) {
			return fmt.Errorf("%w: artifact contains a secret-shaped value", ErrInvalidStrategyVersion)
		}
	case map[string]any:
		for k, val := range x {
			if screenStrategyText(k) {
				return fmt.Errorf("%w: artifact contains a secret-shaped value", ErrInvalidStrategyVersion)
			}
			if err := screenStrategyArtifactValue(val); err != nil {
				return err
			}
		}
	case []any:
		for _, val := range x {
			if err := screenStrategyArtifactValue(val); err != nil {
				return err
			}
		}
	}
	return nil
}

func pathHasControlChars(p string) bool {
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// ValidateStrategyTarget checks the target vocabulary: planner-prompt,
// worker-prompt, skill:<name>, tool-guidance:<name>.
func ValidateStrategyTarget(target string) error {
	target = strings.TrimSpace(target)
	switch target {
	case "planner-prompt", "worker-prompt":
		return nil
	}
	if strings.HasPrefix(target, "skill:") {
		name := strings.TrimPrefix(target, "skill:")
		if strategyTargetNameRe.MatchString(name) {
			return nil
		}
		return fmt.Errorf("invalid skill target name %q", name)
	}
	if strings.HasPrefix(target, "tool-guidance:") {
		name := strings.TrimPrefix(target, "tool-guidance:")
		if strategyTargetNameRe.MatchString(name) {
			return nil
		}
		return fmt.Errorf("invalid tool-guidance target name %q", name)
	}
	return fmt.Errorf("unknown strategy target %q", target)
}

// ShadowEvaluation is one persisted shadow-evaluation run.
type ShadowEvaluation struct {
	ID               int64           `json:"id"`
	CandidateID      int64           `json:"candidate_id"`
	Target           string          `json:"target"`
	BaselineVersion  string          `json:"baseline_version"`
	BaselineSHA256   string          `json:"baseline_sha256"`
	CandidateVersion string          `json:"candidate_version"`
	CandidateSHA256  string          `json:"candidate_sha256"`
	SuiteKey         string          `json:"suite_key"`
	SuiteVersion     string          `json:"suite_version"`
	FixtureVersion   string          `json:"fixture_version"`
	Evaluator        string          `json:"evaluator"`
	Status           string          `json:"status"`
	Verdict          string          `json:"verdict"`
	Metrics          json.RawMessage `json:"metrics"`
	Reproducibility  json.RawMessage `json:"reproducibility"`
	Error            string          `json:"error"`
	CreatedBy        string          `json:"created_by"`
	StartedAt        *time.Time      `json:"started_at,omitempty"`
	CompletedAt      *time.Time      `json:"completed_at,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
}

// ShadowEvaluationInput creates a pending evaluation for a candidate.
type ShadowEvaluationInput struct {
	CandidateID      int64
	Evaluator        string
	SuiteKey         string
	SuiteVersion     string
	FixtureVersion   string
	BaselineVersion  string
	CandidateVersion string
	CandidateSHA256  string
	CreatedBy        string
}

// StrategyVersion is one immutable strategy artifact snapshot.
type StrategyVersion struct {
	ID             int64           `json:"id"`
	Target         string          `json:"target"`
	VersionLabel   string          `json:"version_label"`
	Artifact       json.RawMessage `json:"artifact"`
	ArtifactSHA256 string          `json:"artifact_sha256"`
	CandidateID    *int64          `json:"candidate_id,omitempty"`
	EvaluationID   *int64          `json:"evaluation_id,omitempty"`
	CreatedBy      string          `json:"created_by"`
	CreatedAt      time.Time       `json:"created_at"`
}

// StrategyVersionInput creates an immutable version row.
type StrategyVersionInput struct {
	Target       string
	VersionLabel string
	Artifact     json.RawMessage
	CandidateID  *int64
	EvaluationID *int64
	CreatedBy    string
}

// StrategyTarget is the active/previous pointer and rollback policy per target.
type StrategyTarget struct {
	Target            string          `json:"target"`
	ActiveVersionID   *int64          `json:"active_version_id"`
	PreviousVersionID *int64          `json:"previous_version_id"`
	RollbackPolicy    json.RawMessage `json:"rollback_policy"`
	UpdatedBy         string          `json:"updated_by"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

// StrategyActivation is one append-only promote/rollback provenance row.
type StrategyActivation struct {
	ID                int64           `json:"id"`
	Target            string          `json:"target"`
	Action            string          `json:"action"`
	VersionID         *int64          `json:"version_id"`
	PreviousVersionID *int64          `json:"previous_version_id"`
	CandidateID       *int64          `json:"candidate_id"`
	EvaluationID      *int64          `json:"evaluation_id"`
	RollbackID        *int64          `json:"rollback_id"`
	Actor             string          `json:"actor"`
	Reason            string          `json:"reason"`
	Evidence          json.RawMessage `json:"evidence"`
	CreatedAt         time.Time       `json:"created_at"`
}

// StrategyRollback is one rollback attempt/outcome.
type StrategyRollback struct {
	ID            int64           `json:"id"`
	Target        string          `json:"target"`
	FromVersionID *int64          `json:"from_version_id"`
	ToVersionID   *int64          `json:"to_version_id"`
	Trigger       string          `json:"trigger"`
	Reason        string          `json:"reason"`
	Evidence      json.RawMessage `json:"evidence"`
	Actor         string          `json:"actor"`
	Outcome       string          `json:"outcome"`
	Error         string          `json:"error"`
	CreatedAt     time.Time       `json:"created_at"`
	CompletedAt   *time.Time      `json:"completed_at,omitempty"`
}

// RollbackPolicy is the validated per-target automatic rollback policy. Empty
// policy (zero values) means manual-only.
type RollbackPolicy struct {
	AutoRollback            bool    `json:"auto_rollback,omitempty"`
	MinSamples              int     `json:"min_samples,omitempty"`
	MaxAcceptanceRegression float64 `json:"max_acceptance_regression,omitempty"`
	MaxFalsePositiveRise    float64 `json:"max_false_positive_rise,omitempty"`
	MaxCostRatio            float64 `json:"max_cost_ratio,omitempty"`
	MaxErrorRate            float64 `json:"max_error_rate,omitempty"`
	EvaluationWindowHours   int     `json:"evaluation_window_hours,omitempty"`
	MinVerifiedFindings     int     `json:"min_verified_findings,omitempty"`
}

// NormalizeRollbackPolicy decodes and validates a policy JSON object.
func NormalizeRollbackPolicy(raw json.RawMessage) (json.RawMessage, RollbackPolicy, error) {
	var p RollbackPolicy
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage(`{}`), p, nil
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, p, fmt.Errorf("rollback_policy must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, p, fmt.Errorf("rollback_policy invalid: %v", err)
	}
	if p.MinSamples < 0 || p.EvaluationWindowHours < 0 || p.MinVerifiedFindings < 0 {
		return nil, p, fmt.Errorf("rollback_policy numeric limits must be >= 0")
	}
	if p.MaxAcceptanceRegression < 0 || p.MaxFalsePositiveRise < 0 || p.MaxCostRatio < 0 || p.MaxErrorRate < 0 {
		return nil, p, fmt.Errorf("rollback_policy thresholds must be >= 0")
	}
	canon, err := CanonicalJSONDigest(trimmed)
	if err != nil {
		return nil, p, err
	}
	_ = canon
	return json.RawMessage(trimmed), p, nil
}

// --- Evaluation CRUD ---

func scanShadowEvaluation(sc interface{ Scan(...any) error }) (ShadowEvaluation, error) {
	var e ShadowEvaluation
	var metrics, repro []byte
	var started, completed sql.NullTime
	err := sc.Scan(&e.ID, &e.CandidateID, &e.Target, &e.BaselineVersion, &e.BaselineSHA256,
		&e.CandidateVersion, &e.CandidateSHA256, &e.SuiteKey, &e.SuiteVersion, &e.FixtureVersion,
		&e.Evaluator, &e.Status, &e.Verdict, &metrics, &repro, &e.Error, &e.CreatedBy,
		&started, &completed, &e.CreatedAt)
	if err != nil {
		return e, err
	}
	e.Metrics = json.RawMessage(metrics)
	e.Reproducibility = json.RawMessage(repro)
	if started.Valid {
		t := started.Time
		e.StartedAt = &t
	}
	if completed.Valid {
		t := completed.Time
		e.CompletedAt = &t
	}
	return e, nil
}

const shadowEvalFields = `id,candidate_id,target,baseline_version,baseline_sha256,candidate_version,candidate_sha256,
suite_key,suite_version,fixture_version,evaluator,status,verdict,metrics,reproducibility,error,created_by,started_at,completed_at,created_at`

func getShadowEvaluationQ(ctx context.Context, q rsiQueryer, id int64) (ShadowEvaluation, error) {
	row := q.QueryRowContext(ctx, `SELECT `+shadowEvalFields+` FROM rsi_shadow_evaluations WHERE id=$1`, id)
	e, err := scanShadowEvaluation(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ShadowEvaluation{}, fmt.Errorf("shadow evaluation #%d not found: %w", id, ErrEvaluationNotFound)
	}
	return e, err
}

func getShadowEvaluationForUpdateQ(ctx context.Context, q rsiQueryer, id int64) (ShadowEvaluation, error) {
	row := q.QueryRowContext(ctx, `SELECT `+shadowEvalFields+` FROM rsi_shadow_evaluations WHERE id=$1 FOR UPDATE`, id)
	e, err := scanShadowEvaluation(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ShadowEvaluation{}, fmt.Errorf("shadow evaluation #%d not found: %w", id, ErrEvaluationNotFound)
	}
	return e, err
}

// ShadowEvaluationRegisteredEvidence reports whether ev.Evaluator is
// registered as candidate-bound strategy evidence. The static fixture runner
// is intentionally excluded: its transcript produces identical metrics for
// every candidate patch and must never authorize promotion or rollback.
func ShadowEvaluationRegisteredEvidence(ev ShadowEvaluation) bool {
	switch strings.TrimSpace(ev.Evaluator) {
	case ShadowEvaluatorBenchReportImport:
		return true
	default:
		return false
	}
}

// evaluationExpectationsMismatch compares the evaluation's declared corpus
// and evaluator with the candidate patch's optional suite expectations. The
// same expectations already bind benchmark evidence; EVAL-04 requires a
// shadow evaluation used for promotion to come from that same corpus.
func evaluationExpectationsMismatch(cand StrategyCandidate, evaluator, suiteKey, suiteVersion, fixtureVersion string) string {
	expect := candidatePatchExpectations(cand.Patch)
	pairs := []struct{ name, got, want string }{
		{"evaluator", strings.TrimSpace(evaluator), expect.evaluator},
		{"suite_key", strings.TrimSpace(suiteKey), expect.suiteKey},
		{"suite_version", strings.TrimSpace(suiteVersion), expect.suiteVersion},
		{"fixture_version", strings.TrimSpace(fixtureVersion), expect.fixtureVersion},
	}
	for _, p := range pairs {
		if p.want != "" && p.got != p.want {
			return fmt.Sprintf("evaluation %s %q does not match candidate patch expectation %q", p.name, p.got, p.want)
		}
	}
	return ""
}

// CreateShadowEvaluation validates and stores a pending evaluation.
func (d *DB) CreateShadowEvaluation(ctx context.Context, in ShadowEvaluationInput) (ShadowEvaluation, error) {
	if d == nil {
		return ShadowEvaluation{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	in.Evaluator = strings.TrimSpace(in.Evaluator)
	in.SuiteKey = strings.TrimSpace(in.SuiteKey)
	in.SuiteVersion = strings.TrimSpace(in.SuiteVersion)
	in.FixtureVersion = strings.TrimSpace(in.FixtureVersion)
	in.BaselineVersion = strings.TrimSpace(in.BaselineVersion)
	in.CandidateVersion = strings.TrimSpace(in.CandidateVersion)
	in.CandidateSHA256 = strings.ToLower(strings.TrimSpace(in.CandidateSHA256))
	in.CreatedBy = strings.TrimSpace(in.CreatedBy)
	if in.CandidateID <= 0 {
		return ShadowEvaluation{}, fmt.Errorf("%w: candidate_id is required", ErrInvalidEvaluation)
	}
	if in.Evaluator == "" || in.SuiteKey == "" || in.SuiteVersion == "" || in.FixtureVersion == "" {
		return ShadowEvaluation{}, fmt.Errorf("%w: evaluator, suite_key, suite_version and fixture_version are required", ErrInvalidEvaluation)
	}
	if in.CreatedBy == "" || utf8.RuneCountInString(in.CreatedBy) > candidateActorMax {
		return ShadowEvaluation{}, fmt.Errorf("%w: created_by must be 1..%d characters", ErrInvalidEvaluation, candidateActorMax)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return ShadowEvaluation{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	cand, err := getStrategyCandidateQ(ctx, tx, in.CandidateID)
	if err != nil {
		if errors.Is(err, ErrStrategyCandidateNotFound) {
			return ShadowEvaluation{}, fmt.Errorf("%w: candidate_id %d not found", ErrInvalidEvaluation, in.CandidateID)
		}
		return ShadowEvaluation{}, err
	}
	if mismatch := evaluationExpectationsMismatch(cand, in.Evaluator, in.SuiteKey, in.SuiteVersion, in.FixtureVersion); mismatch != "" {
		return ShadowEvaluation{}, fmt.Errorf("%w: %s", ErrInvalidEvaluation, mismatch)
	}
	digest, err := StrategyArtifactDigest(cand.Patch)
	if err != nil {
		return ShadowEvaluation{}, fmt.Errorf("%w: candidate artifact digest: %v", ErrInvalidEvaluation, err)
	}
	if in.CandidateSHA256 == "" {
		in.CandidateSHA256 = digest
	} else if in.CandidateSHA256 != digest {
		return ShadowEvaluation{}, fmt.Errorf("%w: candidate_sha256 does not match candidate artifact digest", ErrInvalidEvaluation)
	}
	if in.BaselineVersion == "" {
		in.BaselineVersion = "builtin"
	}
	if in.CandidateVersion == "" {
		in.CandidateVersion = fmt.Sprintf("candidate-%d-%s", cand.ID, digest[:8])
	}
	if !validSHA256Hex(in.CandidateSHA256) {
		return ShadowEvaluation{}, fmt.Errorf("%w: candidate_sha256 must be 64 hex", ErrInvalidEvaluation)
	}
	now := time.Now().UTC()
	var id int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO rsi_shadow_evaluations(candidate_id,target,baseline_version,candidate_version,candidate_sha256,
suite_key,suite_version,fixture_version,evaluator,status,created_by,started_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'pending',$10,$11) RETURNING id`,
		in.CandidateID, cand.Target, in.BaselineVersion, in.CandidateVersion, in.CandidateSHA256,
		in.SuiteKey, in.SuiteVersion, in.FixtureVersion, in.Evaluator, in.CreatedBy, now).Scan(&id); err != nil {
		return ShadowEvaluation{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: in.CreatedBy, Action: "evaluation.create", ObjectKind: "shadow_evaluation", ObjectID: fmt.Sprintf("%d", id),
		After: map[string]any{"candidate_id": in.CandidateID, "target": cand.Target, "evaluator": in.Evaluator, "suite_key": in.SuiteKey, "status": "pending"},
	}); err != nil {
		return ShadowEvaluation{}, err
	}
	ev, err := getShadowEvaluationQ(ctx, tx, id)
	if err != nil {
		return ShadowEvaluation{}, err
	}
	if err := tx.Commit(); err != nil {
		return ShadowEvaluation{}, err
	}
	return ev, nil
}

// CompleteShadowEvaluation transitions a pending/running evaluation to a
// terminal state with validated verdict/metrics and an audit row.
func (d *DB) CompleteShadowEvaluation(ctx context.Context, id int64, status, verdict string, metrics, reproducibility json.RawMessage, errorText, actor string) (ShadowEvaluation, error) {
	if d == nil {
		return ShadowEvaluation{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	status = strings.ToLower(strings.TrimSpace(status))
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	errorText = strings.TrimSpace(errorText)
	actor = strings.TrimSpace(actor)
	switch status {
	case ShadowEvalCompleted, ShadowEvalFailed, ShadowEvalIncomplete:
	default:
		return ShadowEvaluation{}, fmt.Errorf("%w: terminal status must be completed, failed or incomplete", ErrInvalidEvaluation)
	}
	switch verdict {
	case "", BenchmarkVerdictImproved, BenchmarkVerdictRegressed, BenchmarkVerdictInconclusive, BenchmarkVerdictEquivalent, BenchmarkVerdictBlocked:
	default:
		return ShadowEvaluation{}, fmt.Errorf("%w: invalid verdict %q", ErrInvalidEvaluation, verdict)
	}
	if status == ShadowEvalCompleted && verdict == "" {
		return ShadowEvaluation{}, fmt.Errorf("%w: completed evaluations require a verdict", ErrInvalidEvaluation)
	}
	if status != ShadowEvalCompleted && verdict != "" && verdict != BenchmarkVerdictBlocked {
		return ShadowEvaluation{}, fmt.Errorf("%w: non-completed evaluations may only use verdict blocked or empty", ErrInvalidEvaluation)
	}
	if utf8.RuneCountInString(errorText) > 2000 {
		errorText = string([]rune(errorText)[:2000])
	}
	metrics = bytes.TrimSpace(metrics)
	if len(metrics) == 0 {
		metrics = json.RawMessage(`{}`)
	}
	if metrics[0] != '{' || !json.Valid(metrics) {
		return ShadowEvaluation{}, fmt.Errorf("%w: metrics must be a valid JSON object", ErrInvalidEvaluation)
	}
	reproducibility = bytes.TrimSpace(reproducibility)
	if len(reproducibility) == 0 {
		reproducibility = json.RawMessage(`{}`)
	}
	if reproducibility[0] != '{' || !json.Valid(reproducibility) {
		return ShadowEvaluation{}, fmt.Errorf("%w: reproducibility must be a valid JSON object", ErrInvalidEvaluation)
	}
	if actor == "" {
		actor = "system"
	}
	if utf8.RuneCountInString(actor) > candidateActorMax {
		return ShadowEvaluation{}, fmt.Errorf("%w: actor must be at most %d characters", ErrInvalidEvaluation, candidateActorMax)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return ShadowEvaluation{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	cur, err := getShadowEvaluationForUpdateQ(ctx, tx, id)
	if err != nil {
		return ShadowEvaluation{}, err
	}
	if cur.Status == ShadowEvalCompleted || cur.Status == ShadowEvalFailed || cur.Status == ShadowEvalIncomplete {
		return ShadowEvaluation{}, fmt.Errorf("%w: evaluation #%d is %s", ErrEvaluationTerminal, id, cur.Status)
	}
	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx, `
UPDATE rsi_shadow_evaluations
SET status=$2, verdict=$3, metrics=$4, reproducibility=$5, error=$6, completed_at=$7
WHERE id=$1 AND status IN ('pending','running')`,
		id, status, verdict, string(metrics), string(reproducibility), errorText, now)
	if err != nil {
		return ShadowEvaluation{}, err
	}
	if n, aerr := res.RowsAffected(); aerr != nil {
		return ShadowEvaluation{}, aerr
	} else if n != 1 {
		return ShadowEvaluation{}, fmt.Errorf("%w: evaluation #%d was completed concurrently", ErrEvaluationConcurrent, id)
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "evaluation.complete", ObjectKind: "shadow_evaluation", ObjectID: fmt.Sprintf("%d", id),
		Before: map[string]any{"status": cur.Status},
		After:  map[string]any{"status": status, "verdict": verdict, "candidate_id": cur.CandidateID, "target": cur.Target},
	}); err != nil {
		return ShadowEvaluation{}, err
	}
	ev, err := getShadowEvaluationQ(ctx, tx, id)
	if err != nil {
		return ShadowEvaluation{}, err
	}
	if err := tx.Commit(); err != nil {
		return ShadowEvaluation{}, err
	}
	return ev, nil
}

// GetShadowEvaluation returns one evaluation.
func (d *DB) GetShadowEvaluation(ctx context.Context, id int64) (ShadowEvaluation, error) {
	if d == nil {
		return ShadowEvaluation{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return getShadowEvaluationQ(ctx, d, id)
}

// ShadowEvaluationFilter selects evaluations for ListShadowEvaluations.
type ShadowEvaluationFilter struct {
	CandidateID int64
	Status      string
}

// ListShadowEvaluations returns evaluations newest first.
func (d *DB) ListShadowEvaluations(ctx context.Context, filter ShadowEvaluationFilter, limit int, beforeID int64) ([]ShadowEvaluation, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	add := func(clause string, arg any) {
		args = append(args, arg)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if filter.CandidateID > 0 {
		add("candidate_id=$%d", filter.CandidateID)
	}
	if status := strings.TrimSpace(filter.Status); status != "" {
		switch status {
		case ShadowEvalPending, ShadowEvalRunning, ShadowEvalCompleted, ShadowEvalFailed, ShadowEvalIncomplete:
			add("status=$%d", status)
		default:
			return nil, false, fmt.Errorf("%w: unknown status %q", ErrInvalidEvaluation, status)
		}
	}
	if beforeID > 0 {
		add("id < $%d", beforeID)
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+shadowEvalFields+` FROM rsi_shadow_evaluations WHERE %s ORDER BY id DESC LIMIT $%d`,
		strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []ShadowEvaluation{}
	for rows.Next() {
		e, err := scanShadowEvaluation(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := false
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
	}
	return out, hasMore, nil
}

// --- Strategy artifact validation and version CRUD ---

// ValidateStrategyArtifact validates and canonical-digests a strategy artifact
// for target. It rejects oversized artifacts, secret-shaped content, and
// unsafe skill file paths.
func ValidateStrategyArtifact(target string, raw json.RawMessage) (json.RawMessage, string, error) {
	if err := ValidateStrategyTarget(target); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrInvalidStrategyVersion, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, "", fmt.Errorf("%w: artifact must be a JSON object", ErrInvalidStrategyVersion)
	}
	maxSize := strategyArtifactPromptMax
	if strings.HasPrefix(target, "skill:") {
		maxSize = strategyArtifactSkillMax
	} else if strings.HasPrefix(target, "tool-guidance:") {
		maxSize = strategyArtifactToolMax
	}
	if len(trimmed) > maxSize {
		return nil, "", fmt.Errorf("%w: artifact exceeds %d bytes", ErrInvalidStrategyVersion, maxSize)
	}
	lower := strings.ToLower(string(trimmed))
	for _, marker := range []string{"-----begin private key", "-----begin rsa private key", "-----begin openssh private key", "aws_secret_access_key", "ghp_", "github_pat_", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "sk-proj-", "sk-ant-"} {
		if strings.Contains(lower, marker) {
			return nil, "", fmt.Errorf("%w: artifact contains a secret-shaped value", ErrInvalidStrategyVersion)
		}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, "", fmt.Errorf("%w: artifact must be a JSON object", ErrInvalidStrategyVersion)
	}
	// Decode all string values recursively and screen the decoded text: raw-byte
	// scanning alone is bypassed by JSON unicode escapes in string values.
	var decoded any
	if err := json.Unmarshal(trimmed, &decoded); err != nil {
		return nil, "", fmt.Errorf("%w: artifact must be a JSON object", ErrInvalidStrategyVersion)
	}
	if err := screenStrategyArtifactValue(decoded); err != nil {
		return nil, "", err
	}
	textOf := func() (string, error) {
		rawText, ok := obj["text"]
		if !ok {
			return "", fmt.Errorf("%w: artifact requires non-empty text", ErrInvalidStrategyVersion)
		}
		var s string
		if err := json.Unmarshal(rawText, &s); err != nil || strings.TrimSpace(s) == "" {
			return "", fmt.Errorf("%w: artifact requires non-empty text", ErrInvalidStrategyVersion)
		}
		return s, nil
	}
	switch {
	case target == "planner-prompt" || target == "worker-prompt":
		if _, err := textOf(); err != nil {
			return nil, "", err
		}
		if k, ok := obj["kind"]; ok {
			var ks string
			if json.Unmarshal(k, &ks) != nil || ks != "prompt" {
				return nil, "", fmt.Errorf("%w: prompt target artifact kind must be prompt", ErrInvalidStrategyVersion)
			}
		}
	case strings.HasPrefix(target, "tool-guidance:"):
		if _, err := textOf(); err != nil {
			return nil, "", err
		}
		if k, ok := obj["kind"]; ok {
			var ks string
			if json.Unmarshal(k, &ks) != nil || ks != "tool-guidance" {
				return nil, "", fmt.Errorf("%w: tool-guidance target artifact kind must be tool-guidance", ErrInvalidStrategyVersion)
			}
		}
	case strings.HasPrefix(target, "skill:"):
		name := strings.TrimPrefix(target, "skill:")
		if k, ok := obj["kind"]; !ok {
			return nil, "", fmt.Errorf("%w: skill artifact requires kind=skill", ErrInvalidStrategyVersion)
		} else {
			var ks string
			if json.Unmarshal(k, &ks) != nil || ks != "skill" {
				return nil, "", fmt.Errorf("%w: skill artifact kind must be skill", ErrInvalidStrategyVersion)
			}
		}
		if n, ok := obj["name"]; !ok {
			return nil, "", fmt.Errorf("%w: skill artifact requires name", ErrInvalidStrategyVersion)
		} else {
			var ns string
			if json.Unmarshal(n, &ns) != nil || strings.TrimSpace(ns) != name {
				return nil, "", fmt.Errorf("%w: skill artifact name must match target skill %q", ErrInvalidStrategyVersion, name)
			}
		}
		rawFiles, ok := obj["files"]
		if !ok {
			return nil, "", fmt.Errorf("%w: skill artifact requires files", ErrInvalidStrategyVersion)
		}
		var files []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(rawFiles, &files); err != nil || len(files) == 0 {
			return nil, "", fmt.Errorf("%w: skill artifact files must be a non-empty array", ErrInvalidStrategyVersion)
		}
		seen := map[string]bool{}
		for _, f := range files {
			p := strings.TrimSpace(f.Path)
			if p == "" || len(p) > 240 || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") || filepathIsAbs(p) || pathHasControlChars(p) || pathHasControlChars(f.Path) {
				return nil, "", fmt.Errorf("%w: unsafe skill file path %q", ErrInvalidStrategyVersion, f.Path)
			}
			for _, seg := range strings.Split(p, "/") {
				if seg == "" || seg == "." || seg == ".." {
					return nil, "", fmt.Errorf("%w: unsafe skill file path %q", ErrInvalidStrategyVersion, f.Path)
				}
			}
			if seen[p] {
				return nil, "", fmt.Errorf("%w: duplicate skill file path %q", ErrInvalidStrategyVersion, p)
			}
			seen[p] = true
		}
	}
	// EVAL-06: JSONB rewrites numeric literals (1e-1 -> 0.1, 1e2 -> 100,
	// -0.0 -> 0.0, ...). Digest and store the JSONB-equivalent numeric form so
	// the version created here stays integrity-valid and resolvable after the
	// JSONB round-trip. For already-normalized artifacts (e.g. a candidate
	// patch loaded back from JSONB) this is an identity transform.
	normalized, nerr := normalizeStrategyArtifactNumbers(trimmed)
	if nerr != nil {
		return nil, "", fmt.Errorf("%w: artifact numeric normalization: %v", ErrInvalidStrategyVersion, nerr)
	}
	if len(normalized) > maxSize {
		return nil, "", fmt.Errorf("%w: normalized artifact exceeds %d bytes", ErrInvalidStrategyVersion, maxSize)
	}
	digest, err := CanonicalJSONDigest(normalized)
	if err != nil {
		return nil, "", fmt.Errorf("%w: artifact digest: %v", ErrInvalidStrategyVersion, err)
	}
	return json.RawMessage(normalized), digest, nil
}

func filepathIsAbs(p string) bool {
	return strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':')
}

func scanStrategyVersion(sc interface{ Scan(...any) error }) (StrategyVersion, error) {
	var v StrategyVersion
	var artifact []byte
	var cid, eid sql.NullInt64
	err := sc.Scan(&v.ID, &v.Target, &v.VersionLabel, &artifact, &v.ArtifactSHA256, &cid, &eid, &v.CreatedBy, &v.CreatedAt)
	if err != nil {
		return v, err
	}
	v.Artifact = json.RawMessage(artifact)
	if cid.Valid {
		x := cid.Int64
		v.CandidateID = &x
	}
	if eid.Valid {
		x := eid.Int64
		v.EvaluationID = &x
	}
	return v, nil
}

const strategyVersionFields = `id,target,version_label,artifact,artifact_sha256,candidate_id,evaluation_id,created_by,created_at`

func getStrategyVersionQ(ctx context.Context, q rsiQueryer, id int64) (StrategyVersion, error) {
	row := q.QueryRowContext(ctx, `SELECT `+strategyVersionFields+` FROM rsi_strategy_versions WHERE id=$1`, id)
	v, err := scanStrategyVersion(row)
	if errors.Is(err, sql.ErrNoRows) {
		return StrategyVersion{}, fmt.Errorf("strategy version #%d not found: %w", id, ErrStrategyVersionNotFound)
	}
	return v, err
}

func verifyVersionIntegrity(v StrategyVersion) error {
	if err := ValidateStrategyTarget(v.Target); err != nil {
		return err
	}
	if !validSHA256Hex(v.ArtifactSHA256) {
		return fmt.Errorf("stored artifact_sha256 is invalid")
	}
	digest, err := CanonicalJSONDigest(v.Artifact)
	if err != nil {
		return fmt.Errorf("stored artifact is not valid JSON")
	}
	if digest != v.ArtifactSHA256 {
		return fmt.Errorf("stored artifact digest does not match artifact_sha256")
	}
	return nil
}

func createStrategyVersionQ(ctx context.Context, q rsiQueryer, in StrategyVersionInput, actor string) (StrategyVersion, error) {
	in.Target = strings.TrimSpace(in.Target)
	in.VersionLabel = strings.TrimSpace(in.VersionLabel)
	in.CreatedBy = strings.TrimSpace(in.CreatedBy)
	if err := ValidateStrategyTarget(in.Target); err != nil {
		return StrategyVersion{}, fmt.Errorf("%w: %v", ErrInvalidStrategyVersion, err)
	}
	if in.VersionLabel == "" || utf8.RuneCountInString(in.VersionLabel) > strategyVersionLabelMax {
		return StrategyVersion{}, fmt.Errorf("%w: version_label must be 1..%d characters", ErrInvalidStrategyVersion, strategyVersionLabelMax)
	}
	if utf8.RuneCountInString(in.CreatedBy) > candidateActorMax {
		return StrategyVersion{}, fmt.Errorf("%w: created_by must be at most %d characters", ErrInvalidStrategyVersion, candidateActorMax)
	}
	artifact, digest, err := ValidateStrategyArtifact(in.Target, in.Artifact)
	if err != nil {
		return StrategyVersion{}, err
	}
	if in.CandidateID != nil {
		c, err := getStrategyCandidateQ(ctx, q, *in.CandidateID)
		if err != nil {
			if errors.Is(err, ErrStrategyCandidateNotFound) {
				return StrategyVersion{}, fmt.Errorf("%w: candidate_id %d not found", ErrInvalidStrategyVersion, *in.CandidateID)
			}
			return StrategyVersion{}, err
		}
		if c.Target != in.Target {
			return StrategyVersion{}, fmt.Errorf("%w: candidate target %q does not match version target %q", ErrInvalidStrategyVersion, c.Target, in.Target)
		}
	}
	if in.EvaluationID != nil {
		ev, err := getShadowEvaluationQ(ctx, q, *in.EvaluationID)
		if err != nil {
			if errors.Is(err, ErrEvaluationNotFound) {
				return StrategyVersion{}, fmt.Errorf("%w: evaluation_id %d not found", ErrInvalidStrategyVersion, *in.EvaluationID)
			}
			return StrategyVersion{}, err
		}
		if ev.Status != ShadowEvalCompleted {
			return StrategyVersion{}, fmt.Errorf("%w: evaluation #%d is %s, not completed", ErrInvalidStrategyVersion, ev.ID, ev.Status)
		}
		if ev.Target != in.Target {
			return StrategyVersion{}, fmt.Errorf("%w: evaluation target %q does not match version target %q", ErrInvalidStrategyVersion, ev.Target, in.Target)
		}
		if in.CandidateID != nil && ev.CandidateID != *in.CandidateID {
			return StrategyVersion{}, fmt.Errorf("%w: evaluation candidate %d does not match candidate %d", ErrInvalidStrategyVersion, ev.CandidateID, *in.CandidateID)
		}
		if ev.CandidateSHA256 != "" && ev.CandidateSHA256 != digest {
			return StrategyVersion{}, fmt.Errorf("%w: evaluation candidate_sha256 does not match artifact digest", ErrInvalidStrategyVersion)
		}
	} else if in.CandidateID != nil {
		return StrategyVersion{}, fmt.Errorf("%w: candidate-origin versions require evaluation_id", ErrInvalidStrategyVersion)
	}
	var id int64
	var cidArg, eidArg any
	if in.CandidateID != nil {
		cidArg = *in.CandidateID
	}
	if in.EvaluationID != nil {
		eidArg = *in.EvaluationID
	}
	err = q.QueryRowContext(ctx, `
INSERT INTO rsi_strategy_versions(target,version_label,artifact,artifact_sha256,candidate_id,evaluation_id,created_by)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
		in.Target, in.VersionLabel, string(artifact), digest, cidArg, eidArg, in.CreatedBy).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique constraint") {
			return StrategyVersion{}, fmt.Errorf("%w: version_label %q already exists for target %q", ErrInvalidStrategyVersion, in.VersionLabel, in.Target)
		}
		return StrategyVersion{}, err
	}
	if actor != "" {
		if _, err := AppendRSIAudit(ctx, q, RSIAuditEntry{
			Actor: actor, Action: "strategy_version.create", ObjectKind: "strategy_version", ObjectID: fmt.Sprintf("%d", id),
			After: map[string]any{"target": in.Target, "version_label": in.VersionLabel, "artifact_sha256": digest},
		}); err != nil {
			return StrategyVersion{}, err
		}
	}
	return getStrategyVersionQ(ctx, q, id)
}

// CreateStrategyVersion records an immutable strategy artifact snapshot.
func (d *DB) CreateStrategyVersion(ctx context.Context, in StrategyVersionInput) (StrategyVersion, error) {
	if d == nil {
		return StrategyVersion{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return StrategyVersion{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	v, err := createStrategyVersionQ(ctx, tx, in, strings.TrimSpace(in.CreatedBy))
	if err != nil {
		return StrategyVersion{}, err
	}
	if err := tx.Commit(); err != nil {
		return StrategyVersion{}, err
	}
	return v, nil
}

// GetStrategyVersion returns one version.
func (d *DB) GetStrategyVersion(ctx context.Context, id int64) (StrategyVersion, error) {
	if d == nil {
		return StrategyVersion{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return getStrategyVersionQ(ctx, d, id)
}

// ListStrategyVersions returns versions for a target (or all targets when empty)
// newest first.
func (d *DB) ListStrategyVersions(ctx context.Context, target string, limit int, beforeID int64) ([]StrategyVersion, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	if t := strings.TrimSpace(target); t != "" {
		if err := ValidateStrategyTarget(t); err != nil {
			return nil, false, fmt.Errorf("%w: %v", ErrInvalidStrategyVersion, err)
		}
		args = append(args, t)
		where = append(where, fmt.Sprintf("target=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+strategyVersionFields+` FROM rsi_strategy_versions WHERE %s ORDER BY id DESC LIMIT $%d`,
		strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []StrategyVersion{}
	for rows.Next() {
		v, err := scanStrategyVersion(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := false
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
	}
	return out, hasMore, nil
}

// --- Targets and activations ---

func scanStrategyTarget(sc interface{ Scan(...any) error }) (StrategyTarget, error) {
	var t StrategyTarget
	var active, prev sql.NullInt64
	var policy []byte
	err := sc.Scan(&t.Target, &active, &prev, &policy, &t.UpdatedBy, &t.UpdatedAt)
	if err != nil {
		return t, err
	}
	if active.Valid {
		x := active.Int64
		t.ActiveVersionID = &x
	}
	if prev.Valid {
		x := prev.Int64
		t.PreviousVersionID = &x
	}
	t.RollbackPolicy = json.RawMessage(policy)
	return t, nil
}

const strategyTargetFields = `target,active_version_id,previous_version_id,rollback_policy,updated_by,updated_at`

func getStrategyTargetQ(ctx context.Context, q rsiQueryer, target string) (*StrategyTarget, error) {
	row := q.QueryRowContext(ctx, `SELECT `+strategyTargetFields+` FROM rsi_strategy_targets WHERE target=$1`, target)
	t, err := scanStrategyTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// getStrategyTargetForUpdateQ locks the target row for the duration of the
// transaction; all pointer mutations (promotion/rollback) go through it.
func getStrategyTargetForUpdateQ(ctx context.Context, q rsiQueryer, target string) (*StrategyTarget, error) {
	row := q.QueryRowContext(ctx, `SELECT `+strategyTargetFields+` FROM rsi_strategy_targets WHERE target=$1 FOR UPDATE`, target)
	t, err := scanStrategyTarget(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// GetStrategyTarget returns the target row or nil when no row exists (builtin).
func (d *DB) GetStrategyTarget(ctx context.Context, target string) (*StrategyTarget, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateStrategyTarget(target); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStrategyTargetNotFound, err)
	}
	return getStrategyTargetQ(ctx, d, strings.TrimSpace(target))
}

// ListStrategyTargets returns all target rows.
func (d *DB) ListStrategyTargets(ctx context.Context) ([]StrategyTarget, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := d.QueryContext(ctx, `SELECT `+strategyTargetFields+` FROM rsi_strategy_targets ORDER BY target ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StrategyTarget{}
	for rows.Next() {
		t, err := scanStrategyTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// SetRollbackPolicy validates and stores a target's rollback policy (creating
// an inactive target row when none exists), audited in-transaction.
func (d *DB) SetRollbackPolicy(ctx context.Context, target string, raw json.RawMessage, actor, reason string) (StrategyTarget, error) {
	if d == nil {
		return StrategyTarget{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	target = strings.TrimSpace(target)
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)
	if err := ValidateStrategyTarget(target); err != nil {
		return StrategyTarget{}, fmt.Errorf("%w: %v", ErrInvalidRollback, err)
	}
	policy, _, err := NormalizeRollbackPolicy(raw)
	if err != nil {
		return StrategyTarget{}, fmt.Errorf("%w: %v", ErrInvalidRollback, err)
	}
	if actor == "" || utf8.RuneCountInString(actor) > candidateActorMax {
		return StrategyTarget{}, fmt.Errorf("%w: actor must be 1..%d characters", ErrInvalidRollback, candidateActorMax)
	}
	if utf8.RuneCountInString(reason) > strategyRollbackReasonMax {
		return StrategyTarget{}, fmt.Errorf("%w: reason must be at most %d characters", ErrInvalidRollback, strategyRollbackReasonMax)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return StrategyTarget{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	old, err := getStrategyTargetQ(ctx, tx, target)
	if err != nil {
		return StrategyTarget{}, err
	}
	before := map[string]any{"rollback_policy": "{}"}
	if old != nil {
		before["rollback_policy"] = string(old.RollbackPolicy)
		before["active_version_id"] = old.ActiveVersionID
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO rsi_strategy_targets(target, rollback_policy, updated_by, updated_at)
VALUES($1,$2,$3,now())
ON CONFLICT (target) DO UPDATE SET rollback_policy=EXCLUDED.rollback_policy, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		target, string(policy), actor); err != nil {
		return StrategyTarget{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "strategy_target.rollback_policy.set", ObjectKind: "strategy_target", ObjectID: target, Reason: reason,
		Before: before, After: map[string]any{"rollback_policy": string(policy)},
	}); err != nil {
		return StrategyTarget{}, err
	}
	t, err := getStrategyTargetQ(ctx, tx, target)
	if err != nil {
		return StrategyTarget{}, err
	}
	if err := tx.Commit(); err != nil {
		return StrategyTarget{}, err
	}
	if t == nil {
		return StrategyTarget{}, fmt.Errorf("strategy target %q disappeared", target)
	}
	return *t, nil
}

func scanStrategyActivation(sc interface{ Scan(...any) error }) (StrategyActivation, error) {
	var a StrategyActivation
	var version, prev, cand, eval, rb sql.NullInt64
	var evidence []byte
	err := sc.Scan(&a.ID, &a.Target, &a.Action, &version, &prev, &cand, &eval, &rb, &a.Actor, &a.Reason, &evidence, &a.CreatedAt)
	if err != nil {
		return a, err
	}
	a.Evidence = json.RawMessage(evidence)
	if version.Valid {
		x := version.Int64
		a.VersionID = &x
	}
	if prev.Valid {
		x := prev.Int64
		a.PreviousVersionID = &x
	}
	if cand.Valid {
		x := cand.Int64
		a.CandidateID = &x
	}
	if eval.Valid {
		x := eval.Int64
		a.EvaluationID = &x
	}
	if rb.Valid {
		x := rb.Int64
		a.RollbackID = &x
	}
	return a, nil
}

const strategyActivationFields = `id,target,action,version_id,previous_version_id,candidate_id,evaluation_id,rollback_id,actor,reason,evidence,created_at`

// ListStrategyActivations returns activation/rollback provenance newest first.
func (d *DB) ListStrategyActivations(ctx context.Context, target string, limit int) ([]StrategyActivation, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := "1=1"
	args := []any{}
	if t := strings.TrimSpace(target); t != "" {
		if err := ValidateStrategyTarget(t); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidStrategyVersion, err)
		}
		args = append(args, t)
		where = fmt.Sprintf("target=$%d", len(args))
	}
	args = append(args, limit)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+strategyActivationFields+` FROM rsi_strategy_activations WHERE %s ORDER BY id DESC LIMIT $%d`, where, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StrategyActivation{}
	for rows.Next() {
		a, err := scanStrategyActivation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func scanStrategyRollback(sc interface{ Scan(...any) error }) (StrategyRollback, error) {
	var r StrategyRollback
	var from, to sql.NullInt64
	var evidence []byte
	var completed sql.NullTime
	err := sc.Scan(&r.ID, &r.Target, &from, &to, &r.Trigger, &r.Reason, &evidence, &r.Actor, &r.Outcome, &r.Error, &r.CreatedAt, &completed)
	if err != nil {
		return r, err
	}
	r.Evidence = json.RawMessage(evidence)
	if from.Valid {
		x := from.Int64
		r.FromVersionID = &x
	}
	if to.Valid {
		x := to.Int64
		r.ToVersionID = &x
	}
	if completed.Valid {
		t := completed.Time
		r.CompletedAt = &t
	}
	return r, nil
}

const strategyRollbackFields = `id,target,from_version_id,to_version_id,trigger,reason,evidence,actor,outcome,error,created_at,completed_at`

func getStrategyRollbackQ(ctx context.Context, q rsiQueryer, id int64) (StrategyRollback, error) {
	row := q.QueryRowContext(ctx, `SELECT `+strategyRollbackFields+` FROM rsi_strategy_rollbacks WHERE id=$1`, id)
	r, err := scanStrategyRollback(row)
	if errors.Is(err, sql.ErrNoRows) {
		return StrategyRollback{}, fmt.Errorf("strategy rollback #%d not found: %w", id, ErrRollbackNotFound)
	}
	return r, err
}

// ListStrategyRollbacks returns rollback events newest first.
func (d *DB) ListStrategyRollbacks(ctx context.Context, target string, limit int, beforeID int64) ([]StrategyRollback, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	if t := strings.TrimSpace(target); t != "" {
		if err := ValidateStrategyTarget(t); err != nil {
			return nil, false, fmt.Errorf("%w: %v", ErrInvalidRollback, err)
		}
		args = append(args, t)
		where = append(where, fmt.Sprintf("target=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+strategyRollbackFields+` FROM rsi_strategy_rollbacks WHERE %s ORDER BY id DESC LIMIT $%d`,
		strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []StrategyRollback{}
	for rows.Next() {
		r, err := scanStrategyRollback(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := false
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
	}
	return out, hasMore, nil
}

// --- Active strategy resolution ---

// ResolveActiveStrategy returns the active version for target (nil = builtin).
func (d *DB) ResolveActiveStrategy(ctx context.Context, target string) (*StrategyVersion, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	target = strings.TrimSpace(target)
	if err := ValidateStrategyTarget(target); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStrategyVersionNotFound, err)
	}
	t, err := getStrategyTargetQ(ctx, d, target)
	if err != nil || t == nil || t.ActiveVersionID == nil {
		return nil, err
	}
	v, err := getStrategyVersionQ(ctx, d, *t.ActiveVersionID)
	if err != nil {
		return nil, err
	}
	if v.Target != target {
		return nil, fmt.Errorf("%w: active version #%d belongs to target %q, not %q", ErrStrategyVersionNotFound, v.ID, v.Target, target)
	}
	if err := verifyVersionIntegrity(v); err != nil {
		return nil, fmt.Errorf("%w: active version #%d integrity: %v", ErrStrategyVersionNotFound, v.ID, err)
	}
	return &v, nil
}

// ListActiveStrategyVersions returns all active versions across targets.
func (d *DB) ListActiveStrategyVersions(ctx context.Context) ([]StrategyVersion, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := d.QueryContext(ctx, `
SELECT v.id,v.target,v.version_label,v.artifact,v.artifact_sha256,v.candidate_id,v.evaluation_id,v.created_by,v.created_at
FROM rsi_strategy_targets t JOIN rsi_strategy_versions v ON v.id=t.active_version_id
WHERE t.active_version_id IS NOT NULL ORDER BY v.target ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StrategyVersion{}
	for rows.Next() {
		v, err := scanStrategyVersion(rows)
		if err != nil {
			return nil, err
		}
		if v.Target != "" {
			if err := verifyVersionIntegrity(v); err != nil {
				return nil, fmt.Errorf("%w: active version #%d (target %s) integrity: %v", ErrStrategyVersionNotFound, v.ID, v.Target, err)
			}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// StrategyArtifactText renders the overlay text of a version artifact for
// prompt/skill injection (skill files are ordered SKILL.md first, then path).
func StrategyArtifactText(v *StrategyVersion) string {
	if v == nil {
		return ""
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(v.Artifact, &obj) != nil {
		return ""
	}
	if strings.HasPrefix(v.Target, "skill:") {
		var files []struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if json.Unmarshal(obj["files"], &files) != nil {
			return ""
		}
		sort.SliceStable(files, func(i, j int) bool {
			if files[i].Path == "SKILL.md" {
				return true
			}
			if files[j].Path == "SKILL.md" {
				return false
			}
			return files[i].Path < files[j].Path
		})
		var b strings.Builder
		for _, f := range files {
			if b.Len() > 0 {
				b.WriteString("\n\n")
			}
			b.WriteString("[file: ")
			b.WriteString(f.Path)
			b.WriteString("]\n")
			b.WriteString(f.Content)
		}
		return b.String()
	}
	var text string
	if json.Unmarshal(obj["text"], &text) == nil {
		return text
	}
	return ""
}

// --- Promotion and rollback internals ---

func selectPromotionEvaluationQ(ctx context.Context, q rsiQueryer, candidateID, evaluationID int64) (ShadowEvaluation, error) {
	if evaluationID > 0 {
		ev, err := getShadowEvaluationQ(ctx, q, evaluationID)
		if err != nil {
			return ShadowEvaluation{}, err
		}
		if ev.CandidateID != candidateID {
			return ShadowEvaluation{}, fmt.Errorf("%w: evaluation #%d belongs to candidate %d, not %d", ErrPromotionEvaluationRequired, ev.ID, ev.CandidateID, candidateID)
		}
		return ev, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT `+shadowEvalFields+` FROM rsi_shadow_evaluations
WHERE candidate_id=$1 AND status='completed' ORDER BY id DESC`, candidateID)
	if err != nil {
		return ShadowEvaluation{}, err
	}
	defer rows.Close() //nolint:errcheck
	skippedUnregistered := false
	skippedEvaluator := ""
	for rows.Next() {
		ev, err := scanShadowEvaluation(rows)
		if err != nil {
			return ShadowEvaluation{}, err
		}
		if ShadowEvaluationRegisteredEvidence(ev) {
			return ev, nil
		}
		if !skippedUnregistered {
			skippedEvaluator = strings.TrimSpace(ev.Evaluator)
			if skippedEvaluator == "" {
				skippedEvaluator = "(missing evaluator)"
			}
			skippedUnregistered = true
		}
	}
	if err := rows.Err(); err != nil {
		return ShadowEvaluation{}, err
	}
	if skippedUnregistered {
		detail := fmt.Sprintf("got unregistered evaluator %q", skippedEvaluator)
		if skippedEvaluator == ShadowEvaluatorFixtureRunner {
			detail = fmt.Sprintf("got synthetic evaluator %q (a static smoke test that cannot justify promotion)", skippedEvaluator)
		}
		return ShadowEvaluation{}, fmt.Errorf("%w: candidate #%d has no completed shadow evaluation from a registered candidate-bound evaluator; %s; supply a bench-report-import/1 subject-bound report", ErrPromotionEvaluationRequired, candidateID, detail)
	}
	return ShadowEvaluation{}, fmt.Errorf("%w: no completed shadow evaluation for candidate #%d; run POST /api/rsi/candidates/%d/evaluations first", ErrPromotionEvaluationRequired, candidateID, candidateID)
}

// evaluationEligibleForPromotion checks verdict and regression flags.
// improved is eligible directly; equivalent and inconclusive require an explicit
// non-empty operator note (human override/acknowledgement); regressed/blocked
// are never eligible.
func evaluationEligibleForPromotion(ev ShadowEvaluation, note string) error {
	if !ShadowEvaluationRegisteredEvidence(ev) {
		evaluator := strings.TrimSpace(ev.Evaluator)
		if evaluator == "" {
			evaluator = "(missing evaluator)"
		}
		return fmt.Errorf("%w: evaluation #%d uses evaluator %q, which is not registered as candidate-bound strategy evidence; fixture-runner/1 is a synthetic smoke test and cannot justify promotion", ErrPromotionEvaluationRequired, ev.ID, evaluator)
	}
	if ev.Status != ShadowEvalCompleted {
		return fmt.Errorf("%w: evaluation #%d status is %s, not completed", ErrPromotionEvaluationRequired, ev.ID, ev.Status)
	}
	hasNote := strings.TrimSpace(note) != ""
	switch ev.Verdict {
	case BenchmarkVerdictImproved:
		// eligible
	case BenchmarkVerdictEquivalent:
		if !hasNote {
			return fmt.Errorf("%w: evaluation #%d verdict is equivalent; an explicit operator note is required for promotion", ErrPromotionEvaluationRequired, ev.ID)
		}
	case BenchmarkVerdictInconclusive:
		if !hasNote {
			return fmt.Errorf("%w: evaluation #%d verdict is inconclusive; an explicit operator override note is required for promotion", ErrPromotionEvaluationRequired, ev.ID)
		}
	case BenchmarkVerdictRegressed, BenchmarkVerdictBlocked:
		return fmt.Errorf("%w: evaluation #%d verdict is %s; a new evaluation is required", ErrPromotionEvaluationRequired, ev.ID, ev.Verdict)
	default:
		return fmt.Errorf("%w: evaluation #%d has unknown verdict %q", ErrPromotionEvaluationRequired, ev.ID, ev.Verdict)
	}
	// R-09/EVAL-03: revalidate the stored registered metrics and derived verdict
	// at promotion, and reject unknown/omitted regression severities rather than
	// letting an unrecognized label slip past the blocking check.
	normalized, verr := bench.ValidateBenchmarkMetrics(ev.Verdict, ev.Metrics, nil)
	if verr != nil {
		return fmt.Errorf("%w: evaluation #%d metrics failed validation: %v", ErrPromotionEvaluationRequired, ev.ID, verr)
	}
	for _, r := range normalized.Regressions {
		sev := strings.ToLower(strings.TrimSpace(r.Severity))
		switch sev {
		case "blocking", "regression":
			return fmt.Errorf("%w: evaluation #%d has an unresolved regression on %s", ErrPromotionEvaluationRequired, ev.ID, r.Metric)
		case "warning", "info":
		case "":
			return fmt.Errorf("%w: evaluation #%d has a regression on %s with missing severity", ErrPromotionEvaluationRequired, ev.ID, r.Metric)
		default:
			return fmt.Errorf("%w: evaluation #%d has an unrecognized regression severity %q", ErrPromotionEvaluationRequired, ev.ID, r.Severity)
		}
	}
	return nil
}

// promoteCandidateInTx creates the immutable version/target/activation inside
// an existing transaction. The candidate row is already locked by the caller.
func promoteCandidateInTx(ctx context.Context, tx *sql.Tx, cand StrategyCandidate, evaluationID int64, actor, note string, evidenceSnapshotID int64, refsDigest string) (*StrategyVersion, *StrategyActivation, *StrategyTarget, error) {
	ev, err := selectPromotionEvaluationQ(ctx, tx, cand.ID, evaluationID)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := evaluationEligibleForPromotion(ev, note); err != nil {
		return nil, nil, nil, err
	}
	if mismatch := evaluationExpectationsMismatch(cand, ev.Evaluator, ev.SuiteKey, ev.SuiteVersion, ev.FixtureVersion); mismatch != "" {
		return nil, nil, nil, fmt.Errorf("%w: %s", ErrPromotionEvaluationRequired, mismatch)
	}
	if ev.Target != cand.Target {
		return nil, nil, nil, fmt.Errorf("%w: evaluation target %q does not match candidate target %q", ErrPromotionEvaluationRequired, ev.Target, cand.Target)
	}
	artifact, digest, err := ValidateStrategyArtifact(cand.Target, cand.Patch)
	if err != nil {
		return nil, nil, nil, stickyErr{err}
	}
	if ev.CandidateSHA256 != "" && ev.CandidateSHA256 != digest {
		return nil, nil, nil, fmt.Errorf("%w: candidate artifact changed after evaluation (digest %s != %s)", ErrPromotionEvaluationRequired, digest, ev.CandidateSHA256)
	}
	label := fmt.Sprintf("candidate-%d-eval-%d", cand.ID, ev.ID)
	var existing int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM rsi_strategy_versions WHERE target=$1 AND version_label=$2`, cand.Target, label).Scan(&existing); err == nil {
		return nil, nil, nil, fmt.Errorf("%w: version %q already exists for target %q", ErrInvalidStrategyVersion, label, cand.Target)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil, err
	}
	cid := cand.ID
	eid := ev.ID
	ver, err := createStrategyVersionQ(ctx, tx, StrategyVersionInput{
		Target: cand.Target, VersionLabel: label, Artifact: artifact,
		CandidateID: &cid, EvaluationID: &eid, CreatedBy: actor,
	}, "")
	if err != nil {
		return nil, nil, nil, err
	}
	// Verify the created version's digest matches the evaluated digest.
	if ver.ArtifactSHA256 != digest {
		return nil, nil, nil, fmt.Errorf("%w: internal artifact digest mismatch", ErrInvalidStrategyVersion)
	}
	targetRow, err := getStrategyTargetForUpdateQ(ctx, tx, cand.Target)
	if err != nil {
		return nil, nil, nil, err
	}
	var prevID *int64
	if targetRow != nil {
		prevID = targetRow.ActiveVersionID
	}
	var prevArg any
	if prevID != nil {
		prevArg = *prevID
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO rsi_strategy_targets(target, active_version_id, previous_version_id, updated_by, updated_at)
VALUES($1,$2,$3,$4,now())
ON CONFLICT (target) DO UPDATE SET
  previous_version_id = EXCLUDED.previous_version_id,
  active_version_id = EXCLUDED.active_version_id,
  updated_by = EXCLUDED.updated_by,
  updated_at = now()`,
		cand.Target, ver.ID, prevArg, actor); err != nil {
		return nil, nil, nil, err
	}
	evidence := map[string]any{
		"candidate_id": cand.ID, "evaluation_id": ev.ID, "verdict": ev.Verdict,
		"version_label": label, "artifact_sha256": digest, "note": note,
	}
	if evidenceSnapshotID > 0 {
		evidence["evidence_snapshot_id"] = evidenceSnapshotID
		evidence["resolved_evidence_snapshot_id"] = evidenceSnapshotID
	}
	if refsDigest != "" {
		evidence["benchmark_refs_digest"] = refsDigest
	}
	evRaw, _ := json.Marshal(evidence)
	var actID int64
	var prevIDArg any
	if prevID != nil {
		prevIDArg = *prevID
	}
	if err := tx.QueryRowContext(ctx, `
INSERT INTO rsi_strategy_activations(target, action, version_id, previous_version_id, candidate_id, evaluation_id, actor, reason, evidence)
VALUES($1,'promote',$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		cand.Target, ver.ID, prevIDArg, cand.ID, ev.ID, actor, note, string(evRaw)).Scan(&actID); err != nil {
		return nil, nil, nil, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "strategy.promote", ObjectKind: "strategy_target", ObjectID: cand.Target, Reason: note,
		Before: map[string]any{"active_version_id": prevID},
		After:  map[string]any{"active_version_id": ver.ID, "version_label": label, "candidate_id": cand.ID, "evaluation_id": ev.ID, "artifact_sha256": digest},
	}); err != nil {
		return nil, nil, nil, err
	}
	act, err := getStrategyActivationQ(ctx, tx, actID)
	if err != nil {
		return nil, nil, nil, err
	}
	newTarget, err := getStrategyTargetQ(ctx, tx, cand.Target)
	if err != nil {
		return nil, nil, nil, err
	}
	return &ver, &act, newTarget, nil
}

// stickyErr marks errors that should not be treated as verification failures
// (kept simple; wrapper preserves the original error text).
type stickyErr struct{ err error }

func (e stickyErr) Error() string { return e.err.Error() }
func (e stickyErr) Unwrap() error { return e.err }

func getStrategyActivationQ(ctx context.Context, q rsiQueryer, id int64) (StrategyActivation, error) {
	row := q.QueryRowContext(ctx, `SELECT `+strategyActivationFields+` FROM rsi_strategy_activations WHERE id=$1`, id)
	return scanStrategyActivation(row)
}

// RollbackExpectation optionally pins the state a rollback must observe while
// holding the target row lock (used by automatic rollback, retries and nested
// candidate transitions to close TOCTOU windows).
type RollbackExpectation struct {
	RequireActive     bool
	ActiveVersionID   *int64
	RequirePrevious   bool
	PreviousVersionID *int64
	CandidateID       *int64
	EvaluationID      int64
}

func sameNullableID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// rollbackTargetTx performs a verified rollback inside an existing transaction.
// On verification failure before any pointer mutation it inserts a failed
// rollback row and returns ErrRollbackVerification; the caller commits that
// failure row for standalone rollbacks or rolls back everything for nested
// transitions. Pointer changes are only kept when all checks pass; any
// post-update failure returns a non-verification error so the caller's
// transaction rolls back (never committing a pointer move with a failed row).
func rollbackTargetTx(ctx context.Context, tx *sql.Tx, target, trigger, actor, reason string, evidence map[string]any, exp RollbackExpectation) (StrategyRollback, StrategyTarget, *StrategyActivation, error) {
	t, err := getStrategyTargetForUpdateQ(ctx, tx, target)
	if err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	if t == nil || t.ActiveVersionID == nil {
		return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("%w: no active strategy version for target %q", ErrNothingToRollback, target)
	}
	if exp.RequireActive && !sameNullableID(t.ActiveVersionID, exp.ActiveVersionID) {
		return StrategyRollback{}, *t, nil, fmt.Errorf("%w: active version changed for target %q", ErrStrategyTargetChanged, target)
	}
	if exp.RequirePrevious && !sameNullableID(t.PreviousVersionID, exp.PreviousVersionID) {
		return StrategyRollback{}, *t, nil, fmt.Errorf("%w: previous version changed for target %q", ErrStrategyTargetChanged, target)
	}
	fromID := *t.ActiveVersionID
	toID := t.PreviousVersionID
	if exp.CandidateID != nil {
		activeVer, aerr := getStrategyVersionQ(ctx, tx, fromID)
		if aerr != nil {
			return StrategyRollback{}, *t, nil, aerr
		}
		if activeVer.CandidateID == nil || *activeVer.CandidateID != *exp.CandidateID {
			return StrategyRollback{}, *t, nil, fmt.Errorf("%w: active strategy for target %q is no longer from candidate %d", ErrStrategyTargetChanged, target, *exp.CandidateID)
		}
	}
	if exp.EvaluationID > 0 {
		var already bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM rsi_strategy_rollbacks
WHERE target=$1 AND outcome='succeeded' AND trigger='automatic' AND evidence->>'evaluation_id' = $2)`, target, fmt.Sprintf("%d", exp.EvaluationID)).Scan(&already); err != nil {
			return StrategyRollback{}, *t, nil, err
		}
		if already {
			return StrategyRollback{}, *t, nil, fmt.Errorf("%w: evaluation #%d already rolled back target %q", ErrAutoRollbackAlreadyApplied, exp.EvaluationID, target)
		}
	}
	if evidence == nil {
		evidence = map[string]any{}
	}
	evidence["from_version_id"] = fromID
	if toID != nil {
		evidence["to_version_id"] = *toID
	} else {
		evidence["to_version_id"] = nil
	}
	evRaw, _ := json.Marshal(evidence)
	now := time.Now().UTC()

	failedRow := func(errMsg string) (StrategyRollback, StrategyTarget, *StrategyActivation, error) {
		var rbID int64
		if err := tx.QueryRowContext(ctx, `
INSERT INTO rsi_strategy_rollbacks(target, from_version_id, to_version_id, trigger, reason, evidence, actor, outcome, error, completed_at)
VALUES($1,$2,$3,$4,$5,$6,$7,'failed',$8,$9) RETURNING id`,
			target, fromID, nullableInt64(toID), trigger, reason, string(evRaw), actor, errMsg, now).Scan(&rbID); err != nil {
			return StrategyRollback{}, StrategyTarget{}, nil, err
		}
		rb, rerr := getStrategyRollbackQ(ctx, tx, rbID)
		if rerr != nil {
			return StrategyRollback{}, StrategyTarget{}, nil, rerr
		}
		if _, aerr := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: actor, Action: "strategy.rollback.failed", ObjectKind: "strategy_target", ObjectID: target, Reason: reason,
			After: map[string]any{"rollback_id": rbID, "from_version_id": fromID, "error": errMsg},
		}); aerr != nil {
			return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("audit failed rollback: %w", aerr)
		}
		return rb, *t, nil, fmt.Errorf("%w: %s", ErrRollbackVerification, errMsg)
	}

	// Verify both endpoints before mutating the target pointer.
	fromVer, err := getStrategyVersionQ(ctx, tx, fromID)
	if err != nil {
		return failedRow(fmt.Sprintf("from version unavailable: %v", err))
	}
	if fromVer.Target != target {
		return failedRow(fmt.Sprintf("active version #%d belongs to target %q, not %q", fromVer.ID, fromVer.Target, target))
	}
	if err := verifyVersionIntegrity(fromVer); err != nil {
		return failedRow(fmt.Sprintf("active version #%d integrity: %v", fromVer.ID, err))
	}
	if toID != nil {
		toVer, err := getStrategyVersionQ(ctx, tx, *toID)
		if err != nil {
			return failedRow(fmt.Sprintf("rollback target version unavailable: %v", err))
		}
		if toVer.Target != target {
			return failedRow(fmt.Sprintf("rollback target version #%d belongs to target %q, not %q", toVer.ID, toVer.Target, target))
		}
		if err := verifyVersionIntegrity(toVer); err != nil {
			return failedRow(fmt.Sprintf("rollback target version #%d integrity: %v", toVer.ID, err))
		}
	}

	var rbID int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO rsi_strategy_rollbacks(target, from_version_id, to_version_id, trigger, reason, evidence, actor, outcome)
VALUES($1,$2,$3,$4,$5,$6,$7,'pending') RETURNING id`,
		target, fromID, nullableInt64(toID), trigger, reason, string(evRaw), actor).Scan(&rbID); err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	var actID int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO rsi_strategy_activations(target, action, version_id, previous_version_id, rollback_id, actor, reason, evidence)
VALUES($1,'rollback',$2,$3,$4,$5,$6,$7) RETURNING id`,
		target, nullableInt64(toID), fromID, rbID, actor, reason, string(evRaw)).Scan(&actID); err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	// Restored target's previous known-good pointer: look up what was active
	// before the rollback target was originally promoted (NULL = built-in), so
	// a subsequent rollback never restores the version we just rolled away from.
	var restorePrev *int64
	if toID != nil {
		var prev sql.NullInt64
		err := tx.QueryRowContext(ctx, `
SELECT previous_version_id FROM rsi_strategy_activations
WHERE target=$1 AND action='promote' AND version_id=$2
ORDER BY id DESC LIMIT 1`, target, *toID).Scan(&prev)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return StrategyRollback{}, StrategyTarget{}, nil, err
		}
		if prev.Valid {
			x := prev.Int64
			restorePrev = &x
		}
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE rsi_strategy_targets SET active_version_id=$2, previous_version_id=$3, updated_by=$4, updated_at=now()
WHERE target=$1`, target, nullableInt64(toID), nullableInt64(restorePrev), actor); err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	// Re-read and validate the restored pointer. Any failure here returns a
	// non-verification error so the caller rolls the transaction back (the
	// pointer move must never commit alongside a failed rollback row).
	newTarget, err := getStrategyTargetForUpdateQ(ctx, tx, target)
	if err != nil || newTarget == nil {
		return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("rollback post-update verification: target unavailable: %v", err)
	}
	if !sameNullableID(newTarget.ActiveVersionID, toID) {
		return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("rollback post-update verification: active pointer mismatch")
	}
	if newTarget.ActiveVersionID != nil {
		activeVer, err := getStrategyVersionQ(ctx, tx, *newTarget.ActiveVersionID)
		if err != nil || activeVer.Target != target {
			return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("rollback post-update verification: restored active version could not be resolved")
		}
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE rsi_strategy_rollbacks SET outcome='succeeded', completed_at=now() WHERE id=$1`, rbID); err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "strategy.rollback", ObjectKind: "strategy_target", ObjectID: target, Reason: reason,
		Before: map[string]any{"active_version_id": fromID},
		After:  map[string]any{"active_version_id": nullableInt64(toID), "previous_version_id": nullableInt64(restorePrev), "rollback_id": rbID, "trigger": trigger},
	}); err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	rb, err := getStrategyRollbackQ(ctx, tx, rbID)
	if err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	act, err := getStrategyActivationQ(ctx, tx, actID)
	if err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	return rb, *newTarget, &act, nil
}

func nullableInt64(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

// RollbackTarget rolls back the active version for target to its previous
// known-good version (or builtin when previous is NULL). A verification
// failure records a failed rollback row and leaves target unchanged.
func (d *DB) RollbackTarget(ctx context.Context, target, trigger, actor, reason string, evidence map[string]any) (StrategyRollback, StrategyTarget, *StrategyActivation, error) {
	return d.RollbackTargetExpected(ctx, target, trigger, actor, reason, evidence, RollbackExpectation{})
}

// RollbackTargetExpected is RollbackTarget with optional pinned expectations
// (active/previous version, candidate, evaluation idempotency). The target row
// is locked FOR UPDATE before any expectation is checked, so concurrent
// promotion/rollback serializes.
func (d *DB) RollbackTargetExpected(ctx context.Context, target, trigger, actor, reason string, evidence map[string]any, exp RollbackExpectation) (StrategyRollback, StrategyTarget, *StrategyActivation, error) {
	if d == nil {
		return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	target = strings.TrimSpace(target)
	trigger = strings.ToLower(strings.TrimSpace(trigger))
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)
	if err := ValidateStrategyTarget(target); err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("%w: %v", ErrInvalidRollback, err)
	}
	if trigger != RollbackTriggerOperator && trigger != RollbackTriggerAutomatic {
		return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("%w: trigger must be operator or automatic", ErrInvalidRollback)
	}
	if actor == "" || utf8.RuneCountInString(actor) > candidateActorMax {
		return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("%w: actor must be 1..%d characters", ErrInvalidRollback, candidateActorMax)
	}
	if reason == "" || utf8.RuneCountInString(reason) > strategyRollbackReasonMax {
		return StrategyRollback{}, StrategyTarget{}, nil, fmt.Errorf("%w: reason must be 1..%d characters", ErrInvalidRollback, strategyRollbackReasonMax)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	rb, targetRow, act, err := rollbackTargetTx(ctx, tx, target, trigger, actor, reason, evidence, exp)
	if err != nil {
		if errors.Is(err, ErrRollbackVerification) {
			// Persist the failed rollback row for operator visibility/retry.
			if cerr := tx.Commit(); cerr != nil {
				return StrategyRollback{}, StrategyTarget{}, nil, cerr
			}
			return rb, targetRow, act, err
		}
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return StrategyRollback{}, StrategyTarget{}, nil, err
	}
	return rb, targetRow, act, nil
}

// RecordFailedRollbackStandalone records a failed rollback row + audit in its
// own short transaction. Used by nested candidate transitions where the outer
// transaction rolls back on verification failure (so the failure record must
// survive independently) and the target pointer is left unchanged.
func (d *DB) RecordFailedRollbackStandalone(ctx context.Context, target, trigger, actor, reason string, evidence map[string]any, errMsg string) (StrategyRollback, error) {
	if d == nil {
		return StrategyRollback{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	target = strings.TrimSpace(target)
	trigger = strings.ToLower(strings.TrimSpace(trigger))
	if trigger != RollbackTriggerOperator && trigger != RollbackTriggerAutomatic {
		trigger = RollbackTriggerOperator
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "rollback verification failed"
	}
	if utf8.RuneCountInString(reason) > strategyRollbackReasonMax {
		reason = string([]rune(reason)[:strategyRollbackReasonMax])
	}
	if utf8.RuneCountInString(errMsg) > 2000 {
		errMsg = string([]rune(errMsg)[:2000])
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return StrategyRollback{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	t, err := getStrategyTargetQ(ctx, tx, target)
	if err != nil {
		return StrategyRollback{}, err
	}
	var fromID *int64
	var toID *int64
	if t != nil {
		fromID = t.ActiveVersionID
		toID = t.PreviousVersionID
	}
	if evidence == nil {
		evidence = map[string]any{}
	}
	if fromID != nil {
		evidence["from_version_id"] = *fromID
	}
	if toID != nil {
		evidence["to_version_id"] = *toID
	} else {
		evidence["to_version_id"] = nil
	}
	evRaw, _ := json.Marshal(evidence)
	now := time.Now().UTC()
	var rbID int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO rsi_strategy_rollbacks(target, from_version_id, to_version_id, trigger, reason, evidence, actor, outcome, error, completed_at)
VALUES($1,$2,$3,$4,$5,$6,$7,'failed',$8,$9) RETURNING id`,
		target, nullableInt64(fromID), nullableInt64(toID), trigger, reason, string(evRaw), actor, errMsg, now).Scan(&rbID); err != nil {
		return StrategyRollback{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "strategy.rollback.failed", ObjectKind: "strategy_target", ObjectID: target, Reason: reason,
		After: map[string]any{"rollback_id": rbID, "from_version_id": nullableInt64(fromID), "error": errMsg},
	}); err != nil {
		return StrategyRollback{}, err
	}
	rb, err := getStrategyRollbackQ(ctx, tx, rbID)
	if err != nil {
		return StrategyRollback{}, err
	}
	if err := tx.Commit(); err != nil {
		return StrategyRollback{}, err
	}
	return rb, nil
}

// RetryRollback retries a failed rollback for its target only when the target
// still matches the original transition (active == from, previous == to). The
// original failed row remains in history; a new rollback row is returned.
// Operator-initiated retries of an automatic failure are recorded with
// trigger=operator (the original trigger is kept in evidence).
func (d *DB) RetryRollback(ctx context.Context, rollbackID int64, actor, reason string) (StrategyRollback, error) {
	if d == nil {
		return StrategyRollback{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	old, err := getStrategyRollbackQ(ctx, d, rollbackID)
	if err != nil {
		return StrategyRollback{}, err
	}
	if old.Outcome != RollbackOutcomeFailed {
		return StrategyRollback{}, fmt.Errorf("%w: rollback #%d is %s, only failed rollbacks can be retried", ErrInvalidRollback, rollbackID, old.Outcome)
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = old.Actor
	}
	if strings.TrimSpace(reason) == "" {
		reason = old.Reason
	}
	trigger := old.Trigger
	if trigger == RollbackTriggerAutomatic && actor != "rollback-policy" {
		trigger = RollbackTriggerOperator
	}
	var evidence map[string]any
	logDiscarded("rsi_evaluation old.Evidence unmarshal", json.Unmarshal(old.Evidence, &evidence))
	if evidence == nil {
		evidence = map[string]any{}
	}
	evidence["retry_of"] = old.ID
	evidence["retry_of_trigger"] = old.Trigger
	exp := RollbackExpectation{
		RequireActive:     true,
		ActiveVersionID:   old.FromVersionID,
		RequirePrevious:   true,
		PreviousVersionID: old.ToVersionID,
	}
	rb, _, _, rerr := d.RollbackTargetExpected(ctx, old.Target, trigger, actor, reason, evidence, exp)
	if rerr != nil && errors.Is(rerr, ErrRollbackVerification) {
		return rb, rerr
	}
	if rerr != nil {
		return rb, rerr
	}
	return rb, nil
}

// rollbackCandidateInTx performs an operator rollback only when the target's
// active version was promoted from this candidate; otherwise it is a no-op
// (used by candidate promoted -> rolled_back transitions).
func rollbackCandidateInTx(ctx context.Context, tx *sql.Tx, cand StrategyCandidate, actor, note string) (*StrategyRollback, *StrategyActivation, *StrategyTarget, error) {
	t, err := getStrategyTargetQ(ctx, tx, cand.Target)
	if err != nil {
		return nil, nil, nil, err
	}
	if t == nil || t.ActiveVersionID == nil {
		return nil, nil, nil, nil
	}
	active, err := getStrategyVersionQ(ctx, tx, *t.ActiveVersionID)
	if err != nil {
		return nil, nil, nil, err
	}
	if active.CandidateID == nil || *active.CandidateID != cand.ID {
		return nil, nil, nil, nil
	}
	reason := strings.TrimSpace(note)
	if reason == "" {
		reason = fmt.Sprintf("candidate %d rolled back", cand.ID)
	}
	activeID := t.ActiveVersionID
	rb, targetRow, act, err := rollbackTargetTx(ctx, tx, cand.Target, RollbackTriggerOperator, actor, reason, map[string]any{"candidate_id": cand.ID, "transition": "rolled_back"},
		RollbackExpectation{RequireActive: true, ActiveVersionID: activeID, CandidateID: &cand.ID})
	if err != nil {
		return nil, nil, nil, err
	}
	return &rb, act, &targetRow, nil
}
