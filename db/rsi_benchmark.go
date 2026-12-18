package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"obsidra/bench"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// RSI benchmark evidence registry (US1 / schema v63).
//
// A benchmark run is an immutable record of what was evaluated, by which
// evaluator/suite, and with what artifact. Candidate shadow/promotion
// transitions resolve every benchmark_ref to such a run and freeze the resolved
// evidence into an append-only snapshot.

const (
	BenchmarkStatusCompleted  = "completed"
	BenchmarkStatusFailed     = "failed"
	BenchmarkStatusIncomplete = "incomplete"

	BenchmarkSubjectCandidate = "candidate"
	BenchmarkSubjectBaseline  = "baseline"
	BenchmarkSubjectOther     = "other"

	BenchmarkVerdictImproved     = "improved"
	BenchmarkVerdictRegressed    = "regressed"
	BenchmarkVerdictInconclusive = "inconclusive"
	BenchmarkVerdictEquivalent   = "equivalent"
	BenchmarkVerdictBlocked      = "blocked"
)

const (
	benchmarkRunKeyMax   = 160
	benchmarkRunKeyMin   = 3
	benchmarkRefsMax     = 64
	benchmarkMetricsMax  = 256 << 10
	benchmarkSummaryMax  = 4096
	benchmarkWithdrawMax = 2000
	benchmarkRunFields   = "id,run_key,target,subject_kind,candidate_id,subject_version,subject_sha256,evaluator,suite_key,suite_version,fixture_version,baseline_version,metrics,result_summary,verdict,status,artifact_ref,artifact_sha256,started_at,completed_at,created_by,created_at,withdrawn_at,withdrawn_by,withdraw_reason"
)

var (
	// ErrInvalidBenchmarkRun marks rejected benchmark input or withdrawal input.
	ErrInvalidBenchmarkRun = errors.New("invalid benchmark run")
	// ErrBenchmarkRunExists marks a duplicate run_key.
	ErrBenchmarkRunExists = errors.New("benchmark run already exists")
	// ErrBenchmarkRunNotFound marks a missing run_key.
	ErrBenchmarkRunNotFound = errors.New("benchmark run not found")
	// ErrBenchmarkRunReferenced marks an attempt to withdraw/mutate a run that
	// backs shadow/promoted/rolled-back evidence.
	ErrBenchmarkRunReferenced = errors.New("benchmark run is referenced by candidate evidence")
	// ErrBenchmarkRunImmutable marks content mutation, repeat withdrawal, or a
	// shadow-candidate reference to an already withdrawn run.
	ErrBenchmarkRunImmutable = errors.New("benchmark run is immutable")
)

var benchmarkRunKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{2,159}$`)
var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidBenchmarkRunKey reports whether raw is a valid single-segment run key.
func ValidBenchmarkRunKey(raw string) bool {
	return benchmarkRunKeyRe.MatchString(strings.TrimSpace(raw))
}

func validSHA256Hex(raw string) bool { return sha256HexRe.MatchString(strings.TrimSpace(raw)) }

// BenchmarkRun is one immutable benchmark evidence record.
type BenchmarkRun struct {
	ID              int64           `json:"id"`
	RunKey          string          `json:"run_key"`
	Target          string          `json:"target"`
	SubjectKind     string          `json:"subject_kind"`
	CandidateID     *int64          `json:"candidate_id,omitempty"`
	SubjectVersion  string          `json:"subject_version"`
	SubjectSHA256   string          `json:"subject_sha256"`
	Evaluator       string          `json:"evaluator"`
	SuiteKey        string          `json:"suite_key"`
	SuiteVersion    string          `json:"suite_version"`
	FixtureVersion  string          `json:"fixture_version"`
	BaselineVersion string          `json:"baseline_version"`
	Metrics         json.RawMessage `json:"metrics"`
	ResultSummary   string          `json:"result_summary"`
	Verdict         string          `json:"verdict"`
	Status          string          `json:"status"`
	ArtifactRef     string          `json:"artifact_ref"`
	ArtifactSHA256  string          `json:"artifact_sha256"`
	StartedAt       *time.Time      `json:"started_at,omitempty"`
	CompletedAt     *time.Time      `json:"completed_at,omitempty"`
	CreatedBy       string          `json:"created_by"`
	CreatedAt       time.Time       `json:"created_at"`
	WithdrawnAt     *time.Time      `json:"withdrawn_at,omitempty"`
	WithdrawnBy     string          `json:"withdrawn_by,omitempty"`
	WithdrawReason  string          `json:"withdraw_reason,omitempty"`
}

// BenchmarkRunInput is the record request for one benchmark run.
type BenchmarkRunInput struct {
	RunKey          string
	Target          string
	SubjectKind     string
	CandidateID     *int64
	SubjectVersion  string
	SubjectSHA256   string
	Evaluator       string
	SuiteKey        string
	SuiteVersion    string
	FixtureVersion  string
	BaselineVersion string
	Metrics         json.RawMessage
	ResultSummary   string
	Verdict         string
	Status          string
	ArtifactRef     string
	ArtifactSHA256  string
	StartedAt       *time.Time
	CompletedAt     *time.Time
	CreatedBy       string
}

// BenchmarkRunFilter selects runs for ListBenchmarkRuns.
type BenchmarkRunFilter struct {
	CandidateID *int64
	Target      string
	SuiteKey    string
}

// BenchmarkRefStatus is the additive verification state of one reference on a
// candidate read.
type BenchmarkRefStatus struct {
	Raw    json.RawMessage `json:"raw,omitempty"`
	Status string          `json:"status"` // verified|unverified|legacy_unverified|mismatch|withdrawn|incomplete|not_found
	RunKey string          `json:"run_key,omitempty"`
	RunID  int64           `json:"run_id,omitempty"`
	Reason string          `json:"reason,omitempty"`
}

// BenchmarkEvidence is the additive derived evidence block on candidate reads.
type BenchmarkEvidence struct {
	Verified bool                 `json:"verified"`
	Refs     []BenchmarkRefStatus `json:"refs"`
	Errors   []string             `json:"errors,omitempty"`
}

// ResolvedBenchmarkRef is one verified reference captured in a frozen evidence
// snapshot.
type ResolvedBenchmarkRef struct {
	Ref             json.RawMessage `json:"ref"`
	RunID           int64           `json:"run_id"`
	RunKey          string          `json:"run_key"`
	SubjectKind     string          `json:"subject_kind"`
	SubjectVersion  string          `json:"subject_version"`
	SubjectSHA256   string          `json:"subject_sha256"`
	Evaluator       string          `json:"evaluator"`
	SuiteKey        string          `json:"suite_key"`
	SuiteVersion    string          `json:"suite_version"`
	FixtureVersion  string          `json:"fixture_version"`
	BaselineVersion string          `json:"baseline_version"`
	Verdict         string          `json:"verdict"`
	MetricsDigest   string          `json:"metrics_digest"`
	ArtifactSHA256  string          `json:"artifact_sha256"`
	ResolvedAt      time.Time       `json:"resolved_at"`
}

// BenchmarkVerification is the result of resolving a candidate's references.
type BenchmarkVerification struct {
	Evidence   BenchmarkEvidence
	Resolved   []ResolvedBenchmarkRef
	RefsDigest string
	Errors     []string
}

// CandidateEvidenceSnapshot is an append-only frozen snapshot of the evidence
// that justified a shadow/promotion transition.
type CandidateEvidenceSnapshot struct {
	ID           int64           `json:"id"`
	CandidateID  int64           `json:"candidate_id"`
	Transition   string          `json:"transition"`
	ResolvedRefs json.RawMessage `json:"resolved_refs"`
	RefsDigest   string          `json:"refs_digest"`
	VerifiedBy   string          `json:"verified_by"`
	VerifiedAt   time.Time       `json:"verified_at"`
	CreatedAt    time.Time       `json:"created_at"`
}

type rsiQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func scanBenchmarkRun(sc interface{ Scan(...any) error }) (BenchmarkRun, error) {
	var r BenchmarkRun
	var cid sql.NullInt64
	var metrics []byte
	var started, completed, withdrawn sql.NullTime
	err := sc.Scan(
		&r.ID, &r.RunKey, &r.Target, &r.SubjectKind, &cid, &r.SubjectVersion, &r.SubjectSHA256,
		&r.Evaluator, &r.SuiteKey, &r.SuiteVersion, &r.FixtureVersion, &r.BaselineVersion,
		&metrics, &r.ResultSummary, &r.Verdict, &r.Status, &r.ArtifactRef, &r.ArtifactSHA256,
		&started, &completed, &r.CreatedBy, &r.CreatedAt, &withdrawn, &r.WithdrawnBy, &r.WithdrawReason,
	)
	if err != nil {
		return r, err
	}
	if cid.Valid {
		v := cid.Int64
		r.CandidateID = &v
	}
	r.Metrics = json.RawMessage(metrics)
	if started.Valid {
		t := started.Time
		r.StartedAt = &t
	}
	if completed.Valid {
		t := completed.Time
		r.CompletedAt = &t
	}
	if withdrawn.Valid {
		t := withdrawn.Time
		r.WithdrawnAt = &t
	}
	return r, nil
}

func getBenchmarkRunQ(ctx context.Context, q rsiQueryer, runKey string) (BenchmarkRun, error) {
	row := q.QueryRowContext(ctx, `SELECT `+benchmarkRunFields+` FROM rsi_benchmark_runs WHERE run_key=$1`, runKey)
	run, err := scanBenchmarkRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BenchmarkRun{}, fmt.Errorf("benchmark run %q not found: %w", runKey, ErrBenchmarkRunNotFound)
	}
	return run, err
}

// benchmarkArtifactContentSHA256 hashes the bounded artifact file bytes. It is
// used at record time so artifact_sha256 binds to actual local content (never
// a caller-asserted digest). The file stays on disk and is not copied.
func benchmarkArtifactContentSHA256(resolvedPath string) (string, error) {
	f, err := os.Open(resolvedPath)
	if err != nil {
		return "", fmt.Errorf("open artifact: %v", err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, rsiArtifactMaxSize+1))
	if err != nil {
		return "", fmt.Errorf("read artifact: %v", err)
	}
	if n > rsiArtifactMaxSize {
		return "", fmt.Errorf("artifact exceeds %d bytes", rsiArtifactMaxSize)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// getBenchmarkRunForShareQ reads a run and holds a FOR SHARE row lock until the
// surrounding transaction commits. Transition verification uses it so a
// concurrent WithdrawBenchmarkRun (FOR UPDATE) serializes with the read and
// cannot commit a withdrawal while a snapshot references the run.
func getBenchmarkRunForShareQ(ctx context.Context, q rsiQueryer, runKey string) (BenchmarkRun, error) {
	row := q.QueryRowContext(ctx, `SELECT `+benchmarkRunFields+` FROM rsi_benchmark_runs WHERE run_key=$1 FOR SHARE`, runKey)
	run, err := scanBenchmarkRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return BenchmarkRun{}, fmt.Errorf("benchmark run %q not found: %w", runKey, ErrBenchmarkRunNotFound)
	}
	return run, err
}

// shadowCandidateBenchmarkRunKeys extracts valid, deduplicated run_key values
// referenced by raw, sorted for deterministic locking. It mirrors the
// string/object run_key matching used by benchmarkRefsReferencedQ and the
// benchmark immutability trigger.
func shadowCandidateBenchmarkRunKeys(raw json.RawMessage) []string {
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(arr))
	keys := make([]string, 0, len(arr))
	for _, el := range arr {
		el = bytes.TrimSpace(el)
		if len(el) == 0 {
			continue
		}
		var key string
		switch el[0] {
		case '"':
			if json.Unmarshal(el, &key) != nil {
				continue
			}
		case '{':
			var obj struct {
				RunKey string `json:"run_key"`
			}
			if json.Unmarshal(el, &obj) != nil {
				continue
			}
			key = obj.RunKey
		default:
			continue
		}
		key = strings.TrimSpace(key)
		if !ValidBenchmarkRunKey(key) {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// lockShadowCandidateBenchmarkRefsQ locks existing runs referenced by a shadow
// candidate's pending benchmark_refs FOR SHARE in deterministic order. Holding
// these locks until commit serializes the reference save with
// WithdrawBenchmarkRun (which locks the run FOR UPDATE), so a shadow candidate
// cannot save a reference to a run that is withdrawn concurrently.
func lockShadowCandidateBenchmarkRefsQ(ctx context.Context, q rsiQueryer, raw json.RawMessage) error {
	for _, runKey := range shadowCandidateBenchmarkRunKeys(raw) {
		run, err := getBenchmarkRunForShareQ(ctx, q, runKey)
		if errors.Is(err, ErrBenchmarkRunNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if run.WithdrawnAt != nil {
			return fmt.Errorf("%w: run %q is withdrawn and cannot be referenced by a shadow candidate", ErrBenchmarkRunImmutable, runKey)
		}
	}
	return nil
}

func getStrategyCandidateQ(ctx context.Context, q rsiQueryer, id int64) (StrategyCandidate, error) {
	row := q.QueryRowContext(ctx, `SELECT id,title,target,hypothesis,patch,status,benchmark_refs,benchmark_notes,created_by,decided_by,decision_note,created_at,updated_at
FROM rsi_strategy_candidates WHERE id=$1`, id)
	c, err := scanStrategyCandidate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return StrategyCandidate{}, fmt.Errorf("strategy candidate #%d not found: %w", id, ErrStrategyCandidateNotFound)
	}
	return c, err
}

// validateBenchmarkRunInputQ normalizes and validates a run input, including
// candidate identity/digest consistency and artifact containment.
func validateBenchmarkRunInputQ(ctx context.Context, q rsiQueryer, in *BenchmarkRunInput) error {
	in.RunKey = strings.TrimSpace(in.RunKey)
	in.Target = strings.TrimSpace(in.Target)
	in.SubjectKind = strings.ToLower(strings.TrimSpace(in.SubjectKind))
	in.SubjectVersion = strings.TrimSpace(in.SubjectVersion)
	in.SubjectSHA256 = strings.ToLower(strings.TrimSpace(in.SubjectSHA256))
	in.Evaluator = strings.TrimSpace(in.Evaluator)
	in.SuiteKey = strings.TrimSpace(in.SuiteKey)
	in.SuiteVersion = strings.TrimSpace(in.SuiteVersion)
	in.FixtureVersion = strings.TrimSpace(in.FixtureVersion)
	in.BaselineVersion = strings.TrimSpace(in.BaselineVersion)
	in.ResultSummary = strings.TrimSpace(in.ResultSummary)
	in.Verdict = strings.ToLower(strings.TrimSpace(in.Verdict))
	in.Status = strings.ToLower(strings.TrimSpace(in.Status))
	in.ArtifactRef = strings.TrimSpace(in.ArtifactRef)
	in.ArtifactSHA256 = strings.ToLower(strings.TrimSpace(in.ArtifactSHA256))
	in.CreatedBy = strings.TrimSpace(in.CreatedBy)

	if !ValidBenchmarkRunKey(in.RunKey) {
		return fmt.Errorf("run_key must be 3..%d chars matching [A-Za-z0-9][A-Za-z0-9._:-]*", benchmarkRunKeyMax)
	}
	if in.Target == "" || utf8.RuneCountInString(in.Target) > candidateTargetMax {
		return fmt.Errorf("target must be 1..%d characters", candidateTargetMax)
	}
	switch in.SubjectKind {
	case BenchmarkSubjectCandidate, BenchmarkSubjectBaseline, BenchmarkSubjectOther:
	default:
		return fmt.Errorf("subject_kind must be candidate, baseline or other")
	}
	if in.Status == "" {
		in.Status = BenchmarkStatusCompleted
	}
	switch in.Status {
	case BenchmarkStatusCompleted, BenchmarkStatusFailed, BenchmarkStatusIncomplete:
	default:
		return fmt.Errorf("status must be completed, failed or incomplete")
	}
	switch in.Verdict {
	case "", BenchmarkVerdictImproved, BenchmarkVerdictRegressed, BenchmarkVerdictInconclusive, BenchmarkVerdictEquivalent, BenchmarkVerdictBlocked:
	default:
		return fmt.Errorf("verdict must be improved, regressed, inconclusive, equivalent or blocked")
	}
	if in.Status == BenchmarkStatusCompleted && in.Verdict == "" {
		return fmt.Errorf("completed benchmark runs require a verdict")
	}
	if in.Status != BenchmarkStatusCompleted && in.Verdict != "" && in.Verdict != BenchmarkVerdictBlocked {
		return fmt.Errorf("non-completed runs may only use verdict blocked or empty")
	}
	if in.SubjectVersion == "" || utf8.RuneCountInString(in.SubjectVersion) > candidateTitleMax {
		return fmt.Errorf("subject_version must be 1..%d characters", candidateTitleMax)
	}
	if !validSHA256Hex(in.SubjectSHA256) {
		return fmt.Errorf("subject_sha256 must be a 64-character lowercase hex digest")
	}
	if in.Evaluator == "" || utf8.RuneCountInString(in.Evaluator) > 120 {
		return fmt.Errorf("evaluator must be 1..120 characters")
	}
	if in.SuiteKey == "" || utf8.RuneCountInString(in.SuiteKey) > benchmarkRunKeyMax {
		return fmt.Errorf("suite_key must be 1..%d characters", benchmarkRunKeyMax)
	}
	if in.SuiteVersion == "" || utf8.RuneCountInString(in.SuiteVersion) > 80 {
		return fmt.Errorf("suite_version must be 1..80 characters")
	}
	if in.FixtureVersion == "" || utf8.RuneCountInString(in.FixtureVersion) > benchmarkRunKeyMax {
		return fmt.Errorf("fixture_version must be 1..%d characters", benchmarkRunKeyMax)
	}
	if utf8.RuneCountInString(in.BaselineVersion) > candidateTitleMax {
		return fmt.Errorf("baseline_version must be at most %d characters", candidateTitleMax)
	}
	if in.ResultSummary == "" || utf8.RuneCountInString(in.ResultSummary) > benchmarkSummaryMax {
		return fmt.Errorf("result_summary must be 1..%d characters", benchmarkSummaryMax)
	}
	if in.CreatedBy == "" || utf8.RuneCountInString(in.CreatedBy) > candidateActorMax {
		return fmt.Errorf("created_by must be 1..%d characters", candidateActorMax)
	}

	metrics := bytes.TrimSpace(in.Metrics)
	if len(metrics) == 0 {
		metrics = []byte(`{}`)
	}
	if len(metrics) > benchmarkMetricsMax {
		return fmt.Errorf("metrics exceeds %d bytes", benchmarkMetricsMax)
	}
	if metrics[0] != '{' || !json.Valid(metrics) {
		return fmt.Errorf("metrics must be a valid JSON object")
	}
	var metricObj map[string]json.RawMessage
	if err := json.Unmarshal(metrics, &metricObj); err != nil {
		return fmt.Errorf("metrics must be a valid JSON object")
	}
	if in.Status == BenchmarkStatusCompleted && len(metricObj) == 0 {
		return fmt.Errorf("completed benchmark runs require non-empty metrics")
	}
	if in.Status == BenchmarkStatusCompleted {
		normalized, verr := bench.ValidateBenchmarkMetrics(in.Verdict, metrics, nil)
		if verr != nil {
			return fmt.Errorf("metrics: %v", verr)
		}
		rawNormalized, merr := json.Marshal(normalized)
		if merr != nil {
			return fmt.Errorf("metrics could not be normalized: %v", merr)
		}
		in.Metrics = json.RawMessage(rawNormalized)
	} else {
		in.Metrics = json.RawMessage(metrics)
	}

	if !validSHA256Hex(in.ArtifactSHA256) {
		return fmt.Errorf("artifact_sha256 must be a 64-character lowercase hex digest")
	}
	resolvedArtifact, err := ValidateRSIArtifactRef(in.ArtifactRef, nil)
	if err != nil {
		return err
	}
	actualArtifactDigest, err := benchmarkArtifactContentSHA256(resolvedArtifact)
	if err != nil {
		return fmt.Errorf("artifact content: %v", err)
	}
	if actualArtifactDigest != in.ArtifactSHA256 {
		return fmt.Errorf("artifact_sha256 does not match the artifact content digest")
	}
	if in.StartedAt != nil && in.CompletedAt != nil && in.CompletedAt.Before(*in.StartedAt) {
		return fmt.Errorf("completed_at must not be before started_at")
	}

	switch in.SubjectKind {
	case BenchmarkSubjectCandidate:
		if in.CandidateID == nil || *in.CandidateID <= 0 {
			return fmt.Errorf("candidate_id is required for subject_kind candidate")
		}
		c, err := getStrategyCandidateQ(ctx, q, *in.CandidateID)
		if err != nil {
			if errors.Is(err, ErrStrategyCandidateNotFound) {
				return fmt.Errorf("candidate_id %d not found", *in.CandidateID)
			}
			return err
		}
		if c.Target != in.Target {
			return fmt.Errorf("target %q does not match candidate target %q", in.Target, c.Target)
		}
		want, err := StrategyArtifactDigest(c.Patch)
		if err != nil {
			return fmt.Errorf("candidate artifact digest: %v", err)
		}
		if in.SubjectSHA256 != want {
			return fmt.Errorf("subject_sha256 does not match candidate artifact digest")
		}
	default:
		if in.CandidateID != nil {
			return fmt.Errorf("candidate_id must be omitted for subject_kind %s", in.SubjectKind)
		}
	}
	return nil
}

// RecordBenchmarkRun validates and records one immutable benchmark run and its
// audit row in a single transaction.
func (d *DB) RecordBenchmarkRun(ctx context.Context, in BenchmarkRunInput) (BenchmarkRun, error) {
	if d == nil {
		return BenchmarkRun{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return BenchmarkRun{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := validateBenchmarkRunInputQ(ctx, tx, &in); err != nil {
		return BenchmarkRun{}, fmt.Errorf("%w: %v", ErrInvalidBenchmarkRun, err)
	}
	var candArg any
	if in.CandidateID != nil {
		candArg = *in.CandidateID
	}
	var startedArg, completedArg any
	if in.StartedAt != nil {
		startedArg = in.StartedAt.UTC()
	}
	if in.CompletedAt != nil {
		completedArg = in.CompletedAt.UTC()
	}
	var id int64
	err = tx.QueryRowContext(ctx, `
INSERT INTO rsi_benchmark_runs(
    run_key, target, subject_kind, candidate_id, subject_version, subject_sha256,
    evaluator, suite_key, suite_version, fixture_version, baseline_version,
    metrics, result_summary, verdict, status, artifact_ref, artifact_sha256,
    started_at, completed_at, created_by)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
ON CONFLICT (run_key) DO NOTHING
RETURNING id`,
		in.RunKey, in.Target, in.SubjectKind, candArg, in.SubjectVersion, in.SubjectSHA256,
		in.Evaluator, in.SuiteKey, in.SuiteVersion, in.FixtureVersion, in.BaselineVersion,
		string(in.Metrics), in.ResultSummary, in.Verdict, in.Status, in.ArtifactRef, in.ArtifactSHA256,
		startedArg, completedArg, in.CreatedBy).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return BenchmarkRun{}, fmt.Errorf("%w: run_key %q already exists", ErrBenchmarkRunExists, in.RunKey)
	}
	if err != nil {
		return BenchmarkRun{}, err
	}
	after := map[string]any{
		"run_key": in.RunKey, "target": in.Target, "subject_kind": in.SubjectKind,
		"subject_version": in.SubjectVersion, "subject_sha256": in.SubjectSHA256,
		"evaluator": in.Evaluator, "suite_key": in.SuiteKey, "suite_version": in.SuiteVersion,
		"fixture_version": in.FixtureVersion, "status": in.Status, "verdict": in.Verdict,
		"artifact_sha256": in.ArtifactSHA256,
	}
	if in.CandidateID != nil {
		after["candidate_id"] = *in.CandidateID
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: in.CreatedBy, Action: "benchmark.record", ObjectKind: "benchmark_run", ObjectID: in.RunKey, After: after,
	}); err != nil {
		return BenchmarkRun{}, err
	}
	run, err := getBenchmarkRunQ(ctx, tx, in.RunKey)
	if err != nil {
		return BenchmarkRun{}, err
	}
	if err := tx.Commit(); err != nil {
		return BenchmarkRun{}, err
	}
	return run, nil
}

// GetBenchmarkRun returns one benchmark run by run_key.
func (d *DB) GetBenchmarkRun(ctx context.Context, runKey string) (BenchmarkRun, error) {
	if d == nil {
		return BenchmarkRun{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return getBenchmarkRunQ(ctx, d, strings.TrimSpace(runKey))
}

// ListBenchmarkRuns returns runs newest first with optional filters and
// before-id pagination.
func (d *DB) ListBenchmarkRuns(ctx context.Context, filter BenchmarkRunFilter, limit int, beforeID int64) ([]BenchmarkRun, bool, error) {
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
	if filter.CandidateID != nil {
		add("candidate_id=$%d", *filter.CandidateID)
	}
	if v := strings.TrimSpace(filter.Target); v != "" {
		add("target=$%d", v)
	}
	if v := strings.TrimSpace(filter.SuiteKey); v != "" {
		add("suite_key=$%d", v)
	}
	if beforeID > 0 {
		add("id < $%d", beforeID)
	}
	args = append(args, limit+1)
	query := fmt.Sprintf(`SELECT `+benchmarkRunFields+` FROM rsi_benchmark_runs WHERE %s ORDER BY created_at DESC, id DESC LIMIT $%d`,
		strings.Join(where, " AND "), len(args))
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []BenchmarkRun{}
	for rows.Next() {
		run, err := scanBenchmarkRun(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, run)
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

// benchmarkRefsReferencedQ reports whether runKey is referenced by any
// shadow/promoted/rolled-back candidate's benchmark_refs or a frozen snapshot.
func benchmarkRefsReferencedQ(ctx context.Context, q rsiQueryer, runKey string) (bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT benchmark_refs FROM rsi_strategy_candidates WHERE status IN ('shadow','promoted','rolled_back')`)
	if err != nil {
		return false, err
	}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return false, err
		}
		if benchmarkRefsContainRunKey(raw, runKey) {
			rows.Close()
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	rows.Close()
	var snapRef int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM rsi_candidate_evidence_snapshots s, jsonb_array_elements(s.resolved_refs) el WHERE el->>'run_key'=$1`, runKey).Scan(&snapRef); err != nil {
		return false, err
	}
	return snapRef > 0, nil
}

func benchmarkRefsContainRunKey(raw []byte, runKey string) bool {
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return false
	}
	for _, el := range arr {
		el = bytes.TrimSpace(el)
		if len(el) == 0 {
			continue
		}
		if el[0] == '"' {
			var s string
			if json.Unmarshal(el, &s) == nil && strings.TrimSpace(s) == runKey {
				return true
			}
			continue
		}
		if el[0] == '{' {
			var obj struct {
				RunKey string `json:"run_key"`
			}
			if json.Unmarshal(el, &obj) == nil && strings.TrimSpace(obj.RunKey) == runKey {
				return true
			}
		}
	}
	return false
}

// WithdrawBenchmarkRun soft-withdraws an unreferenced run (content stays
// immutable and auditable). Withdrawal is refused while shadow/promoted/
// rolled-back candidates or frozen evidence snapshots reference the run.
func (d *DB) WithdrawBenchmarkRun(ctx context.Context, runKey, actor, reason string) (BenchmarkRun, error) {
	if d == nil {
		return BenchmarkRun{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runKey = strings.TrimSpace(runKey)
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)
	if !ValidBenchmarkRunKey(runKey) {
		return BenchmarkRun{}, fmt.Errorf("%w: invalid run_key", ErrInvalidBenchmarkRun)
	}
	if actor == "" || utf8.RuneCountInString(actor) > candidateActorMax {
		return BenchmarkRun{}, fmt.Errorf("%w: actor must be 1..%d characters", ErrInvalidBenchmarkRun, candidateActorMax)
	}
	if reason == "" || utf8.RuneCountInString(reason) > benchmarkWithdrawMax {
		return BenchmarkRun{}, fmt.Errorf("%w: withdraw reason must be 1..%d characters", ErrInvalidBenchmarkRun, benchmarkWithdrawMax)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return BenchmarkRun{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	run, err := getBenchmarkRunQ(ctx, tx, runKey)
	if err != nil {
		return BenchmarkRun{}, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT id FROM rsi_benchmark_runs WHERE run_key=$1 FOR UPDATE`, runKey).Scan(&run.ID); err != nil {
		return BenchmarkRun{}, err
	}
	if run.WithdrawnAt != nil {
		return BenchmarkRun{}, fmt.Errorf("%w: run %q is already withdrawn", ErrBenchmarkRunImmutable, runKey)
	}
	referenced, err := benchmarkRefsReferencedQ(ctx, tx, runKey)
	if err != nil {
		return BenchmarkRun{}, err
	}
	if referenced {
		return BenchmarkRun{}, fmt.Errorf("%w: run %q is referenced by shadow/promoted/rolled-back evidence", ErrBenchmarkRunReferenced, runKey)
	}
	var withdrawnAt time.Time
	err = tx.QueryRowContext(ctx, `
UPDATE rsi_benchmark_runs SET withdrawn_at=now(), withdrawn_by=$2, withdraw_reason=$3
WHERE run_key=$1 AND withdrawn_at IS NULL
RETURNING withdrawn_at`, runKey, actor, reason).Scan(&withdrawnAt)
	if err != nil {
		if strings.Contains(err.Error(), "referenced") {
			return BenchmarkRun{}, fmt.Errorf("%w: %v", ErrBenchmarkRunReferenced, err)
		}
		if errors.Is(err, sql.ErrNoRows) {
			return BenchmarkRun{}, fmt.Errorf("%w: run %q was withdrawn concurrently", ErrBenchmarkRunImmutable, runKey)
		}
		return BenchmarkRun{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "benchmark.withdraw", ObjectKind: "benchmark_run", ObjectID: runKey, Reason: reason,
		Before: map[string]any{"withdrawn": false},
		After:  map[string]any{"withdrawn": true, "withdrawn_by": actor, "reason_len": utf8.RuneCountInString(reason)},
	}); err != nil {
		return BenchmarkRun{}, err
	}
	updated, err := getBenchmarkRunQ(ctx, tx, runKey)
	if err != nil {
		return BenchmarkRun{}, err
	}
	if err := tx.Commit(); err != nil {
		return BenchmarkRun{}, err
	}
	return updated, nil
}

// --- Reference resolution/verification ---

type benchmarkRefSpec struct {
	raw            json.RawMessage
	runKey         string
	expectedDigest string
	legacy         bool
	parseErr       string
}

type candidateSuiteExpectations struct {
	suiteKey       string
	suiteVersion   string
	fixtureVersion string
	evaluator      string
}

func parseBenchmarkRefSpecs(raw json.RawMessage) ([]benchmarkRefSpec, []BenchmarkRefStatus, []string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("[]")) {
		return nil, []BenchmarkRefStatus{}, []string{"benchmark evidence required: no benchmark references recorded"}
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		ref := BenchmarkRefStatus{Raw: append(json.RawMessage(nil), trimmed...), Status: "unverified", Reason: "benchmark_refs must be a JSON array"}
		return nil, []BenchmarkRefStatus{ref}, []string{"benchmark_refs must be a JSON array"}
	}
	if len(arr) == 0 {
		return nil, []BenchmarkRefStatus{}, []string{"benchmark evidence required: no benchmark references recorded"}
	}
	if len(arr) > benchmarkRefsMax {
		ref := BenchmarkRefStatus{Raw: append(json.RawMessage(nil), trimmed...), Status: "unverified", Reason: fmt.Sprintf("too many benchmark references (max %d)", benchmarkRefsMax)}
		return nil, []BenchmarkRefStatus{ref}, []string{fmt.Sprintf("too many benchmark references (max %d)", benchmarkRefsMax)}
	}
	specs := make([]benchmarkRefSpec, 0, len(arr))
	var statuses []BenchmarkRefStatus
	var errs []string
	for _, el := range arr {
		el = bytes.TrimSpace(el)
		spec := benchmarkRefSpec{raw: append(json.RawMessage(nil), el...)}
		label := compactRefLabel(el)
		switch {
		case len(el) == 0:
			spec.parseErr = "empty benchmark reference"
		case el[0] == '"':
			var s string
			if err := json.Unmarshal(el, &s); err != nil {
				spec.parseErr = "invalid benchmark reference string"
			} else {
				spec.runKey = strings.TrimSpace(s)
				if spec.runKey == "" {
					spec.parseErr = "empty benchmark reference"
				} else if !ValidBenchmarkRunKey(spec.runKey) {
					spec.parseErr = "invalid run_key format"
				}
			}
		case el[0] == '{':
			var obj struct {
				RunKey         string `json:"run_key"`
				ExpectedDigest string `json:"expected_digest"`
			}
			if err := json.Unmarshal(el, &obj); err != nil {
				spec.parseErr = "invalid benchmark reference object"
			} else {
				spec.runKey = strings.TrimSpace(obj.RunKey)
				spec.expectedDigest = strings.ToLower(strings.TrimSpace(obj.ExpectedDigest))
				if spec.runKey == "" {
					spec.legacy = true
				} else if !ValidBenchmarkRunKey(spec.runKey) {
					spec.parseErr = "invalid run_key format"
				} else if spec.expectedDigest != "" && !validSHA256Hex(spec.expectedDigest) {
					spec.parseErr = "expected_digest must be a 64-character hex digest"
				}
			}
		default:
			spec.parseErr = "benchmark reference must be a run_key string or object with run_key"
		}
		if spec.parseErr != "" || spec.legacy {
			status := "unverified"
			reason := spec.parseErr
			if spec.legacy {
				status = "legacy_unverified"
				reason = "legacy reference has no run_key; legacy reference must be replaced"
			}
			statuses = append(statuses, BenchmarkRefStatus{Raw: spec.raw, Status: status, RunKey: spec.runKey, Reason: reason})
			errs = append(errs, fmt.Sprintf("ref %s: %s", label, reason))
			specs = append(specs, spec)
			continue
		}
		specs = append(specs, spec)
	}
	return specs, statuses, errs
}

func compactRefLabel(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if len(s) > 96 {
		s = s[:96] + "…"
	}
	return s
}

func candidatePatchExpectations(patch json.RawMessage) candidateSuiteExpectations {
	var out candidateSuiteExpectations
	var m map[string]any
	if json.Unmarshal(patch, &m) != nil {
		return out
	}
	get := func(k string) string {
		if v, ok := m[k].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	out.suiteKey = get("suite_key")
	out.suiteVersion = get("suite_version")
	out.fixtureVersion = get("fixture_version")
	out.evaluator = get("evaluator")
	return out
}

func verifyCandidateBenchmarkRefsQ(ctx context.Context, q rsiQueryer, c StrategyCandidate, resolvedAt time.Time, lockRuns bool) (BenchmarkVerification, error) {
	verif := BenchmarkVerification{
		Evidence: BenchmarkEvidence{Refs: []BenchmarkRefStatus{}},
		Resolved: []ResolvedBenchmarkRef{},
	}
	specs, earlyStatuses, earlyErrs := parseBenchmarkRefSpecs(c.BenchmarkRefs)
	if len(earlyErrs) > 0 {
		verif.Evidence.Refs = append(verif.Evidence.Refs, earlyStatuses...)
		verif.Errors = append(verif.Errors, earlyErrs...)
		verif.Evidence.Errors = append(verif.Evidence.Errors, earlyErrs...)
		return verif, nil
	}
	candDigest, derr := StrategyArtifactDigest(c.Patch)
	expect := candidatePatchExpectations(c.Patch)

	for _, spec := range specs {
		label := spec.runKey
		if label == "" {
			label = compactRefLabel(spec.raw)
		}
		fail := func(status, reason string) {
			verif.Evidence.Refs = append(verif.Evidence.Refs, BenchmarkRefStatus{
				Raw: spec.raw, Status: status, RunKey: spec.runKey, Reason: reason,
			})
			msg := fmt.Sprintf("ref %s: %s", label, reason)
			verif.Errors = append(verif.Errors, msg)
			verif.Evidence.Errors = append(verif.Evidence.Errors, msg)
		}
		var run BenchmarkRun
		var err error
		if lockRuns {
			run, err = getBenchmarkRunForShareQ(ctx, q, spec.runKey)
		} else {
			run, err = getBenchmarkRunQ(ctx, q, spec.runKey)
		}
		if err != nil {
			if errors.Is(err, ErrBenchmarkRunNotFound) {
				fail("not_found", "benchmark run not found")
				continue
			}
			return verif, err
		}
		if run.WithdrawnAt != nil {
			fail("withdrawn", "benchmark run is withdrawn")
			continue
		}
		if run.Status != BenchmarkStatusCompleted {
			fail("incomplete", fmt.Sprintf("benchmark run status is %s, not completed", run.Status))
			continue
		}
		if derr != nil {
			fail("mismatch", fmt.Sprintf("mismatch: candidate artifact digest unavailable: %v", derr))
			continue
		}
		if run.SubjectKind != BenchmarkSubjectCandidate || run.CandidateID == nil || *run.CandidateID != c.ID {
			fail("mismatch", "mismatch: benchmark run subject is not this candidate")
			continue
		}
		if run.Target != c.Target {
			fail("mismatch", fmt.Sprintf("mismatch: benchmark run target %q does not match candidate target %q", run.Target, c.Target))
			continue
		}
		if run.SubjectSHA256 != candDigest {
			fail("mismatch", "mismatch: benchmark run subject_sha256 does not match candidate artifact digest")
			continue
		}
		if spec.expectedDigest != "" && spec.expectedDigest != run.SubjectSHA256 && spec.expectedDigest != run.ArtifactSHA256 {
			fail("mismatch", "mismatch: benchmark run digest does not match expected_digest")
			continue
		}
		if expect.suiteKey != "" && run.SuiteKey != expect.suiteKey {
			fail("mismatch", fmt.Sprintf("mismatch: benchmark suite_key %q does not match candidate expectation %q", run.SuiteKey, expect.suiteKey))
			continue
		}
		if expect.suiteVersion != "" && run.SuiteVersion != expect.suiteVersion {
			fail("mismatch", fmt.Sprintf("mismatch: benchmark suite_version %q does not match candidate expectation %q", run.SuiteVersion, expect.suiteVersion))
			continue
		}
		if expect.fixtureVersion != "" && run.FixtureVersion != expect.fixtureVersion {
			fail("mismatch", fmt.Sprintf("mismatch: benchmark fixture_version %q does not match candidate expectation %q", run.FixtureVersion, expect.fixtureVersion))
			continue
		}
		if expect.evaluator != "" && run.Evaluator != expect.evaluator {
			fail("mismatch", fmt.Sprintf("mismatch: benchmark evaluator %q does not match candidate expectation %q", run.Evaluator, expect.evaluator))
			continue
		}
		// R-09: verified benchmark evidence must come from a registered
		// candidate-bound evaluator and carry metrics whose verdict and counts
		// validate against the shared canonical contract. Identity strings and
		// hashes alone are not metric truth.
		if _, verr := bench.ValidateBenchmarkMetrics(run.Verdict, run.Metrics, nil); verr != nil {
			fail("invalid_metrics", fmt.Sprintf("metrics failed validation: %v", verr))
			continue
		}
		if !ShadowEvaluationRegisteredEvidence(ShadowEvaluation{Evaluator: run.Evaluator}) {
			evaluator := strings.TrimSpace(run.Evaluator)
			if evaluator == "" {
				evaluator = "(missing evaluator)"
			}
			fail("unregistered_evaluator", fmt.Sprintf("evaluator %q is not registered candidate-bound strategy evidence", evaluator))
			continue
		}
		metricsDigest, err := CanonicalJSONDigest(run.Metrics)
		if err != nil {
			fail("mismatch", "mismatch: benchmark run metrics are not canonical JSON")
			continue
		}
		verif.Evidence.Refs = append(verif.Evidence.Refs, BenchmarkRefStatus{
			Raw: spec.raw, Status: "verified", RunKey: run.RunKey, RunID: run.ID,
		})
		verif.Resolved = append(verif.Resolved, ResolvedBenchmarkRef{
			Ref: spec.raw, RunID: run.ID, RunKey: run.RunKey, SubjectKind: run.SubjectKind,
			SubjectVersion: run.SubjectVersion, SubjectSHA256: run.SubjectSHA256, Evaluator: run.Evaluator,
			SuiteKey: run.SuiteKey, SuiteVersion: run.SuiteVersion, FixtureVersion: run.FixtureVersion,
			BaselineVersion: run.BaselineVersion, Verdict: run.Verdict, MetricsDigest: metricsDigest,
			ArtifactSHA256: run.ArtifactSHA256, ResolvedAt: resolvedAt,
		})
	}
	verif.Evidence.Verified = len(verif.Errors) == 0 && len(verif.Evidence.Refs) > 0 && len(verif.Resolved) == len(verif.Evidence.Refs)
	if verif.Evidence.Verified {
		raw, err := json.Marshal(verif.Resolved)
		if err != nil {
			return verif, fmt.Errorf("marshal resolved benchmark evidence: %w", err)
		}
		digest, err := CanonicalJSONDigest(raw)
		if err != nil {
			return verif, fmt.Errorf("digest resolved benchmark evidence: %w", err)
		}
		verif.RefsDigest = digest
	}
	return verif, nil
}

// VerifyCandidateBenchmarkRefs resolves and verifies a candidate's benchmark
// references against the registry. Validation failures are reported in the
// returned verification (with Verified=false and itemized errors), not as an
// error; only database failures return an error.
func (d *DB) VerifyCandidateBenchmarkRefs(ctx context.Context, c StrategyCandidate) (BenchmarkVerification, error) {
	if d == nil {
		return BenchmarkVerification{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return verifyCandidateBenchmarkRefsQ(ctx, d, c, time.Now().UTC(), false)
}

// candidateBenchmarkEvidenceQ derives the additive BenchmarkEvidence block for
// candidate reads.
func candidateBenchmarkEvidenceQ(ctx context.Context, q rsiQueryer, c StrategyCandidate) (*BenchmarkEvidence, error) {
	verif, err := verifyCandidateBenchmarkRefsQ(ctx, q, c, time.Now().UTC(), false)
	if err != nil {
		return nil, err
	}
	ev := verif.Evidence
	if ev.Refs == nil {
		ev.Refs = []BenchmarkRefStatus{}
	}
	return &ev, nil
}

// GetStrategyCandidate returns one candidate with derived benchmark evidence.
func (d *DB) GetStrategyCandidate(ctx context.Context, id int64) (StrategyCandidate, error) {
	if d == nil {
		return StrategyCandidate{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c, err := getStrategyCandidateQ(ctx, d, id)
	if err != nil {
		return StrategyCandidate{}, err
	}
	ev, err := candidateBenchmarkEvidenceQ(ctx, d, c)
	if err != nil {
		return StrategyCandidate{}, err
	}
	c.BenchmarkEvidence = ev
	return c, nil
}

// ListCandidateEvidenceSnapshots returns frozen evidence snapshots for a
// candidate newest first.
func (d *DB) ListCandidateEvidenceSnapshots(ctx context.Context, candidateID int64) ([]CandidateEvidenceSnapshot, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, candidate_id, transition, resolved_refs, refs_digest, verified_by, verified_at, created_at
FROM rsi_candidate_evidence_snapshots WHERE candidate_id=$1 ORDER BY id DESC`, candidateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CandidateEvidenceSnapshot{}
	for rows.Next() {
		var s CandidateEvidenceSnapshot
		var refs []byte
		if err := rows.Scan(&s.ID, &s.CandidateID, &s.Transition, &refs, &s.RefsDigest, &s.VerifiedBy, &s.VerifiedAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		s.ResolvedRefs = json.RawMessage(refs)
		out = append(out, s)
	}
	return out, rows.Err()
}

// transitionResult is used by TransitionStrategyCandidateWithResult; declared in
// rsi_evolution.go where the transition method lives.

// ParseBenchmarkRunID parses a positive int64 from a string argument.
func ParseBenchmarkRunID(raw string) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid id")
	}
	return v, nil
}
