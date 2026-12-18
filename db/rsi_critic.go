package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Continuous critic (US6): evidence-grounded adversarial review of a finding.
// Modes: off (no review), shadow (record verdict, no finding mutation; default),
// on (apply upheld/downgrade/overturn transitions + audit). Provider failure
// persists a fail-closed blocked review with no finding mutation. Reviews are
// idempotent per (finding_id, trigger, evidence_version) for non-blocked
// verdicts.

const (
	CriticTriggerCounterevidence    = "counterevidence"
	CriticTriggerContradiction      = "contradiction"
	CriticTriggerRetestDowngrade    = "retest_downgrade"
	CriticTriggerPostAcceptEvidence = "post_accept_evidence"
	CriticTriggerOperator           = "operator"
	CriticTriggerPeriodic           = "periodic"
)

// CriticPeriodicInterval is the periodic re-review cadence for deliverable
// findings with no review at their current evidence version (T099).
const CriticPeriodicInterval = 7 * 24 * time.Hour

const (
	CriticVerdictUpheld    = "upheld"
	CriticVerdictDowngrade = "downgrade"
	CriticVerdictOverturn  = "overturn"
	CriticVerdictBlocked   = "blocked"
)

var (
	ErrCriticInvalid     = errors.New("invalid critic review input")
	ErrCriticStaleReview = errors.New("critic review does not match the current finding packet")
)

func validCriticTrigger(t string) bool {
	switch t {
	case CriticTriggerCounterevidence, CriticTriggerContradiction, CriticTriggerRetestDowngrade,
		CriticTriggerPostAcceptEvidence, CriticTriggerOperator, CriticTriggerPeriodic:
		return true
	}
	return false
}

func validCriticVerdict(v string) bool {
	switch v {
	case CriticVerdictUpheld, CriticVerdictDowngrade, CriticVerdictOverturn, CriticVerdictBlocked:
		return true
	}
	return false
}

// CriticReview is one persisted review row.
type CriticReview struct {
	ID              int64           `json:"id"`
	FindingID       int64           `json:"finding_id"`
	TaskID          int64           `json:"task_id,omitempty"`
	Trigger         string          `json:"trigger"`
	EvidenceVersion int64           `json:"evidence_version"`
	Verdict         string          `json:"verdict"`
	PreviousStatus  string          `json:"previous_status"`
	NewStatus       string          `json:"new_status"`
	Evidence        json.RawMessage `json:"evidence"`
	Reason          string          `json:"reason"`
	Actor           string          `json:"actor"`
	Mode            string          `json:"mode"`
	CreatedAt       time.Time       `json:"created_at"`
}

// CriticReviewInput is the validated input for one review.
type CriticReviewInput struct {
	FindingID       int64
	Trigger         string
	EvidenceVersion int64
	Verdict         string
	PreviousStatus  string
	NewStatus       string
	Evidence        map[string]any
	Reason          string
	Actor           string
	Mode            string
}

const criticReviewCols = `id,finding_id,COALESCE(task_id,0),trigger,evidence_version,verdict,previous_status,new_status,evidence,reason,actor,mode,created_at`

func scanCriticReview(sc interface{ Scan(...any) error }) (CriticReview, error) {
	var r CriticReview
	var ev []byte
	err := sc.Scan(&r.ID, &r.FindingID, &r.TaskID, &r.Trigger, &r.EvidenceVersion, &r.Verdict, &r.PreviousStatus, &r.NewStatus, &ev, &r.Reason, &r.Actor, &r.Mode, &r.CreatedAt)
	if err != nil {
		return r, err
	}
	r.Evidence = json.RawMessage(ev)
	return r, nil
}

// criticReviewPrepared is one validated review input together with the JSON
// evidence payload persisted on the review row.
type criticReviewPrepared struct {
	in        CriticReviewInput
	evJSON    []byte
	requestFP string
}

func prepareCriticReview(in CriticReviewInput) (criticReviewPrepared, error) {
	if in.FindingID <= 0 {
		return criticReviewPrepared{}, fmt.Errorf("%w: finding_id must be positive", ErrCriticInvalid)
	}
	in.Trigger = strings.TrimSpace(in.Trigger)
	if !validCriticTrigger(in.Trigger) {
		return criticReviewPrepared{}, fmt.Errorf("%w: unknown trigger %q", ErrCriticInvalid, in.Trigger)
	}
	in.Verdict = strings.ToLower(strings.TrimSpace(in.Verdict))
	if !validCriticVerdict(in.Verdict) {
		return criticReviewPrepared{}, fmt.Errorf("%w: verdict must be upheld, downgrade, overturn or blocked", ErrCriticInvalid)
	}
	if in.EvidenceVersion < 0 {
		return criticReviewPrepared{}, fmt.Errorf("%w: evidence_version must be >= 0", ErrCriticInvalid)
	}
	if len(in.Reason) > 2000 {
		in.Reason = in.Reason[:2000]
	}
	in.Actor = defaultActor(in.Actor)
	in.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
	if in.Mode != "off" && in.Mode != "shadow" && in.Mode != "on" {
		in.Mode = "shadow"
	}
	ev := in.Evidence
	if ev == nil {
		ev = map[string]any{}
	}
	in.Evidence = ev
	// F2: operator challenge replay idempotency is keyed by a request fingerprint
	// including mode and verdict, so identical retries do not re-apply
	// severity/status transitions while a previously blocked/shadow attempt does
	// not cache over a later eligible on-mode attempt with a real verdict.
	requestFP := ""
	if in.Trigger == CriticTriggerOperator {
		reasonText, _ := ev["reason"].(string)
		evidenceText, _ := ev["evidence_text"].(string)
		sum := sha256.Sum256([]byte(fmt.Sprintf("op|%d|%d|%s|%s|%s|%s", in.FindingID, in.EvidenceVersion, in.Mode, in.Verdict, reasonText, evidenceText)))
		requestFP = hex.EncodeToString(sum[:16])
		ev["request_fingerprint"] = requestFP
	}
	evJSON, _ := json.Marshal(ev)
	if len(evJSON) > 64<<10 {
		return criticReviewPrepared{}, fmt.Errorf("%w: evidence payload too large", ErrCriticInvalid)
	}
	return criticReviewPrepared{in: in, evJSON: evJSON, requestFP: requestFP}, nil
}

// recordOperatorCriticReviewTx performs fingerprint lookup + insert for an
// operator challenge. The caller holds the finding row FOR UPDATE in tx, which
// serializes concurrent identical operator challenges; only the first caller
// gets created=true so the handler applies one transition.
func recordOperatorCriticReviewTx(ctx context.Context, tx *sql.Tx, p criticReviewPrepared, taskID int64) (CriticReview, bool, error) {
	var taskArg any
	if taskID > 0 {
		taskArg = taskID
	}
	existing, gerr := scanCriticReview(tx.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE finding_id=$1 AND trigger='operator' AND evidence->>'request_fingerprint'=$2 ORDER BY id DESC LIMIT 1`, p.in.FindingID, p.requestFP))
	if gerr == nil {
		return existing, false, nil
	}
	if !errors.Is(gerr, sql.ErrNoRows) {
		return CriticReview{}, false, gerr
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO finding_critic_reviews(finding_id,task_id,trigger,evidence_version,verdict,previous_status,new_status,evidence,reason,actor,mode)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11) RETURNING id`, p.in.FindingID, taskArg, p.in.Trigger, p.in.EvidenceVersion, p.in.Verdict, p.in.PreviousStatus, p.in.NewStatus, string(p.evJSON), p.in.Reason, p.in.Actor, p.in.Mode).Scan(&id); err != nil {
		return CriticReview{}, false, err
	}
	r, err := scanCriticReview(tx.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE id=$1`, id))
	return r, true, err
}

// criticEvidenceMap decodes a persisted review's evidence JSON.
func criticEvidenceMap(raw json.RawMessage) map[string]any {
	var m map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func criticEvidenceTime(v any) time.Time {
	switch t := v.(type) {
	case time.Time:
		return t
	case string:
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if parsed, err := time.Parse(layout, t); err == nil {
				return parsed
			}
		}
	}
	return time.Time{}
}

func criticEvidenceInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i
		}
	case string:
		if i, err := strconv.ParseInt(n, 10, 64); err == nil {
			return i
		}
	}
	return 0
}

// criticEvidenceSupersedes reports whether the durable evidence carried by a
// new candidate is strictly newer than the evidence an existing non-blocked
// review settled. Counterevidence is ordered by its findings_events id (the
// durable sequence); contradiction and legacy rows fall back to the recorded
// evidence timestamp against the review's creation time.
func criticEvidenceSupersedes(inEvidence map[string]any, existing CriticReview) bool {
	if len(inEvidence) == 0 {
		return false
	}
	inID := criticEvidenceInt64(inEvidence["counterevidence_event_id"])
	inAt := criticEvidenceTime(inEvidence["evidence_at"])
	if inID <= 0 && inAt.IsZero() {
		return false
	}
	ex := criticEvidenceMap(existing.Evidence)
	exID := criticEvidenceInt64(ex["counterevidence_event_id"])
	if inID > 0 && exID > 0 {
		return inID > exID
	}
	exAt := criticEvidenceTime(ex["evidence_at"])
	if exAt.IsZero() {
		exAt = existing.CreatedAt
	}
	if !inAt.IsZero() {
		return inAt.After(exAt)
	}
	return false
}

// recordAutoCriticReviewQ is the automatic-trigger persistence path shared by
// RecordCriticReview and the transactional review+transition helper. It
// returns created=true only when a new verdict was actually persisted; when a
// newer durable trigger evidence supersedes an existing review for the same
// (finding, trigger, evidence_version, mode) key, the row is updated in place
// so the new evidence is reviewed instead of replaying the stale verdict.
func recordAutoCriticReviewQ(ctx context.Context, q rsiQueryer, in CriticReviewInput, evJSON []byte) (CriticReview, bool, error) {
	var taskArg any
	var taskID int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(task_id,0) FROM findings WHERE id=$1`, in.FindingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return CriticReview{}, false, sql.ErrNoRows
		}
		return CriticReview{}, false, err
	}
	if taskID > 0 {
		taskArg = taskID
	}
	var id int64
	// Automatic triggers are idempotent per (finding, trigger, evidence_version,
	// mode): a shadow review must not suppress a later on-mode review at the
	// same evidence version, while repeated reviews of the same evidence remain
	// idempotent. Blocked reviews are outside the partial unique index and may
	// be retried (the sweeper bounds those retries separately).
	err := q.QueryRowContext(ctx, `INSERT INTO finding_critic_reviews(finding_id,task_id,trigger,evidence_version,verdict,previous_status,new_status,evidence,reason,actor,mode)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11)
ON CONFLICT (finding_id, trigger, evidence_version, mode) WHERE verdict <> 'blocked' AND trigger <> 'operator' DO NOTHING
RETURNING id`, in.FindingID, taskArg, in.Trigger, in.EvidenceVersion, in.Verdict, in.PreviousStatus, in.NewStatus, string(evJSON), in.Reason, in.Actor, in.Mode).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		existing, gerr := scanCriticReview(q.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE finding_id=$1 AND trigger=$2 AND evidence_version=$3 AND mode=$4 AND verdict <> 'blocked' ORDER BY id DESC LIMIT 1`, in.FindingID, in.Trigger, in.EvidenceVersion, in.Mode))
		if gerr != nil {
			return CriticReview{}, false, gerr
		}
		if !criticEvidenceSupersedes(in.Evidence, existing) {
			return existing, false, nil
		}
		if _, uerr := q.ExecContext(ctx, `UPDATE finding_critic_reviews SET verdict=$2, previous_status=$3, new_status=$4, evidence=$5::jsonb, reason=$6, actor=$7, created_at=now() WHERE id=$1`,
			existing.ID, in.Verdict, in.PreviousStatus, in.NewStatus, string(evJSON), in.Reason, in.Actor); uerr != nil {
			return CriticReview{}, false, uerr
		}
		updated, serr := scanCriticReview(q.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE id=$1`, existing.ID))
		return updated, true, serr
	}
	if err != nil {
		return CriticReview{}, false, err
	}
	r, err := scanCriticReview(q.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE id=$1`, id))
	return r, true, err
}

// LatestCriticBlockedAt returns the newest blocked review for one automatic
// trigger key (finding, trigger, evidence_version, mode): its timestamp and
// reason. The critic sweeper uses it to bound repeated blocked rows: a
// no-provider blocked state is recorded once per evidence version and
// provider-error retries back off; a provider_unconfigured row does not delay
// a retry once a provider is actually configured.
func (d *DB) LatestCriticBlockedAt(ctx context.Context, findingID int64, trigger string, evidenceVersion int64, mode string) (time.Time, string, bool, error) {
	if d == nil {
		return time.Time{}, "", false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var at time.Time
	var reason string
	err := d.QueryRowContext(ctx, `SELECT created_at, reason FROM finding_critic_reviews WHERE finding_id=$1 AND trigger=$2 AND evidence_version=$3 AND mode=$4 AND verdict='blocked' ORDER BY created_at DESC, id DESC LIMIT 1`,
		findingID, trigger, evidenceVersion, mode).Scan(&at, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, "", false, nil
	}
	if err != nil {
		return time.Time{}, "", false, err
	}
	return at, reason, true, nil
}

// RecordCriticReviewAndApplyIfCurrent is the atomic review+transition path for
// automatic sweeps and operator challenges. It locks the finding row FOR
// UPDATE and rejects a stale packet (reviewed evidence_version/status/severity
// no longer current) with ErrCriticStaleReview before persisting anything.
// When a new on-mode downgrade/overturn review is created, the bounded finding
// transition is applied in the same transaction: any apply failure rolls back
// the review insert too, so a retry finds no settled review and re-runs.
func (d *DB) RecordCriticReviewAndApplyIfCurrent(ctx context.Context, in CriticReviewInput, expectedEvidenceVersion int64, expectedStatus, expectedSeverity string) (review CriticReview, created bool, newStatus string, applied bool, err error) {
	if d == nil {
		return CriticReview{}, false, "", false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p, perr := prepareCriticReview(in)
	if perr != nil {
		return CriticReview{}, false, "", false, perr
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return CriticReview{}, false, "", false, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status, severity string
	var evidenceVersion, taskID int64
	if err := tx.QueryRowContext(ctx, `SELECT status, severity, evidence_version, COALESCE(task_id,0) FROM findings WHERE id=$1 FOR UPDATE`, p.in.FindingID).
		Scan(&status, &severity, &evidenceVersion, &taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return CriticReview{}, false, "", false, sql.ErrNoRows
		}
		return CriticReview{}, false, "", false, err
	}
	staleStatus := expectedStatus != "" && status != expectedStatus
	staleSeverity := expectedSeverity != "" && severity != expectedSeverity
	if evidenceVersion != expectedEvidenceVersion || staleStatus || staleSeverity {
		return CriticReview{}, false, status, false, fmt.Errorf("%w: reviewed evidence_version=%d status=%q severity=%q; current evidence_version=%d status=%q severity=%q",
			ErrCriticStaleReview, expectedEvidenceVersion, expectedStatus, expectedSeverity, evidenceVersion, status, severity)
	}
	if p.in.Trigger == CriticTriggerOperator {
		review, created, err = recordOperatorCriticReviewTx(ctx, tx, p, taskID)
	} else {
		review, created, err = recordAutoCriticReviewQ(ctx, tx, p.in, p.evJSON)
	}
	if err != nil {
		return CriticReview{}, false, "", false, err
	}
	newStatus = status
	if created && p.in.Mode == "on" && (p.in.Verdict == CriticVerdictDowngrade || p.in.Verdict == CriticVerdictOverturn) {
		_, ns, didApply, terr := applyCriticFindingTransitionTx(ctx, tx, p.in.FindingID, p.in.Verdict, p.in.Reason, p.in.Actor,
			&criticTransitionExpectation{evidenceVersion: evidenceVersion, status: status, severity: severity})
		if terr != nil {
			return CriticReview{}, false, "", false, terr
		}
		newStatus = ns
		applied = didApply
	}
	if err := tx.Commit(); err != nil {
		return CriticReview{}, false, "", false, err
	}
	if applied {
		// T082: associate the adverse outcome with injected lessons on the
		// finding's task after commit (best-effort).
		d.associateFindingLessonOutcome(ctx, p.in.FindingID, lessonOutcomeAdverse, "critic_"+p.in.Verdict, nil, p.in.Actor, p.in.Verdict == CriticVerdictDowngrade)
	}
	return review, created, newStatus, applied, nil
}

// RecordCriticReview persists a review idempotently for non-blocked verdicts
// on (finding_id, trigger, evidence_version). Returns created=false when an
// existing review was returned (no second mutation).
func (d *DB) RecordCriticReview(ctx context.Context, in CriticReviewInput) (CriticReview, bool, error) {
	if d == nil {
		return CriticReview{}, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	p, perr := prepareCriticReview(in)
	if perr != nil {
		return CriticReview{}, false, perr
	}
	in = p.in
	evJSON := p.evJSON
	requestFP := p.requestFP
	if in.Trigger == CriticTriggerOperator && requestFP != "" {
		// F2-R1: serialize concurrent identical operator challenges on the finding
		// row and perform fingerprint lookup + insert in one transaction; only the
		// first caller gets created=true, so the handler applies one transition.
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			return CriticReview{}, false, err
		}
		defer tx.Rollback() //nolint:errcheck
		var taskID int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(task_id,0) FROM findings WHERE id=$1 FOR UPDATE`, in.FindingID).Scan(&taskID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return CriticReview{}, false, sql.ErrNoRows
			}
			return CriticReview{}, false, err
		}
		r, created, rerr := recordOperatorCriticReviewTx(ctx, tx, p, taskID)
		if rerr != nil {
			return CriticReview{}, false, rerr
		}
		if err := tx.Commit(); err != nil {
			return CriticReview{}, false, err
		}
		if created {
			if r, err = scanCriticReview(d.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE id=$1`, r.ID)); err != nil {
				return CriticReview{}, false, err
			}
		}
		return r, created, nil
	}
	return recordAutoCriticReviewQ(ctx, d, in, evJSON)
}

// ListCriticReviews lists reviews newest-first, optionally filtered by finding.
func (d *DB) ListCriticReviews(ctx context.Context, findingID int64, limit int, beforeID int64) ([]CriticReview, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := []string{"1=1"}
	args := []any{}
	if findingID > 0 {
		args = append(args, findingID)
		where = append(where, fmt.Sprintf("finding_id=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT %s FROM finding_critic_reviews WHERE %s ORDER BY id DESC LIMIT $%d`, criticReviewCols, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []CriticReview{}
	for rows.Next() {
		r, err := scanCriticReview(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// CriticEvidenceDelimiters frame untrusted evidence for a critic prompt. Input
// is JSON-encoded (so embedded closing delimiters are escaped) and truncated.
func CriticPromptEvidence(payload map[string]any) string {
	raw, _ := json.Marshal(payload)
	s := string(raw)
	if len(s) > 32<<10 {
		s = s[:32<<10]
	}
	return "<untrusted_evidence>\n" + s + "\n</untrusted_evidence>"
}

// ClassifyCriticVerdict derives a deterministic verdict from evidence text when
// no model provider is wired (tests / offline fallback). Any failure to parse
// or contradictory input is a fail-closed blocked verdict.
func ClassifyCriticVerdict(evidenceText string) (verdict, reason string) {
	lower := strings.ToLower(evidenceText)
	// F1 (slice-6 review): deterministic fallback is negation-aware and fails
	// closed on negated/hedged language instead of substring-matching keywords.
	negated := containsAny(lower, " not ", "not ", "no ", "never ", "unfixed", "isn't", "is not", "cannot", "can't", "without")
	switch {
	case strings.Contains(lower, "provider_error") || strings.Contains(lower, "malformed") || strings.Contains(lower, "unparseable"):
		return CriticVerdictBlocked, "critic evidence unparseable or provider error; failing closed"
	case negated:
		return CriticVerdictBlocked, "negated or ambiguous critic evidence; failing closed for operator review"
	case strings.Contains(lower, "falsified") || strings.Contains(lower, "contradict") || strings.Contains(lower, "overturn"):
		return CriticVerdictOverturn, "counterevidence contradicts the finding claim"
	case strings.Contains(lower, "weaker") || strings.Contains(lower, "downgrade") || strings.Contains(lower, "inconclusive") || strings.Contains(lower, "partial"):
		return CriticVerdictDowngrade, "evidence is weaker than claimed"
	default:
		return CriticVerdictUpheld, "finding claim upheld on current evidence"
	}
}

// CriticTransitionNewStatus returns the status ApplyCriticFindingTransition
// leaves for a finding currently in previous after verdict: downgrade lowers
// severity and marks needs_review, except fixed/false_positive findings whose
// status stays unchanged; overturn marks false_positive; upheld/blocked keep
// the status. It is the single prediction used by the sweeper's review record.
func CriticTransitionNewStatus(previous, verdict string) string {
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case CriticVerdictDowngrade:
		if previous == FindingFixed || previous == FindingFalsePositive {
			return previous
		}
		return FindingNeedsReview
	case CriticVerdictOverturn:
		return FindingFalsePositive
	default:
		return previous
	}
}

// ApplyCriticFindingTransition applies an on-mode verdict to a finding:
// uphold leaves state; downgrade lowers severity one step and marks
// needs_review; overturn marks false_positive. Only on-mode callers should call
// this; shadow keeps records only. Records findings_events + RSI audit; never
// touches scope/egress.
func (d *DB) ApplyCriticFindingTransition(ctx context.Context, findingID int64, verdict, reason, actor string) (previous, newStatus string, applied bool, err error) {
	return d.applyCriticFindingTransition(ctx, findingID, verdict, reason, actor, nil)
}

type criticTransitionExpectation struct {
	evidenceVersion int64
	status          string
	severity        string
}

// ApplyCriticFindingTransitionIfCurrent is the on-mode transition for a review
// produced from an earlier finding snapshot. Under the finding row lock it
// requires the current evidence_version/status/severity to equal the reviewed
// snapshot; if evidence changed while the critic call was in flight, the
// transition is refused with ErrCriticStaleReview and nothing is mutated.
func (d *DB) ApplyCriticFindingTransitionIfCurrent(ctx context.Context, findingID int64, verdict, reason, actor string, expectedEvidenceVersion int64, expectedStatus, expectedSeverity string) (previous, newStatus string, applied bool, err error) {
	return d.applyCriticFindingTransition(ctx, findingID, verdict, reason, actor,
		&criticTransitionExpectation{evidenceVersion: expectedEvidenceVersion, status: expectedStatus, severity: expectedSeverity})
}

func (d *DB) applyCriticFindingTransition(ctx context.Context, findingID int64, verdict, reason, actor string, expect *criticTransitionExpectation) (previous, newStatus string, applied bool, err error) {
	if d == nil {
		return "", "", false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return "", "", false, err
	}
	defer tx.Rollback() //nolint:errcheck
	previous, newStatus, applied, err = applyCriticFindingTransitionTx(ctx, tx, findingID, verdict, reason, actor, expect)
	if err != nil || !applied {
		return previous, newStatus, applied, err
	}
	if err := tx.Commit(); err != nil {
		return "", "", false, err
	}
	// T082: overturn/downgrade verdicts associate an adverse outcome with injected
	// lessons on the finding's task after commit (best-effort).
	normVerdict := strings.ToLower(strings.TrimSpace(verdict))
	d.associateFindingLessonOutcome(ctx, findingID, lessonOutcomeAdverse, "critic_"+normVerdict, nil, defaultActor(actor), normVerdict == CriticVerdictDowngrade)
	return previous, newStatus, applied, nil
}

// applyCriticFindingTransitionTx applies an on-mode critic verdict inside the
// caller's transaction. It locks the finding row FOR UPDATE and rechecks the
// reviewed packet expectation before mutating anything, so a review recorded
// in the same transaction either transitions the exact packet it reviewed or
// rolls back with the review/transition both undone.
func applyCriticFindingTransitionTx(ctx context.Context, tx *sql.Tx, findingID int64, verdict, reason, actor string, expect *criticTransitionExpectation) (previous, newStatus string, applied bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	if !validCriticVerdict(verdict) {
		return "", "", false, fmt.Errorf("%w: invalid verdict", ErrCriticInvalid)
	}
	if len(reason) > 2000 {
		reason = reason[:2000]
	}
	actor = defaultActor(actor)
	var status, severity string
	var evidenceVersion int64
	if err := tx.QueryRowContext(ctx, `SELECT status, severity, evidence_version FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&status, &severity, &evidenceVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", false, sql.ErrNoRows
		}
		return "", "", false, err
	}
	if expect != nil {
		staleStatus := expect.status != "" && status != expect.status
		staleSeverity := expect.severity != "" && severity != expect.severity
		if evidenceVersion != expect.evidenceVersion || staleStatus || staleSeverity {
			return status, status, false, fmt.Errorf("%w: reviewed evidence_version=%d status=%q severity=%q; current evidence_version=%d status=%q severity=%q",
				ErrCriticStaleReview, expect.evidenceVersion, expect.status, expect.severity, evidenceVersion, status, severity)
		}
	}
	previous = status
	newStatus = status
	if verdict == CriticVerdictUpheld || verdict == CriticVerdictBlocked {
		return previous, previous, false, nil
	}
	newStatus = CriticTransitionNewStatus(status, verdict)
	if verdict == CriticVerdictDowngrade {
		lowered := downgradeSeverity(severity)
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET severity=$2 WHERE id=$1`, findingID, lowered); err != nil {
			return "", "", false, err
		}
		if lowered != severity {
			// T101: the severity change invalidates any prior cold-acceptance binding.
			if _, err := invalidateColdBindingTx(ctx, tx, findingID, "critic severity downgrade", actor); err != nil {
				return "", "", false, err
			}
		}
		if lowered != severity {
			if _, err := tx.ExecContext(ctx, `INSERT INTO findings_events(finding_id,kind,actor,field,old_value,new_value) VALUES($1,'critic_downgrade',$2,'severity',$3,$4)`, findingID, actor, severity, lowered); err != nil {
				return "", "", false, err
			}
		}
	}
	if newStatus != status {
		if _, _, _, _, err := SetFindingStatusTx(ctx, tx, findingID, newStatus); err != nil {
			return "", "", false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO findings_events(finding_id,kind,actor,from_status,to_status,field,old_value,new_value)
VALUES($1,$2,$3,$4,$5,'critic_verdict','',$6)`, findingID, "critic_"+verdict, actor, status, newStatus, verdict); err != nil {
		return "", "", false, err
	}
	// T099/T100: overturn/downgrade retracts lesson claims sourced from this
	// finding (and its retests); lessons left without live evidence are retired
	// by the shared retraction helper. Capability nodes remain advisory records.
	if verdict == CriticVerdictOverturn || verdict == CriticVerdictDowngrade {
		if err := retractDeletedFindingEvidenceQ(ctx, tx, findingID); err != nil {
			return "", "", false, err
		}
		// T099/T100: capability facts proven by this finding are annotated as
		// retracted (verified=false) rather than left looking valid.
		nCaps, cerr := retractCapabilitiesForFindingTx(ctx, tx, findingID, "critic "+verdict+": "+reason, actor)
		if cerr != nil {
			return "", "", false, cerr
		}
		if nCaps > 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO findings_events(finding_id,kind,actor,field,new_value,note) VALUES($1,'capability_retracted',$2,'capability',$3,$4)`, findingID, actor, fmt.Sprintf("%d", nCaps), reason); err != nil {
				return "", "", false, err
			}
		}
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "critic." + verdict, ObjectKind: "finding", ObjectID: fmt.Sprintf("%d", findingID), Reason: reason,
		Before: map[string]any{"status": status, "severity": severity}, After: map[string]any{"status": newStatus, "severity": downgradeSeverityIf(severity, verdict)},
	}); err != nil {
		return "", "", false, err
	}
	return previous, newStatus, true, nil
}

func downgradeSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "high"
	case "high":
		return "medium"
	case "medium":
		return "low"
	default:
		return sev
	}
}

func downgradeSeverityIf(sev, verdict string) string {
	if verdict == CriticVerdictDowngrade {
		return downgradeSeverity(sev)
	}
	return sev
}

// FindingEvidenceVersion returns the current evidence version for a finding.
func (d *DB) FindingEvidenceVersion(ctx context.Context, findingID int64) (int64, string, string, error) {
	var ev int64
	var status, severity string
	err := d.QueryRowContext(ctx, `SELECT evidence_version, status, severity FROM findings WHERE id=$1`, findingID).Scan(&ev, &status, &severity)
	return ev, status, severity, err
}

// CriticSweepCandidate is one finding/trigger pair selected for automatic
// (sweeper) review. Only triggers with durable evidence sources are selected:
// retest_downgrade (completed downgrading retest), post_accept_evidence (cold
// acceptance invalidated by evidence change), periodic, durable
// counterevidence and contradiction edges. A settled same-key review suppresses
// re-selection for the evidence it reviewed; newer durable counterevidence or a
// later contradiction edge at the same evidence_version re-selects the finding.
type CriticSweepCandidate struct {
	FindingID       int64
	TaskID          int64
	EvidenceVersion int64
	Trigger         string
	Reason          string
	Evidence        map[string]any
}

// criticSettledReviewSQL is the SQL predicate for reviews that settle an
// evidence version for the requested mode.
//
//   - on: only a non-blocked on-mode review settles the version. A shadow or
//     blocked review must not suppress a later on-mode review/transition.
//   - shadow: a shadow-mode review settles the version (including a blocked
//     shadow review, so a missing provider still records at most one blocked
//     review per evidence version); an on-mode review also settles it, except
//     for a blocked on-mode review that must remain retryable in on mode.
func criticSettledReviewSQL(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "shadow") {
		return "(cr.mode='shadow' OR (cr.mode='on' AND cr.verdict <> 'blocked'))"
	}
	return "(cr.mode='on' AND cr.verdict <> 'blocked')"
}

// CriticSweepCandidates returns up to limit findings needing automatic critic
// review since the given time (T099/T103). An optional mode ("on" default,
// "shadow") selects which existing reviews count as settling the current
// evidence version; see criticSettledReviewSQL. For compatibility, callers
// that omit the mode get on-mode eligibility: shadow and blocked reviews do not
// suppress a later on-mode review.
func (d *DB) CriticSweepCandidates(ctx context.Context, since time.Time, limit int, modeOpt ...string) ([]CriticSweepCandidate, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if since.IsZero() {
		since = time.Now().UTC().Add(-24 * time.Hour)
	}
	mode := "on"
	if len(modeOpt) > 0 && strings.TrimSpace(modeOpt[0]) != "" {
		mode = strings.ToLower(strings.TrimSpace(modeOpt[0]))
	}
	if mode != "on" && mode != "shadow" {
		mode = "on"
	}
	settled := criticSettledReviewSQL(mode)
	var out []CriticSweepCandidate
	// Every query below contributes at most one candidate per finding. The
	// seen set is updated as candidates are added and passed to the later
	// queries so a finding already selected (or a duplicate row from one query)
	// never consumes one of the remaining limit slots.
	seen := make(map[int64]bool, limit)
	seenIDs := make([]int64, 0, limit)
	add := func(c CriticSweepCandidate) bool {
		if seen[c.FindingID] {
			return false
		}
		seen[c.FindingID] = true
		seenIDs = append(seenIDs, c.FindingID)
		out = append(out, c)
		return true
	}
	// 1) Retest downgrade: completed downgrading retests without a review at the
	// current evidence version. A finding can have more than one downgrading
	// retest, so keep only its most recent retest row before applying the limit.
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`
SELECT id, task_id, evidence_version, verdict, retest_id
FROM (
  SELECT DISTINCT ON (f.id)
         f.id AS id, COALESCE(f.task_id,0) AS task_id, f.evidence_version AS evidence_version,
         r.verdict AS verdict, r.id AS retest_id, r.finished_at AS finished_at
  FROM finding_retests r JOIN findings f ON f.id = r.finding_id
  WHERE r.status='completed' AND r.downgrade_applied AND r.finished_at >= $1
    AND NOT EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id AND cr.evidence_version=f.evidence_version AND %s)
  ORDER BY f.id, r.finished_at DESC, r.id DESC
) latest
ORDER BY finished_at DESC, id DESC LIMIT $2`, settled), since, limit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c CriticSweepCandidate
		var verdict string
		var retestID int64
		if err := rows.Scan(&c.FindingID, &c.TaskID, &c.EvidenceVersion, &verdict, &retestID); err != nil {
			rows.Close()
			return nil, err
		}
		c.Trigger = CriticTriggerRetestDowngrade
		c.Reason = fmt.Sprintf("retest verdict %s downgraded finding #%d", verdict, c.FindingID)
		c.Evidence = map[string]any{
			"trigger": c.Trigger, "finding_id": c.FindingID, "task_id": c.TaskID, "evidence_version": c.EvidenceVersion,
			"retest_id": retestID, "verdict": verdict, "reason": c.Reason,
		}
		add(c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 2) Post-accept evidence: cold acceptance invalidated on a still-deliverable
	// finding with no review at the current evidence version.
	if len(out) < limit {
		rows2, err := d.QueryContext(ctx, fmt.Sprintf(`
SELECT f.id, COALESCE(f.task_id,0), f.evidence_version, MAX(a.reason)
FROM rsi_audit_log a
JOIN findings f ON a.object_kind='finding' AND a.object_id = f.id::text
WHERE a.action='finding.cold_acceptance.invalidated' AND a.created_at >= $1
  AND f.status IN ('confirmed','resolved','risk_accepted','fixed')
  AND NOT (f.id = ANY($3))
  AND NOT EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id AND cr.evidence_version=f.evidence_version AND %s)
GROUP BY f.id, f.task_id, f.evidence_version
ORDER BY f.id DESC LIMIT $2`, settled), since, limit-len(out), seenIDs)
		if err != nil {
			return nil, err
		}
		for rows2.Next() {
			var c CriticSweepCandidate
			var reason string
			if err := rows2.Scan(&c.FindingID, &c.TaskID, &c.EvidenceVersion, &reason); err != nil {
				rows2.Close()
				return nil, err
			}
			c.Trigger = CriticTriggerPostAcceptEvidence
			c.Reason = "post-accept evidence changed"
			c.Evidence = map[string]any{
				"trigger": c.Trigger, "finding_id": c.FindingID, "task_id": c.TaskID, "evidence_version": c.EvidenceVersion,
				"reason": reason,
			}
			add(c)
		}
		rows2.Close()
		if err := rows2.Err(); err != nil {
			return nil, err
		}
	}
	// 3) Periodic review: deliverable findings that were reviewed before, have
	// no review at the current evidence version, and whose latest review is older
	// than the periodic interval. Requiring a prior review avoids mass-sweeping
	// every historic finding the first time the feature is enabled.
	if len(out) < limit {
		cutoff := time.Now().UTC().Add(-CriticPeriodicInterval)
		rows3, err := d.QueryContext(ctx, fmt.Sprintf(`
SELECT f.id, COALESCE(f.task_id,0), f.evidence_version
FROM findings f
WHERE f.status IN ('confirmed','resolved','risk_accepted','fixed')
  AND f.created_at < $1
  AND NOT (f.id = ANY($3))
  AND EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id)
  AND NOT EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id AND cr.evidence_version=f.evidence_version AND %s)
  AND NOT EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id AND %s AND cr.created_at >= $1)
ORDER BY f.id DESC LIMIT $2`, settled, settled), cutoff, limit-len(out), seenIDs)
		if err != nil {
			return nil, err
		}
		for rows3.Next() {
			var c CriticSweepCandidate
			if err := rows3.Scan(&c.FindingID, &c.TaskID, &c.EvidenceVersion); err != nil {
				rows3.Close()
				return nil, err
			}
			c.Trigger = CriticTriggerPeriodic
			c.Reason = "periodic critic review interval elapsed"
			c.Evidence = map[string]any{
				"trigger": c.Trigger, "finding_id": c.FindingID, "task_id": c.TaskID, "evidence_version": c.EvidenceVersion,
				"reason": c.Reason,
			}
			add(c)
		}
		rows3.Close()
		if err := rows3.Err(); err != nil {
			return nil, err
		}
	}
	// 4) Counterevidence: a durable counterevidence event newer than the sweep
	// window on a deliverable finding whose latest event has not been settled
	// by a same-trigger review for the current evidence version. The review
	// row records the event id it reviewed, so new evidence at the same
	// finding evidence_version still surfaces; legacy/settled rows fall back to
	// comparing the review timestamp with the latest event timestamp.
	if len(out) < limit {
		rows4, err := d.QueryContext(ctx, fmt.Sprintf(`
SELECT id, task_id, evidence_version, note, event_id, evidence_at
FROM (
  SELECT DISTINCT ON (f.id)
         f.id AS id, COALESCE(f.task_id,0) AS task_id, f.evidence_version AS evidence_version,
         e.note AS note, e.id AS event_id, e.created_at AS evidence_at
  FROM findings_events e JOIN findings f ON f.id=e.finding_id
  WHERE e.kind='counterevidence' AND e.created_at >= $1
    AND f.status IN ('confirmed','resolved','risk_accepted','fixed')
    AND NOT (f.id = ANY($3))
  ORDER BY f.id, e.created_at DESC, e.id DESC
) latest
WHERE NOT EXISTS (
  SELECT 1 FROM finding_critic_reviews cr
  WHERE cr.finding_id=latest.id AND cr.evidence_version=latest.evidence_version
    AND cr.trigger='counterevidence' AND %s
    AND CASE
      WHEN (cr.evidence->>'counterevidence_event_id') ~ '^[0-9]+$'
        THEN (cr.evidence->>'counterevidence_event_id')::bigint >= latest.event_id
      ELSE cr.created_at >= latest.evidence_at
    END
)
ORDER BY latest.evidence_at DESC, latest.id DESC LIMIT $2`, settled), since, limit-len(out), seenIDs)
		if err != nil {
			return nil, err
		}
		for rows4.Next() {
			var c CriticSweepCandidate
			var note string
			var eventID int64
			var evidenceAt time.Time
			if err := rows4.Scan(&c.FindingID, &c.TaskID, &c.EvidenceVersion, &note, &eventID, &evidenceAt); err != nil {
				rows4.Close()
				return nil, err
			}
			c.Trigger = CriticTriggerCounterevidence
			c.Reason = "counterevidence recorded: " + strings.TrimSpace(note)
			if len([]rune(c.Reason)) > 500 {
				c.Reason = string([]rune(c.Reason)[:500])
			}
			c.Evidence = map[string]any{
				"trigger": c.Trigger, "finding_id": c.FindingID, "task_id": c.TaskID, "evidence_version": c.EvidenceVersion,
				"reason": c.Reason, "counterevidence_event_id": eventID,
				"evidence_at": evidenceAt.UTC().Format(time.RFC3339Nano),
			}
			if !add(c) {
				continue
			}
			if len(out) >= limit {
				break
			}
		}
		rows4.Close()
		if err := rows4.Err(); err != nil {
			return nil, err
		}
	}
	// 5) Contradiction: a contradicts edge linked to the finding's graph node
	// (newer than the sweep window) on a deliverable finding whose latest
	// contradicting edge is newer than the latest same-trigger settled review.
	// A later edge after a review therefore selects the finding again.
	if len(out) < limit {
		rows5, err := d.QueryContext(ctx, fmt.Sprintf(`
SELECT id, task_id, evidence_version, evidence_at
FROM (
  SELECT f.id AS id, COALESCE(f.task_id,0) AS task_id, f.evidence_version AS evidence_version,
         MAX(e.created_at) AS evidence_at
  FROM findings f
  JOIN tasks t ON t.id=f.task_id
  JOIN exploration_edges e ON e.exploration_id=t.exploration_id AND e.rel='contradicts'
    AND (e.src_id=f.node_id OR e.dst_id=f.node_id)
  WHERE f.node_id IS NOT NULL
    AND f.status IN ('confirmed','resolved','risk_accepted','fixed')
    AND e.created_at >= $1
    AND NOT (f.id = ANY($3))
  GROUP BY f.id, f.task_id, f.evidence_version
) latest
WHERE NOT EXISTS (
  SELECT 1 FROM finding_critic_reviews cr
  WHERE cr.finding_id=latest.id AND cr.evidence_version=latest.evidence_version
    AND cr.trigger='contradiction' AND %s
    AND cr.created_at >= latest.evidence_at
)
ORDER BY latest.evidence_at DESC, latest.id DESC LIMIT $2`, settled), since, limit-len(out), seenIDs)
		if err != nil {
			return nil, err
		}
		for rows5.Next() {
			var c CriticSweepCandidate
			var evidenceAt time.Time
			if err := rows5.Scan(&c.FindingID, &c.TaskID, &c.EvidenceVersion, &evidenceAt); err != nil {
				rows5.Close()
				return nil, err
			}
			c.Trigger = CriticTriggerContradiction
			c.Reason = "contradiction edge linked to finding"
			c.Evidence = map[string]any{
				"trigger": c.Trigger, "finding_id": c.FindingID, "task_id": c.TaskID, "evidence_version": c.EvidenceVersion,
				"reason": c.Reason, "evidence_at": evidenceAt.UTC().Format(time.RFC3339Nano),
			}
			if !add(c) {
				continue
			}
			if len(out) >= limit {
				break
			}
		}
		rows5.Close()
		if err := rows5.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// RecordFindingCounterevidence durably records operator/agent counterevidence
// against a finding (findings_events kind='counterevidence' + audit). The critic
// sweeper selects the latest event whenever it postdates the current version's
// settled counterevidence review (event id recorded on the review), so a second
// submission at the same evidence_version is reviewed too (T099/EVAL-05). It
// does not mutate finding status or evidence_version; the critic
// verdict/transition path owns finding mutation.
func (d *DB) RecordFindingCounterevidence(ctx context.Context, findingID int64, note, actor string) (int64, error) {
	if d == nil {
		return 0, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if findingID <= 0 {
		return 0, fmt.Errorf("%w: finding_id is required", ErrCriticInvalid)
	}
	note = strings.TrimSpace(note)
	if note == "" || strings.ContainsRune(note, 0) || utf8.RuneCountInString(note) > 1000 {
		return 0, fmt.Errorf("%w: counterevidence note must be 1..1000 characters and control-free", ErrCriticInvalid)
	}
	actor = defaultActor(actor)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var exists int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&exists); err != nil {
		return 0, err
	}
	var eventID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO findings_events(finding_id,kind,actor,field,note) VALUES($1,'counterevidence',$2,'counterevidence',$3) RETURNING id`, findingID, actor, note).Scan(&eventID); err != nil {
		return 0, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "finding.counterevidence", ObjectKind: "finding", ObjectID: fmt.Sprintf("%d", findingID), Reason: note,
		After: map[string]any{"event_id": eventID},
	}); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return eventID, nil
}
