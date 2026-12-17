package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	ErrCriticInvalid = errors.New("invalid critic review input")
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
	if in.FindingID <= 0 {
		return CriticReview{}, false, fmt.Errorf("%w: finding_id must be positive", ErrCriticInvalid)
	}
	in.Trigger = strings.TrimSpace(in.Trigger)
	if !validCriticTrigger(in.Trigger) {
		return CriticReview{}, false, fmt.Errorf("%w: unknown trigger %q", ErrCriticInvalid, in.Trigger)
	}
	in.Verdict = strings.ToLower(strings.TrimSpace(in.Verdict))
	if !validCriticVerdict(in.Verdict) {
		return CriticReview{}, false, fmt.Errorf("%w: verdict must be upheld, downgrade, overturn or blocked", ErrCriticInvalid)
	}
	if in.EvidenceVersion < 0 {
		return CriticReview{}, false, fmt.Errorf("%w: evidence_version must be >= 0", ErrCriticInvalid)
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
		return CriticReview{}, false, fmt.Errorf("%w: evidence payload too large", ErrCriticInvalid)
	}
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
		var taskArg any
		if taskID > 0 {
			taskArg = taskID
		}
		existing, gerr := scanCriticReview(tx.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE finding_id=$1 AND trigger='operator' AND evidence->>'request_fingerprint'=$2 ORDER BY id DESC LIMIT 1`, in.FindingID, requestFP))
		if gerr == nil {
			return existing, false, nil
		}
		if !errors.Is(gerr, sql.ErrNoRows) {
			return CriticReview{}, false, gerr
		}
		var id int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO finding_critic_reviews(finding_id,task_id,trigger,evidence_version,verdict,previous_status,new_status,evidence,reason,actor,mode)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11) RETURNING id`, in.FindingID, taskArg, in.Trigger, in.EvidenceVersion, in.Verdict, in.PreviousStatus, in.NewStatus, string(evJSON), in.Reason, in.Actor, in.Mode).Scan(&id); err != nil {
			return CriticReview{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return CriticReview{}, false, err
		}
		r, err := scanCriticReview(d.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE id=$1`, id))
		return r, true, err
	}
	var taskArg any
	var taskID int64
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(task_id,0) FROM findings WHERE id=$1`, in.FindingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return CriticReview{}, false, sql.ErrNoRows
		}
		return CriticReview{}, false, err
	}
	if taskID > 0 {
		taskArg = taskID
	}
	var id int64
	var err error
	{
		// Automatic triggers are idempotent per (finding, trigger, evidence_version).
		err = d.QueryRowContext(ctx, `INSERT INTO finding_critic_reviews(finding_id,task_id,trigger,evidence_version,verdict,previous_status,new_status,evidence,reason,actor,mode)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11)
ON CONFLICT (finding_id, trigger, evidence_version) WHERE verdict <> 'blocked' AND trigger <> 'operator' DO NOTHING
RETURNING id`, in.FindingID, taskArg, in.Trigger, in.EvidenceVersion, in.Verdict, in.PreviousStatus, in.NewStatus, string(evJSON), in.Reason, in.Actor, in.Mode).Scan(&id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		// Existing non-blocked review for the same key: return it unchanged.
		existing, gerr := scanCriticReview(d.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE finding_id=$1 AND trigger=$2 AND evidence_version=$3 AND verdict <> 'blocked' ORDER BY id DESC LIMIT 1`, in.FindingID, in.Trigger, in.EvidenceVersion))
		if gerr != nil {
			return CriticReview{}, false, gerr
		}
		return existing, false, nil
	}
	if err != nil {
		return CriticReview{}, false, err
	}
	r, err := scanCriticReview(d.QueryRowContext(ctx, `SELECT `+criticReviewCols+` FROM finding_critic_reviews WHERE id=$1`, id))
	return r, true, err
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

// ApplyCriticFindingTransition applies an on-mode verdict to a finding:
// uphold leaves state; downgrade lowers severity one step and marks
// needs_review; overturn marks false_positive. Only on-mode callers should call
// this; shadow keeps records only. Records findings_events + RSI audit; never
// touches scope/egress.
func (d *DB) ApplyCriticFindingTransition(ctx context.Context, findingID int64, verdict, reason, actor string) (previous, newStatus string, applied bool, err error) {
	if d == nil {
		return "", "", false, fmt.Errorf("no database")
	}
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
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return "", "", false, err
	}
	defer tx.Rollback() //nolint:errcheck
	var status, severity string
	if err := tx.QueryRowContext(ctx, `SELECT status, severity FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&status, &severity); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", false, sql.ErrNoRows
		}
		return "", "", false, err
	}
	previous = status
	newStatus = status
	if verdict == CriticVerdictUpheld || verdict == CriticVerdictBlocked {
		return previous, previous, false, nil
	}
	switch verdict {
	case CriticVerdictDowngrade:
		newStatus = FindingNeedsReview
		if status == FindingFalsePositive || status == FindingFixed {
			newStatus = status
		}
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
	case CriticVerdictOverturn:
		newStatus = FindingFalsePositive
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
	if err := tx.Commit(); err != nil {
		return "", "", false, err
	}
	// T082: overturn/downgrade verdicts associate an adverse outcome with injected
	// lessons on the finding's task after commit (best-effort).
	if verdict == CriticVerdictOverturn || verdict == CriticVerdictDowngrade {
		d.associateFindingLessonOutcome(ctx, findingID, lessonOutcomeAdverse, "critic_"+verdict, nil, actor)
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
// retest_downgrade (completed downgrading retest) and post_accept_evidence
// (cold acceptance invalidated by evidence change). Findings that already have
// any critic review at their current evidence_version are excluded so repeated
// ticks are idempotent.
type CriticSweepCandidate struct {
	FindingID       int64
	TaskID          int64
	EvidenceVersion int64
	Trigger         string
	Reason          string
	Evidence        map[string]any
}

// CriticSweepCandidates returns up to limit findings needing automatic critic
// review since the given time (T099/T103).
func (d *DB) CriticSweepCandidates(ctx context.Context, since time.Time, limit int) ([]CriticSweepCandidate, error) {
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
	var out []CriticSweepCandidate
	// 1) Retest downgrade: completed downgrading retests without a review at the
	// current evidence version.
	rows, err := d.QueryContext(ctx, `
SELECT f.id, COALESCE(f.task_id,0), f.evidence_version, r.verdict, r.id
FROM finding_retests r JOIN findings f ON f.id = r.finding_id
WHERE r.status='completed' AND r.downgrade_applied AND r.finished_at >= $1
  AND NOT EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id AND cr.evidence_version=f.evidence_version)
ORDER BY r.finished_at DESC, f.id DESC LIMIT $2`, since, limit)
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
		out = append(out, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 2) Post-accept evidence: cold acceptance invalidated on a still-deliverable
	// finding with no review at the current evidence version.
	if len(out) < limit {
		rows2, err := d.QueryContext(ctx, `
SELECT f.id, COALESCE(f.task_id,0), f.evidence_version, MAX(a.reason)
FROM rsi_audit_log a
JOIN findings f ON a.object_kind='finding' AND a.object_id = f.id::text
WHERE a.action='finding.cold_acceptance.invalidated' AND a.created_at >= $1
  AND f.status IN ('confirmed','resolved','risk_accepted','fixed')
  AND NOT EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id AND cr.evidence_version=f.evidence_version)
GROUP BY f.id, f.task_id, f.evidence_version
ORDER BY f.id DESC LIMIT $2`, since, limit-len(out))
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
			out = append(out, c)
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
		rows3, err := d.QueryContext(ctx, `
SELECT f.id, COALESCE(f.task_id,0), f.evidence_version
FROM findings f
WHERE f.status IN ('confirmed','resolved','risk_accepted','fixed')
  AND f.created_at < $1
  AND EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id)
  AND NOT EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id AND cr.evidence_version=f.evidence_version)
  AND (SELECT MAX(cr.created_at) FROM finding_critic_reviews cr WHERE cr.finding_id=f.id) < $1
ORDER BY f.id DESC LIMIT $2`, cutoff, limit-len(out))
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
			out = append(out, c)
		}
		rows3.Close()
		if err := rows3.Err(); err != nil {
			return nil, err
		}
	}
	seen := make(map[int64]bool, len(out))
	for _, c := range out {
		seen[c.FindingID] = true
	}
	// 4) Counterevidence: a durable counterevidence event newer than the sweep
	// window on a deliverable finding with no review at the current evidence
	// version (operator/agent-submitted challenge evidence).
	if len(out) < limit {
		rows4, err := d.QueryContext(ctx, `
SELECT f.id, COALESCE(f.task_id,0), f.evidence_version, MAX(e.note)
FROM findings_events e JOIN findings f ON f.id=e.finding_id
WHERE e.kind='counterevidence' AND e.created_at >= $1
  AND f.status IN ('confirmed','resolved','risk_accepted','fixed')
  AND NOT EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id AND cr.evidence_version=f.evidence_version)
GROUP BY f.id, f.task_id, f.evidence_version
ORDER BY f.id DESC LIMIT $2`, since, limit-len(out))
		if err != nil {
			return nil, err
		}
		for rows4.Next() {
			var c CriticSweepCandidate
			var note string
			if err := rows4.Scan(&c.FindingID, &c.TaskID, &c.EvidenceVersion, &note); err != nil {
				rows4.Close()
				return nil, err
			}
			if seen[c.FindingID] {
				continue
			}
			seen[c.FindingID] = true
			c.Trigger = CriticTriggerCounterevidence
			c.Reason = "counterevidence recorded: " + strings.TrimSpace(note)
			if len([]rune(c.Reason)) > 500 {
				c.Reason = string([]rune(c.Reason)[:500])
			}
			c.Evidence = map[string]any{
				"trigger": c.Trigger, "finding_id": c.FindingID, "task_id": c.TaskID, "evidence_version": c.EvidenceVersion,
				"reason": c.Reason,
			}
			out = append(out, c)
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
	// (newer than the sweep window) on a deliverable finding with no review at
	// the current evidence version.
	if len(out) < limit {
		rows5, err := d.QueryContext(ctx, `
SELECT DISTINCT f.id, COALESCE(f.task_id,0), f.evidence_version
FROM findings f
JOIN tasks t ON t.id=f.task_id
JOIN exploration_edges e ON e.exploration_id=t.exploration_id AND e.rel='contradicts'
  AND (e.src_id=f.node_id OR e.dst_id=f.node_id)
WHERE f.node_id IS NOT NULL
  AND f.status IN ('confirmed','resolved','risk_accepted','fixed')
  AND e.created_at >= $1
  AND NOT EXISTS (SELECT 1 FROM finding_critic_reviews cr WHERE cr.finding_id=f.id AND cr.evidence_version=f.evidence_version)
ORDER BY f.id DESC LIMIT $2`, since, limit-len(out))
		if err != nil {
			return nil, err
		}
		for rows5.Next() {
			var c CriticSweepCandidate
			if err := rows5.Scan(&c.FindingID, &c.TaskID, &c.EvidenceVersion); err != nil {
				rows5.Close()
				return nil, err
			}
			if seen[c.FindingID] {
				continue
			}
			seen[c.FindingID] = true
			c.Trigger = CriticTriggerContradiction
			c.Reason = "contradiction edge linked to finding"
			c.Evidence = map[string]any{
				"trigger": c.Trigger, "finding_id": c.FindingID, "task_id": c.TaskID, "evidence_version": c.EvidenceVersion,
				"reason": c.Reason,
			}
			out = append(out, c)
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
// sweeper selects findings with recent counterevidence that have no review at
// their current evidence_version (T099). It does not mutate finding status; the
// critic verdict/transition path owns that.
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
