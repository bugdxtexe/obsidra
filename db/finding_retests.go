package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const FindingRetestAgentKey = "retester"

var ErrRetestNotRunning = errors.New("this retest has finished or has not started; start a new one from the finding detail")

// FindingRetest is an immutable historical test once its conversation turn ends.
// Snapshot is only loaded for the agent, never sent with the history list.
type FindingRetest struct {
	ID                    int64           `json:"id"`
	FindingID             int64           `json:"finding_id"`
	ConversationID        *int64          `json:"conversation_id"`
	Status                string          `json:"status"`
	Verdict               string          `json:"verdict"`
	Notes                 string          `json:"notes"`
	Snapshot              json.RawMessage `json:"snapshot,omitempty"`
	Summary               string          `json:"summary"`
	Evidence              string          `json:"evidence"`
	Error                 string          `json:"error"`
	DowngradeApplied      bool            `json:"downgrade_applied,omitempty"`
	PreviousFindingStatus string          `json:"previous_finding_status,omitempty"`
	CreatedAt             time.Time       `json:"created_at"`
	StartedAt             *time.Time      `json:"started_at"`
	FinishedAt            *time.Time      `json:"finished_at"`
}

const retestCols = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, downgrade_applied, previous_finding_status, created_at, started_at, finished_at`

// ActiveFindingRetest is the small status payload polled by the findings list.
// Finding IDs use the same string representation as the findings API.
type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

func (d *DB) ListActiveFindingRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, conversation_id, status FROM finding_retests
	WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ActiveFindingRetest{}
	for rows.Next() {
		var item ActiveFindingRetest
		if err := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
	r := &FindingRetest{}
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Notes,
		&r.Summary, &r.Evidence, &r.Error, &r.DowngradeApplied, &r.PreviousFindingStatus, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// CreateFindingRetest atomically snapshots the source, creates its conversation
// and persists the first message. A finding row lock deduplicates simultaneous
// clicks across clients; an existing active run is returned without dispatching.
func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes string) (*FindingRetest, *Conversation, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()
	var title string
	var snapshot []byte
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
	jsonb_build_object('finding', to_jsonb(f),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &snapshot)
	if err != nil {
		return nil, nil, false, err
	}
	r, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if r != nil {
		return r, nil, false, nil
	}
	// Keep the title within the same limit as ordinary conversations.
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title) VALUES ($1,$2) RETURNING `+convCols,
		FindingRetestAgentKey, fmt.Sprintf("Retest #%d · %s", findingID, title)))
	if err != nil {
		return nil, nil, false, err
	}
	r, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot) VALUES ($1,$2,$3,$4) RETURNING `+retestCols,
		findingID, c.ID, strings.TrimSpace(notes), snapshot))
	if err != nil {
		return nil, nil, false, err
	}
	msg := r.InitialMessage()
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingRetestAgentKey, fmt.Sprintf("Please retest finding #%d", findingID), msg)
	if err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return r, &c, true, nil
}

func (r *FindingRetest) InitialMessage() string {
	msg := fmt.Sprintf("Please retest finding #%d. First call get_finding_retest_context to read the original evidence and constraints linked to this conversation, then run targeted verification, and finally call record_finding_retest_result to save the verdict.", r.FindingID)
	if r.Notes != "" {
		msg += "\n\nAdditional notes for this retest:\n" + r.Notes
	}
	return msg
}

func (d *DB) ListFindingRetests(findingID int64) ([]*FindingRetest, error) {
	rows, err := d.Query(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingRetest{}
	for rows.Next() {
		r, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) FindingRetestForConversation(ctx context.Context, conversationID int64) (*FindingRetest, error) {
	r, err := scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE conversation_id=$1`, conversationID))
	if err != nil || r == nil {
		return r, err
	}
	err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_retests WHERE id=$1`, r.ID).Scan(&r.Snapshot)
	return r, err
}

// FailPendingRetestForConversation seals a conversation's unfinished retest when
// the runner could not even load it — the retest ID is unknown on that path, so
// the conversation ID is the only handle. Without it a transient read error
// leaves the row 'pending' forever: the findings list keeps showing "retesting" and
// every later "start retest" is deduped against a run that is not happening, with only
// a process restart (RecoverFindingRetests) able to clear it.
func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, reason)
	return err
}

func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingRetestResult never accepts a finding ID: ownership comes from the
// runtime conversation. Identical retries are safe; a second verdict is refused.
func (d *DB) RecordFindingRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	if verdict != "reproduced" && verdict != "fixed" && verdict != "inconclusive" {
		return errors.New("verdict must be reproduced / fixed / inconclusive")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" || evidence == "" {
		return errors.New("summary and evidence must not be empty; when you cannot confirm, describe what you checked and what blocked you")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("retest verdict is too long (summary <= 16KB, evidence <= 128KB)")
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4
	WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`, conversationID, verdict, summary, evidence)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrRetestNotRunning
	}
	return nil
}

// FinishFindingRetest seals the result. Cancellation/failure takes precedence
// over a staged verdict so an interrupted test cannot appear successfully fixed.
// Only a newly completed fixed verdict updates triage, in the same transaction.
func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal retest status")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock the finding before the retest, matching creation and cascading deletion.
	var findingID int64
	err = tx.QueryRow(`SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Finding/retest already deleted.
	}
	if err != nil {
		return err
	}
	var priorFindingStatus string
	var priorEvidenceVersion int64
	if err := tx.QueryRow(`SELECT status, evidence_version FROM findings WHERE id=$1`, findingID).Scan(&priorFindingStatus, &priorEvidenceVersion); err != nil {
		return err
	}
	var finalStatus, verdict string
	err = tx.QueryRow(`UPDATE finding_retests SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'the agent saved no retest verdict; review the conversation and retest again' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict`, id, status, reason).Scan(&finalStatus, &verdict)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // A replay must not overwrite a later manual triage decision.
	}
	if err != nil {
		return err
	}
	// Retester downgrade propagation: "fixed" or "inconclusive" weakens a
	// deliverable finding. Record the downgrade marker + prior status (history
	// kept) and move the finding out of deliverable triage (fixed -> fixed;
	// inconclusive on confirmed -> needs_review). Other verdicts leave state.
	downgradeApplied := false
	if finalStatus == "completed" && (verdict == "fixed" || verdict == "inconclusive") {
		// F4: deliverable set is confirmed|resolved|risk_accepted|fixed; in_progress
		// is not yet delivered. A `fixed` verdict on an already-fixed finding is not
		// a downgrade; an `inconclusive` verdict on any deliverable state is.
		deliverable := priorFindingStatus == FindingConfirmed || priorFindingStatus == FindingResolved ||
			priorFindingStatus == FindingRiskAccepted || priorFindingStatus == FindingFixed
		alreadyFixed := verdict == "fixed" && priorFindingStatus == FindingFixed
		if deliverable && !alreadyFixed {
			if _, err := tx.Exec(`UPDATE finding_retests SET downgrade_applied=true, previous_finding_status=$2 WHERE id=$1`, id, priorFindingStatus); err != nil {
				return err
			}
			downgradeApplied = true
			newStatus := FindingFixed
			if verdict == "inconclusive" {
				newStatus = FindingNeedsReview
				if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingNeedsReview); err != nil {
					return err
				}
				// T100: a weakening retest resets the prior verified status so the
				// finding cannot reach a deliverable state on stale verification.
				if _, err := tx.Exec(`UPDATE findings SET verification_status=$2, verification_note=$3 WHERE id=$1`, findingID, VerificationNotAssessed, "retest inconclusive: prior verification no longer current"); err != nil {
					return err
				}
				if err := appendFindingEventTx(context.Background(), tx, FindingEvent{
					FindingID: findingID, Kind: "field_change", Actor: "retester", Field: "verification_status",
					OldValue: VerificationVerified, NewValue: VerificationNotAssessed, Note: "retest inconclusive",
				}); err != nil {
					return err
				}
			}
			if _, err := AppendRSIAudit(context.Background(), tx, RSIAuditEntry{
				Actor: "retester", Action: "finding.retest_downgrade", ObjectKind: "finding", ObjectID: fmt.Sprintf("%d", findingID),
				Reason: fmt.Sprintf("retest verdict %s", verdict),
				Before: map[string]any{"status": priorFindingStatus, "evidence_version": priorEvidenceVersion},
				After:  map[string]any{"downgrade_applied": downgradeApplied, "verdict": verdict, "new_status": newStatus},
			}); err != nil {
				return err
			}
		}
	}
	if finalStatus == "completed" && verdict == "fixed" && retestFixedPromotable(priorFindingStatus) {
		// Uses the notifying variant, sharing one set of semantics with a human changing the
		// status on the detail page.
		//
		// This used to be a bare UPDATE: the status did change when a retest judged "fixed",
		// but channels configured with on_status_change received no push at all — the status
		// changed quietly in the UI and ops only found out by opening the platform. The status
		// update and the push event must land together, and SetFindingStatusTx handles details
		// such as "record nothing when the status is unchanged" internally.
		// context.Background() is used because this whole function is old-style with no ctx
		// (d.Begin() / tx.QueryRow / tx.Exec); threading a ctx through would touch server call
		// sites and several tests, beyond the scope of this change.
		if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingFixed); err != nil {
			return err
		}
	}
	// Any completed verdict is an outcome for Loop-B lessons (fixed/reproduced
	// positives, fixed/inconclusive cautions); sync before commit so the retest
	// outcome and its lessons land together.
	if finalStatus == "completed" {
		if err := syncLessonsForFindingTx(context.Background(), tx, findingID); err != nil {
			return err
		}
	}
	// T100: a weakening (inconclusive) retest retracts lesson evidence sourced
	// from the finding and its retests (lessons with no live evidence left are
	// retired). A fixed verdict confirms the fix and keeps retest-derived caution
	// lessons, so only inconclusive downgrades retract claims.
	if finalStatus == "completed" && downgradeApplied && verdict == "inconclusive" {
		if err := retractDeletedFindingEvidenceQ(context.Background(), tx, findingID); err != nil {
			return err
		}
		nCaps, cerr := retractCapabilitiesForFindingTx(context.Background(), tx, findingID, "retest verdict inconclusive", "retester")
		if cerr != nil {
			return cerr
		}
		if nCaps > 0 {
			if _, err := tx.Exec(`INSERT INTO findings_events(finding_id,kind,actor,field,new_value,note) VALUES($1,'capability_retracted','retester','capability',$2,'retest verdict inconclusive')`, findingID, fmt.Sprintf("%d", nCaps)); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// T082: completed retest verdicts associate with injected lesson exposures
	// after commit (fixed/reproduced improved, inconclusive adverse).
	if finalStatus == "completed" {
		if outcome := retestVerdictLessonOutcome(verdict); outcome != "" {
			ref := id
			d.associateFindingLessonOutcome(context.Background(), findingID, outcome, "finding_retest", &ref, "retester", verdict == "inconclusive")
		}
	}
	return nil
}

// retestFixedPromotable reports whether a completed "fixed" retest may move a
// finding to the deliverable fixed state. Dismissed and unproven states
// (false_positive, ignored, duplicate, quarantined, needs_evidence, needs_review)
// are not promotions: the retest still records its verdict and evidence, but
// the finding's triage state stays as the operator/triager left it.
func retestFixedPromotable(priorStatus string) bool {
	switch priorStatus {
	case FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingQuarantined,
		FindingNeedsEvidence, FindingNeedsReview:
		return false
	default:
		return true
	}
}

func (d *DB) RecoverFindingRetests() error {
	_, err := d.Exec(`UPDATE finding_retests SET status='stopped', error='service restarted, retest interrupted; please start it again', finished_at=now() WHERE status IN ('pending','running')`)
	return err
}
