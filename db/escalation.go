package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

var ErrInvalidEscalationStatus = errors.New("invalid escalation status")

// EscalationStatus tracks the post-triage chain attempt for one accepted finding.
const (
	EscalationNotEvaluated    = "not_evaluated"
	EscalationCandidateStatus = "candidate"
	EscalationRunning         = "running"
	EscalationEscalated       = "escalated"
	EscalationNotEscalatable  = "not_escalatable"
	EscalationNeedsEvidence   = "needs_evidence"
)

func ValidEscalationStatus(s string) bool {
	switch s {
	case EscalationNotEvaluated, EscalationCandidateStatus, EscalationRunning,
		EscalationEscalated, EscalationNotEscalatable, EscalationNeedsEvidence:
		return true
	}
	return false
}

// ErrInvalidEscalationParent is returned when an escalation names itself (or a
// zero finding) as its parent finding (DB-21).
var ErrInvalidEscalationParent = errors.New("escalation parent finding must differ from the finding itself")

// ErrEscalationTransitionRefused is returned when a status transition is not
// in the guard table (DB-21), e.g. resurrecting an already-escalated record.
var ErrEscalationTransitionRefused = errors.New("escalation status transition refused")

// escalationTransitionAllowed is the DB-21 guard table. `escalated` is
// terminal (the chain attempt concluded; a new attempt is a new record flow,
// not a resurrection). `not_escalatable -> candidate` is the deliberate
// reopen-for-new-capability path (ReopenEscalationsForNewCapability).
func escalationTransitionAllowed(from, to string) bool {
	switch from {
	case EscalationNotEvaluated:
		switch to {
		case EscalationCandidateStatus, EscalationNotEscalatable, EscalationNeedsEvidence:
			return true
		}
	case EscalationCandidateStatus:
		switch to {
		case EscalationRunning, EscalationNeedsEvidence, EscalationNotEscalatable, EscalationEscalated:
			return true
		}
	case EscalationRunning:
		switch to {
		case EscalationEscalated, EscalationNeedsEvidence, EscalationCandidateStatus, EscalationNotEscalatable:
			return true
		}
	case EscalationNeedsEvidence:
		switch to {
		case EscalationCandidateStatus, EscalationRunning, EscalationNotEscalatable, EscalationEscalated:
			return true
		}
	case EscalationNotEscalatable:
		return to == EscalationCandidateStatus
	case EscalationEscalated:
		return false
	}
	return false
}

type FindingEscalation struct {
	FindingID        int64     `json:"finding_id"`
	Status           string    `json:"status"`
	Hypothesis       string    `json:"hypothesis"`
	ParentFinding    int64     `json:"parent_finding,omitempty"`
	FromSeverity     string    `json:"from_severity,omitempty"`
	ReportVersion    int64     `json:"report_version"`
	Model            string    `json:"model,omitempty"`
	PromptVersion    string    `json:"prompt_version,omitempty"`
	Evidence         string    `json:"evidence,omitempty"`
	Result           string    `json:"result,omitempty"`
	ProposedSeverity string    `json:"proposed_severity,omitempty"`
	ProposedReport   string    `json:"proposed_report,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

const escalationCols = `finding_id,status,hypothesis,COALESCE(parent_finding,0),from_severity,report_version,model,prompt_version,evidence,result,proposed_severity,proposed_report,created_at,updated_at`

const escalationColsE = `e.finding_id,e.status,e.hypothesis,COALESCE(e.parent_finding,0),e.from_severity,e.report_version,e.model,e.prompt_version,e.evidence,e.result,e.proposed_severity,e.proposed_report,e.created_at,e.updated_at`

func scanEscalation(sc interface{ Scan(...any) error }) (*FindingEscalation, error) {
	e := &FindingEscalation{}
	err := sc.Scan(&e.FindingID, &e.Status, &e.Hypothesis, &e.ParentFinding, &e.FromSeverity,
		&e.ReportVersion, &e.Model, &e.PromptVersion, &e.Evidence, &e.Result,
		&e.ProposedSeverity, &e.ProposedReport, &e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return e, nil
}

// UpsertFindingEscalation writes one escalation record. Updates are partial:
// empty incoming text/zero metadata preserves the stored value, so a worker
// proposal or triager confirmation cannot erase the parent, hypothesis, or
// proposed report/severity recorded by an earlier stage. Status changes obey
// escalationTransitionAllowed; in particular, terminal escalated rows cannot
// be downgraded by a retriage or confirmation write.
func (d *DB) UpsertFindingEscalation(e *FindingEscalation) error {
	if e == nil || e.FindingID <= 0 {
		return ErrFindingNotFound
	}
	// DB-21: a finding can never be its own escalation parent (the schema
	// CHECK enforces it too; reject here so the error is meaningful).
	if e.ParentFinding == e.FindingID {
		return ErrInvalidEscalationParent
	}
	if e.Status != "" && !ValidEscalationStatus(e.Status) {
		return ErrInvalidEscalationStatus
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit

	existing, err := scanEscalation(tx.QueryRow(`SELECT `+escalationCols+` FROM finding_escalations WHERE finding_id=$1 FOR UPDATE`, e.FindingID))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if errors.Is(err, sql.ErrNoRows) {
		existing = nil
	}

	merged := *e
	if existing != nil {
		if merged.Status == "" {
			merged.Status = existing.Status
		} else if merged.Status != existing.Status && !escalationTransitionAllowed(existing.Status, merged.Status) {
			return ErrEscalationTransitionRefused
		}
		if strings.TrimSpace(merged.Hypothesis) == "" {
			merged.Hypothesis = existing.Hypothesis
		}
		if merged.ParentFinding == 0 {
			merged.ParentFinding = existing.ParentFinding
		}
		if strings.TrimSpace(merged.FromSeverity) == "" {
			merged.FromSeverity = existing.FromSeverity
		}
		if merged.ReportVersion == 0 {
			merged.ReportVersion = existing.ReportVersion
		}
		if strings.TrimSpace(merged.Model) == "" {
			merged.Model = existing.Model
		}
		if strings.TrimSpace(merged.PromptVersion) == "" {
			merged.PromptVersion = existing.PromptVersion
		}
		if strings.TrimSpace(merged.Evidence) == "" {
			merged.Evidence = existing.Evidence
		}
		if strings.TrimSpace(merged.Result) == "" {
			merged.Result = existing.Result
		}
		if strings.TrimSpace(merged.ProposedSeverity) == "" {
			merged.ProposedSeverity = existing.ProposedSeverity
		}
		if strings.TrimSpace(merged.ProposedReport) == "" {
			merged.ProposedReport = existing.ProposedReport
		}
	} else if merged.Status == "" {
		merged.Status = EscalationNotEvaluated
	}
	if !ValidEscalationStatus(merged.Status) {
		return ErrInvalidEscalationStatus
	}

	_, err = tx.Exec(`
INSERT INTO finding_escalations(finding_id,status,hypothesis,parent_finding,from_severity,report_version,model,prompt_version,evidence,result,proposed_severity,proposed_report)
VALUES($1,$2,$3,NULLIF($4,0),$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (finding_id) DO UPDATE SET
 status=$2, hypothesis=$3, parent_finding=NULLIF($4,0),
 from_severity=$5, report_version=$6,
 model=$7, prompt_version=$8,
 evidence=$9, result=$10,
 proposed_severity=$11, proposed_report=$12, updated_at=now()`,
		merged.FindingID, merged.Status, merged.Hypothesis, merged.ParentFinding, merged.FromSeverity, merged.ReportVersion,
		merged.Model, merged.PromptVersion, merged.Evidence, merged.Result, merged.ProposedSeverity, merged.ProposedReport)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	e.Status, e.Hypothesis, e.ParentFinding, e.FromSeverity = merged.Status, merged.Hypothesis, merged.ParentFinding, merged.FromSeverity
	e.ReportVersion, e.Model, e.PromptVersion, e.Evidence = merged.ReportVersion, merged.Model, merged.PromptVersion, merged.Evidence
	e.Result, e.ProposedSeverity, e.ProposedReport = merged.Result, merged.ProposedSeverity, merged.ProposedReport
	return nil
}

func (d *DB) SetFindingEscalationStatus(findingID int64, status, result string) error {
	if !ValidEscalationStatus(status) {
		return ErrInvalidEscalationStatus
	}
	// DB-21: read the current status, apply the transition guard table, and
	// update conditionally on the status we read. A missing escalation row
	// (0 rows affected) is an error now, not a silent no-op.
	var current string
	err := d.QueryRow(`SELECT status FROM finding_escalations WHERE finding_id=$1`, findingID).Scan(&current)
	if err == sql.ErrNoRows {
		return ErrFindingNotFound
	}
	if err != nil {
		return err
	}
	if current != status && !escalationTransitionAllowed(current, status) {
		return ErrEscalationTransitionRefused
	}
	res, err := d.Exec(`UPDATE finding_escalations SET status=$2,result=$3,updated_at=now() WHERE finding_id=$1 AND status=$4`, findingID, status, result, current)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrEscalationTransitionRefused
	}
	return nil
}

// ReopenEscalationsForNewCapability unlocks up to maxReopen non-critical findings on
// taskID that were previously marked not_escalatable when a genuinely new verified
// capability is acquired (breaking the one-shot not_escalatable lock so newly discovered
// second primitives can chain onto earlier Low/Medium/High findings).
func (d *DB) ReopenEscalationsForNewCapability(taskID int64, capabilitySummary string, maxReopen int) (int, error) {
	if d == nil || taskID <= 0 || strings.TrimSpace(capabilitySummary) == "" {
		return 0, nil
	}
	if maxReopen <= 0 || maxReopen > 5 {
		maxReopen = 3
	}
	marker := "[new capability] " + strings.TrimSpace(capabilitySummary)
	res, err := d.Exec(`
UPDATE finding_escalations e
SET status = $2,
    hypothesis = CASE
      WHEN e.hypothesis = '' THEN $3
      WHEN position($3 in e.hypothesis) > 0 THEN e.hypothesis
      ELSE e.hypothesis || E'\n' || $3
    END,
    result = 'Reopened for cross-primitive chaining after new verified capability was acquired.',
    updated_at = now()
WHERE e.finding_id IN (
  SELECT fe.finding_id
  FROM finding_escalations fe
  JOIN findings f ON f.id = fe.finding_id
  WHERE f.task_id = $1
    AND fe.status = $4
    AND LOWER(COALESCE(f.severity, '')) <> 'critical'
    AND position($3 in COALESCE(fe.hypothesis, '')) = 0
  ORDER BY fe.updated_at ASC
  LIMIT $5
)`, taskID, EscalationCandidateStatus, marker, EscalationNotEscalatable, maxReopen)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (d *DB) GetFindingEscalation(findingID int64) (*FindingEscalation, error) {
	e, err := scanEscalation(d.QueryRow(`SELECT `+escalationCols+` FROM finding_escalations WHERE finding_id=$1`, findingID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return e, err
}

// EscalationForNode resolves a finding node to its escalation record.
func (d *DB) EscalationForNode(nodeID int64) (*FindingEscalation, error) {
	fid, err := d.FindingIDByNodeID(nodeID)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return d.GetFindingEscalation(fid)
}

// EscalationCandidates returns accepted findings with an escalation attempt
// pending or needing evidence, newest first.
func (d *DB) EscalationCandidates(taskID int64, limit int) ([]*FindingEscalation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT `+escalationColsE+` FROM finding_escalations e
		JOIN findings f ON f.id=e.finding_id
		WHERE f.task_id=$1 AND e.status IN ('candidate','running','needs_evidence')
		ORDER BY e.updated_at DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*FindingEscalation
	for rows.Next() {
		e, err := scanEscalation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EscalationByNode returns escalation records for a task's finding nodes.
func (d *DB) EscalationByNode(taskID int64) (map[int64]*FindingEscalation, error) {
	rows, err := d.Query(`SELECT f.node_id, `+escalationCols+` FROM finding_escalations e JOIN findings f ON f.id=e.finding_id WHERE f.task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*FindingEscalation{}
	for rows.Next() {
		var nodeID int64
		e := &FindingEscalation{}
		if err := rows.Scan(&nodeID, &e.FindingID, &e.Status, &e.Hypothesis, &e.ParentFinding, &e.FromSeverity,
			&e.ReportVersion, &e.Model, &e.PromptVersion, &e.Evidence, &e.Result,
			&e.ProposedSeverity, &e.ProposedReport, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		out[nodeID] = e
	}
	return out, rows.Err()
}

// EscalationCandidate is the planner-facing view: one accepted finding with a
// pending escalation hypothesis.
type EscalationCandidate struct {
	FindingID    int64  `json:"finding_id"`
	NodeID       int64  `json:"node_id"`
	Severity     string `json:"severity"`
	Status       string `json:"status"`
	Hypothesis   string `json:"hypothesis"`
	FromSeverity string `json:"from_severity"`
}

// EscalationCandidatesForExploration returns candidates for the planner.
func (d *DB) EscalationCandidatesForExploration(expID int64, limit int) ([]*EscalationCandidate, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT e.finding_id, COALESCE(f.node_id,0), f.severity, e.status, e.hypothesis, e.from_severity
		FROM finding_escalations e
		JOIN findings f ON f.id=e.finding_id
		JOIN tasks t ON t.id=f.task_id
		WHERE t.exploration_id=$1 AND e.status IN ('candidate','running','needs_evidence')
		ORDER BY e.updated_at DESC LIMIT $2`, expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EscalationCandidate
	for rows.Next() {
		c := &EscalationCandidate{}
		if err := rows.Scan(&c.FindingID, &c.NodeID, &c.Severity, &c.Status, &c.Hypothesis, &c.FromSeverity); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// EscalationByNodeForExploration maps finding node ids to escalation records.
func (d *DB) EscalationByNodeForExploration(expID int64) (map[int64]*FindingEscalation, error) {
	rows, err := d.Query(`SELECT f.node_id, `+escalationColsE+`
		FROM finding_escalations e
		JOIN findings f ON f.id=e.finding_id
		JOIN tasks t ON t.id=f.task_id
		WHERE t.exploration_id=$1`, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*FindingEscalation{}
	for rows.Next() {
		var nodeID int64
		e := &FindingEscalation{}
		if err := rows.Scan(&nodeID, &e.FindingID, &e.Status, &e.Hypothesis, &e.ParentFinding, &e.FromSeverity,
			&e.ReportVersion, &e.Model, &e.PromptVersion, &e.Evidence, &e.Result,
			&e.ProposedSeverity, &e.ProposedReport, &e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		out[nodeID] = e
	}
	return out, rows.Err()
}

// EscalationMetrics is the rollout measurement for one task.
type EscalationMetrics struct {
	Total          int `json:"total"`
	Candidates     int `json:"candidates"`
	Running        int `json:"running"`
	Escalated      int `json:"escalated"`
	NotEscalatable int `json:"not_escalatable"`
	NeedsEvidence  int `json:"needs_evidence"`
}

func (d *DB) EscalationMetrics(taskID int64) (EscalationMetrics, error) {
	var m EscalationMetrics
	err := d.QueryRow(`SELECT count(*),
		count(*) FILTER (WHERE e.status='candidate'),
		count(*) FILTER (WHERE e.status='running'),
		count(*) FILTER (WHERE e.status='escalated'),
		count(*) FILTER (WHERE e.status='not_escalatable'),
		count(*) FILTER (WHERE e.status='needs_evidence')
		FROM finding_escalations e JOIN findings f ON f.id=e.finding_id
		WHERE f.task_id=$1`, taskID).Scan(&m.Total, &m.Candidates, &m.Running, &m.Escalated, &m.NotEscalatable, &m.NeedsEvidence)
	return m, err
}
