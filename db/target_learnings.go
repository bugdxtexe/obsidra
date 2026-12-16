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

// Learning kinds admitted into evidence-gated target memory.
const (
	LearningKindFact            = "fact"
	LearningKindSetupRecipe     = "setup_recipe"
	LearningKindTriedDeadEnd    = "tried_dead_end"
	LearningKindProvenPrimitive = "proven_primitive"
)

// DeathCondition defines the machine-checkable condition under which a target
// learning expires automatically when contradicting traffic is observed.
type DeathCondition struct {
	Host            string `json:"host,omitempty"`
	Method          string `json:"method,omitempty"`
	PathPrefix      string `json:"path_prefix,omitempty"`
	ExpectedStatus  int    `json:"expected_status,omitempty"`
	ContradictCodes []int  `json:"contradict_status_codes,omitempty"`
	MustContain     string `json:"must_contain,omitempty"`
	MustNotContain  string `json:"must_not_contain,omitempty"`
}

// TargetLearning is one single-line, evidence-gated piece of target memory
// admitted only when backed by a recorded traffic exchange (and a working control
// exchange for recipes and primitives). It expires automatically when its
// DeathCondition fires.
type TargetLearning struct {
	ID                  int64          `json:"id"`
	TaskID              int64          `json:"task_id"`
	Host                string         `json:"host"`
	Kind                string         `json:"kind"`
	Line                string         `json:"line"`
	EvidenceExchangeID  string         `json:"evidence_exchange_id"`
	ControlExchangeID   string         `json:"control_exchange_id,omitempty"`
	DeathCondition      DeathCondition `json:"death_condition"`
	Status              string         `json:"status"` // active | expired
	ExpiredReason       string         `json:"expired_reason,omitempty"`
	ExpiredByExchangeID string         `json:"expired_by_exchange_id,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
	ExpiredAt           *time.Time     `json:"expired_at,omitempty"`
	ScopeKind           string         `json:"scope_kind,omitempty"`
	CompanyID           int64          `json:"company_id,omitempty"`
	ProgramID           int64          `json:"program_id,omitempty"`
}

// ObservedExchangeSignal is the compact HTTP response fact evaluated against
// active DeathConditions.
type ObservedExchangeSignal struct {
	ExchangeID  string
	Host        string
	Method      string
	Path        string
	StatusCode  int
	BodySnippet string
}

// ValidateLearningAdmission enforces the hard code-owned admission contract:
//  1. Single-line concise statement (no multi-paragraph prose or opinions).
//  2. Valid kind (fact, setup_recipe, tried_dead_end, proven_primitive).
//  3. Mandatory non-empty EvidenceExchangeID (caller must verify it exists in traffic).
//  4. Mandatory ControlExchangeID for setup_recipe and proven_primitive.
//  5. Non-empty machine-checkable DeathCondition (must specify at least host/path_prefix
//     plus an expected_status, contradict_status_codes, must_contain, or must_not_contain).
func ValidateLearningAdmission(l TargetLearning) error {
	if l.TaskID <= 0 {
		return errors.New("target_learning: task_id must be positive")
	}
	switch strings.TrimSpace(l.ScopeKind) {
	case "", LearningScopeTask:
	case LearningScopeCompany:
		if l.CompanyID <= 0 {
			return errors.New("target_learning: company scope requires company_id")
		}
	case LearningScopeProgram:
		if l.ProgramID <= 0 {
			return errors.New("target_learning: program scope requires program_id")
		}
	default:
		return fmt.Errorf("target_learning: invalid scope_kind %q", l.ScopeKind)
	}
	if strings.TrimSpace(l.Host) == "" {
		return errors.New("target_learning: host is required")
	}
	switch l.Kind {
	case LearningKindFact, LearningKindSetupRecipe, LearningKindTriedDeadEnd, LearningKindProvenPrimitive:
	default:
		return fmt.Errorf("target_learning: invalid kind %q (must be fact, setup_recipe, tried_dead_end, or proven_primitive)", l.Kind)
	}
	line := strings.TrimSpace(l.Line)
	if line == "" {
		return errors.New("target_learning: line is required")
	}
	if strings.ContainsAny(line, "\r\n") {
		return errors.New("target_learning: line must be a single line (no newlines)")
	}
	if len(line) > 320 {
		return errors.New("target_learning: line exceeds 320 characters; keep learnings single-line and atomic")
	}
	if strings.TrimSpace(l.EvidenceExchangeID) == "" {
		return errors.New("target_learning: evidence_exchange_id is required; agents may only learn from recorded evidence, never opinion")
	}
	if (l.Kind == LearningKindSetupRecipe || l.Kind == LearningKindProvenPrimitive) && strings.TrimSpace(l.ControlExchangeID) == "" {
		return fmt.Errorf("target_learning: %s requires control_exchange_id proving a working control baseline", l.Kind)
	}
	if strings.TrimSpace(l.ControlExchangeID) != "" && strings.EqualFold(strings.TrimSpace(l.ControlExchangeID), strings.TrimSpace(l.EvidenceExchangeID)) {
		return errors.New("target_learning: control_exchange_id must be distinct from evidence_exchange_id")
	}
	dc := l.DeathCondition
	hasMatcher := dc.ExpectedStatus > 0 || len(dc.ContradictCodes) > 0 ||
		strings.TrimSpace(dc.MustContain) != "" || strings.TrimSpace(dc.MustNotContain) != ""
	if !hasMatcher {
		return errors.New("target_learning: death_condition must specify expected_status, contradict_status_codes, must_contain, or must_not_contain so stale memory can expire")
	}
	return nil
}

// EvaluateDeathCondition checks whether a newly observed HTTP exchange contradicts
// a learning's death condition. Returns (true, reason) when the learning must expire.
func EvaluateDeathCondition(l TargetLearning, obs ObservedExchangeSignal) (bool, string) {
	if l.Status == "expired" || obs.ExchangeID == "" || obs.ExchangeID == l.EvidenceExchangeID {
		return false, ""
	}
	dc := l.DeathCondition
	targetHost := strings.ToLower(strings.TrimSpace(dc.Host))
	if targetHost == "" {
		targetHost = strings.ToLower(strings.TrimSpace(l.Host))
	}
	if targetHost != "" && !strings.EqualFold(strings.TrimSpace(obs.Host), targetHost) {
		return false, ""
	}
	if m := strings.ToUpper(strings.TrimSpace(dc.Method)); m != "" && !strings.EqualFold(strings.TrimSpace(obs.Method), m) {
		return false, ""
	}
	if p := strings.TrimSpace(dc.PathPrefix); p != "" && !strings.HasPrefix(obs.Path, p) {
		return false, ""
	}
	if dc.ExpectedStatus > 0 && obs.StatusCode > 0 && obs.StatusCode != dc.ExpectedStatus {
		return true, fmt.Sprintf("expected HTTP %d on %s %s, observed HTTP %d in exchange %s",
			dc.ExpectedStatus, obs.Method, obs.Path, obs.StatusCode, obs.ExchangeID)
	}
	for _, bad := range dc.ContradictCodes {
		if bad > 0 && obs.StatusCode == bad {
			return true, fmt.Sprintf("contradicting HTTP %d observed on %s %s in exchange %s",
				obs.StatusCode, obs.Method, obs.Path, obs.ExchangeID)
		}
	}
	if needle := strings.TrimSpace(dc.MustContain); needle != "" && obs.BodySnippet != "" {
		if !strings.Contains(obs.BodySnippet, needle) {
			return true, fmt.Sprintf("required marker %q absent on %s %s in exchange %s",
				needle, obs.Method, obs.Path, obs.ExchangeID)
		}
	}
	if forbidden := strings.TrimSpace(dc.MustNotContain); forbidden != "" && obs.BodySnippet != "" {
		if strings.Contains(obs.BodySnippet, forbidden) {
			return true, fmt.Sprintf("contradicting marker %q observed on %s %s in exchange %s",
				forbidden, obs.Method, obs.Path, obs.ExchangeID)
		}
	}
	return false, ""
}

// AdmitTargetLearning validates and persists one evidence-gated target learning.
func (d *DB) AdmitTargetLearning(ctx context.Context, l TargetLearning) (TargetLearning, error) {
	if err := ValidateLearningAdmission(l); err != nil {
		return TargetLearning{}, err
	}
	l.Host = strings.ToLower(strings.TrimSpace(l.Host))
	l.ScopeKind = strings.ToLower(strings.TrimSpace(l.ScopeKind))
	if l.ScopeKind == "" {
		l.ScopeKind = LearningScopeTask
	}
	l.Line = strings.TrimSpace(l.Line)
	l.EvidenceExchangeID = strings.TrimSpace(l.EvidenceExchangeID)
	l.ControlExchangeID = strings.TrimSpace(l.ControlExchangeID)
	if l.DeathCondition.Host == "" {
		l.DeathCondition.Host = l.Host
	}
	dcRaw, err := json.Marshal(l.DeathCondition)
	if err != nil {
		return TargetLearning{}, err
	}
	// Task scope stays task-only; task-scope rows still record the owning task's
	// company for provenance/backfill parity, never widening selection.
	var taskCompany sql.NullInt64
	if l.ScopeKind == LearningScopeTask {
		// F4: company provenance comes from task_scope (tasks.company_id is legacy
		// and unpopulated for real tasks); selection below uses task_scope too.
		_ = d.QueryRowContext(ctx, `SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL ORDER BY id LIMIT 1`, l.TaskID).Scan(&taskCompany)
		if taskCompany.Valid {
			l.CompanyID = taskCompany.Int64
		}
	}
	err = d.QueryRowContext(ctx, `
INSERT INTO target_learnings (task_id, host, kind, line, evidence_exchange_id, control_exchange_id, death_condition, status, scope_kind, company_id, program_id)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, 'active', $8, NULLIF($9,0), NULLIF($10,0))
RETURNING id, status, created_at`,
		l.TaskID, l.Host, l.Kind, l.Line, l.EvidenceExchangeID, l.ControlExchangeID, string(dcRaw), l.ScopeKind, l.CompanyID, l.ProgramID,
	).Scan(&l.ID, &l.Status, &l.CreatedAt)
	return l, err
}

// ListActiveTargetLearnings returns non-expired single-line learnings for a task (optionally filtered by host/kind).
func (d *DB) ListActiveTargetLearnings(ctx context.Context, taskID int64, host, kind string, limit int) ([]TargetLearning, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `
SELECT id, task_id, host, kind, line, evidence_exchange_id, control_exchange_id,
       COALESCE(death_condition, '{}'::jsonb), status, expired_reason, expired_by_exchange_id, created_at, expired_at,
       scope_kind, COALESCE(company_id,0), COALESCE(program_id,0)
FROM target_learnings l
WHERE status = 'active' AND (
    (scope_kind = 'task' AND task_id = $1)
    OR (scope_kind = 'company' AND company_id IS NOT NULL AND company_id IN (
        SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL))
    OR (scope_kind = 'program' AND program_id IS NOT NULL AND program_id IN (
        SELECT id FROM bounty_programs WHERE company_id IN (
            SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL)
        UNION
        SELECT cp.program_id FROM company_programs cp WHERE cp.company_id IN (
            SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL)
    ))
)`
	args := []any{taskID}
	idx := 2
	if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
		query += fmt.Sprintf(" AND host = $%d", idx)
		args = append(args, h)
		idx++
	}
	if k := strings.TrimSpace(kind); k != "" {
		query += fmt.Sprintf(" AND kind = $%d", idx)
		args = append(args, k)
		idx++
	}
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", idx)
	args = append(args, limit)

	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetLearning
	dec := decodeDiscarder{op: "ListActiveTargetLearnings death_condition"}
	for rows.Next() {
		var l TargetLearning
		var dcRaw []byte
		if err := rows.Scan(&l.ID, &l.TaskID, &l.Host, &l.Kind, &l.Line, &l.EvidenceExchangeID,
			&l.ControlExchangeID, &dcRaw, &l.Status, &l.ExpiredReason, &l.ExpiredByExchangeID,
			&l.CreatedAt, &l.ExpiredAt, &l.ScopeKind, &l.CompanyID, &l.ProgramID); err != nil {
			return nil, err
		}
		if len(dcRaw) > 0 {
			dec.note(json.Unmarshal(dcRaw, &l.DeathCondition))
		}
		out = append(out, l)
	}
	dec.flush()
	return out, rows.Err()
}

// ExpireTargetLearningsAgainst evaluates a batch of newly observed HTTP exchanges
// against every active learning for the task and expires any learning whose death
// condition fired. Returns the count of newly expired learnings.
func (d *DB) ExpireTargetLearningsAgainst(ctx context.Context, taskID int64, observations []ObservedExchangeSignal) (int, error) {
	if len(observations) == 0 {
		return 0, nil
	}
	active, err := d.ListActiveTargetLearnings(ctx, taskID, "", "", 200)
	if err != nil || len(active) == 0 {
		return 0, err
	}
	expired := 0
	for _, l := range active {
		for _, obs := range observations {
			if dead, reason := EvaluateDeathCondition(l, obs); dead {
				res, uerr := d.ExecContext(ctx, `
UPDATE target_learnings
SET status = 'expired', expired_reason = $1, expired_by_exchange_id = $2, expired_at = now()
WHERE id = $3 AND status = 'active'`, reason, obs.ExchangeID, l.ID)
				if uerr == nil {
					if n, _ := res.RowsAffected(); n > 0 {
						expired++
					}
				}
				break
			}
		}
	}
	return expired, nil
}
