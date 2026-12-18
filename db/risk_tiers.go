package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Unified R0-R4 risk tiers (US6). Tiers are advisory classification metadata
// only: they never widen scope/egress, never change authorization, and never
// gate a proof/coverage decision. Findings without an explicit tier stay
// unclassified (empty) and are reported as `unclassified` - no silent mapping.

const (
	RiskTierR0 = "R0"
	RiskTierR1 = "R1"
	RiskTierR2 = "R2"
	RiskTierR3 = "R3"
	RiskTierR4 = "R4"
)

// RiskTierDefinition is the canonical tier table used by every projection.
type RiskTierDefinition struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Definition string `json:"definition"`
	Examples   string `json:"examples,omitempty"`
	Advisory   bool   `json:"advisory"`
}

// RiskTiers returns the canonical ordered R0-R4 definitions.
func RiskTiers() []RiskTierDefinition {
	return []RiskTierDefinition{
		{ID: RiskTierR0, Name: "Informational / no security impact", Definition: "Observation, hardening note, or informational disclosure with no demonstrated security consequence.", Examples: "verbose banner, missing best-practice header without exploit path", Advisory: true},
		{ID: RiskTierR1, Name: "Low impact", Definition: "Limited, hard-to-exploit, or non-sensitive impact requiring unusual preconditions.", Examples: "low-sensitivity information leak, minor misconfiguration", Advisory: true},
		{ID: RiskTierR2, Name: "Moderate impact", Definition: "Concrete security impact on a limited scope, data set, or user population, with meaningful exploitability.", Examples: "scoped IDOR on non-sensitive records, self-XSS requiring interaction", Advisory: true},
		{ID: RiskTierR3, Name: "High impact", Definition: "Serious impact such as unauthorized access to sensitive data or actions for other users, privilege escalation, or significant business-logic abuse.", Examples: "cross-tenant read/write, account takeover, stored XSS with auth bypass", Advisory: true},
		{ID: RiskTierR4, Name: "Critical impact", Definition: "Widespread or catastrophic compromise of the target, its tenants, or its credentials.", Examples: "unauthenticated RCE, mass data exfiltration, admin compromise", Advisory: true},
	}
}

// ValidRiskTier validates an explicit tier, allowing "" to clear/leave
// unclassified.
func ValidRiskTier(tier string) bool {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "", RiskTierR0, RiskTierR1, RiskTierR2, RiskTierR3, RiskTierR4:
		return true
	}
	return false
}

var ErrRiskTierInvalid = errors.New("invalid risk tier")

// applyFindingRiskTierTx applies the advisory tier change inside the caller's
// transaction, locking the finding row and recording findings_events + RSI
// audit. Repeating the same tier is a no-op (no event/audit). Callers must
// validate/normalize tier/reason where required by the public API.
func applyFindingRiskTierTx(ctx context.Context, tx *sql.Tx, findingID int64, tier, reason, actor string) (string, string, error) {
	tier = strings.ToUpper(strings.TrimSpace(tier))
	if !ValidRiskTier(tier) {
		return "", "", fmt.Errorf("%w: tier must be R0..R4 or empty", ErrRiskTierInvalid)
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 500 {
		return "", "", fmt.Errorf("%w: reason too long", ErrRiskTierInvalid)
	}
	actor = defaultActor(actor)
	var prev string
	var taskID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT risk_tier, task_id FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&prev, &taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", "", sql.ErrNoRows
		}
		return "", "", err
	}
	if prev == tier {
		return prev, prev, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET risk_tier=$2 WHERE id=$1`, findingID, tier); err != nil {
		return "", "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO findings_events(finding_id, kind, actor, field, old_value, new_value)
VALUES($1,'risk_tier',$2,'risk_tier',$3,$4)`, findingID, actor, prev, tier); err != nil {
		return "", "", err
	}
	after := map[string]any{"risk_tier": tier, "advisory_only": true}
	if taskID.Valid {
		after["task_id"] = taskID.Int64
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "finding.risk_tier.set", ObjectKind: "finding", ObjectID: fmt.Sprintf("%d", findingID), Reason: reason,
		Before: map[string]any{"risk_tier": prev}, After: after,
	}); err != nil {
		return "", "", err
	}
	return prev, tier, nil
}

// triageRiskTierReason builds the audited risk-tier reason for a triage-tool
// classification, bounded to the public SetFindingRiskTier reason limit so a
// long triage rationale cannot turn a requested valid tier into a write error.
func triageRiskTierReason(reason string) string {
	s := "set_finding_triage: " + reason
	if utf8.RuneCountInString(s) > 500 {
		s = string([]rune(s)[:500])
	}
	return s
}

// SetFindingRiskTier explicitly classifies (or clears, with "") a finding's
// advisory risk tier, recording findings_events + RSI audit.
func (d *DB) SetFindingRiskTier(ctx context.Context, findingID int64, tier, reason, actor string) (string, string, error) {
	if d == nil {
		return "", "", fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tier = strings.ToUpper(strings.TrimSpace(tier))
	if !ValidRiskTier(tier) {
		return "", "", fmt.Errorf("%w: tier must be R0..R4 or empty", ErrRiskTierInvalid)
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > 500 {
		return "", "", fmt.Errorf("%w: reason too long", ErrRiskTierInvalid)
	}
	actor = defaultActor(actor)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback() //nolint:errcheck
	prev, applied, err := applyFindingRiskTierTx(ctx, tx, findingID, tier, reason, actor)
	if err != nil {
		return "", "", err
	}
	if err := tx.Commit(); err != nil {
		return "", "", err
	}
	return prev, applied, nil
}

// SetFindingTriageWithEvidenceAndRiskTier performs the structured triage
// verdict and the optional advisory risk-tier classification in one
// transaction: a tier persistence/audit failure rolls the verdict back too,
// so triage can never commit without the requested tier.
func (d *DB) SetFindingTriageWithEvidenceAndRiskTier(ctx context.Context, id int64, status, reason string, missing []string, actor string, duplicateOf int64, riskTier string) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return d.setFindingTriageWithEvidence(ctx, id, status, reason, missing, actor, duplicateOf, riskTier, nil)
}

// SetFindingTriageWithEvidenceForColdAcceptanceAndRiskTier is the cold-
// acceptance triage path with the optional advisory tier applied atomically in
// the same transaction as the verdict/binding.
func (d *DB) SetFindingTriageWithEvidenceForColdAcceptanceAndRiskTier(ctx context.Context, id int64, status, reason string, missing []string, actor string, duplicateOf int64, expectedEvidenceVersion int64, expectedPacketHash, bindingReason, riskTier string) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return d.setFindingTriageWithEvidence(ctx, id, status, reason, missing, actor, duplicateOf, riskTier,
		&coldAcceptanceExpectation{evidenceVersion: expectedEvidenceVersion, packetHash: expectedPacketHash, reason: bindingReason})
}

// FindingRiskTier returns a finding's stored tier (empty = unclassified).
func (d *DB) FindingRiskTier(ctx context.Context, findingID int64) (string, error) {
	var tier string
	err := d.QueryRowContext(ctx, `SELECT risk_tier FROM findings WHERE id=$1`, findingID).Scan(&tier)
	if errors.Is(err, sql.ErrNoRows) {
		return "", sql.ErrNoRows
	}
	return tier, err
}

// RiskTierCounts returns finding counts per tier plus unclassified.
func (d *DB) RiskTierCounts(ctx context.Context) (map[string]int, error) {
	out := map[string]int{"unclassified": 0}
	for _, def := range RiskTiers() {
		out[def.ID] = 0
	}
	rows, err := d.QueryContext(ctx, `SELECT COALESCE(risk_tier,''), COUNT(*) FROM findings GROUP BY COALESCE(risk_tier,'')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var tier string
		var n int
		if err := rows.Scan(&tier, &n); err != nil {
			return nil, err
		}
		if tier == "" {
			out["unclassified"] += n
		} else {
			out[tier] += n
		}
	}
	return out, rows.Err()
}

// RiskTierProjection is the shared projection payload for finding/coverage/
// capability/prioritization surfaces.
type RiskTierProjection struct {
	Tiers        []RiskTierDefinition `json:"tiers"`
	Counts       map[string]int       `json:"counts"`
	AdvisoryOnly bool                 `json:"advisory_only"`
}

// RiskTierProjection returns the canonical definitions + current counts.
func (d *DB) RiskTierProjection(ctx context.Context) (RiskTierProjection, error) {
	counts, err := d.RiskTierCounts(ctx)
	if err != nil {
		return RiskTierProjection{}, err
	}
	return RiskTierProjection{Tiers: RiskTiers(), Counts: counts, AdvisoryOnly: true}, nil
}

var _ = time.Now
