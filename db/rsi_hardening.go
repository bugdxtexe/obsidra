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
)

// Cold-review evidence binding + invalidation (US6). Acceptance records the
// finding's evidence_version and a deterministic packet hash; later evidence /
// packet changes invalidate the binding (valid=false) until cold review is
// repeated. Findings accepted before this feature (bound version 0) are flagged
// legacy_unbound, never silently treated as accepted.

const coldAcceptancePacketVersion = "cold-packet-v1"

// ColdAcceptanceBinding is the acceptance binding view for one finding.
type ColdAcceptanceBinding struct {
	FindingID              int64      `json:"finding_id"`
	EvidenceVersion        int64      `json:"evidence_version"`
	CurrentEvidenceVersion int64      `json:"current_evidence_version"`
	PacketHash             string     `json:"packet_hash"`
	CurrentPacketHash      string     `json:"current_packet_hash,omitempty"`
	AcceptedAt             *time.Time `json:"accepted_at,omitempty"`
	Valid                  bool       `json:"valid"`
	Legacy                 bool       `json:"legacy_unbound"`
	Reason                 string     `json:"reason,omitempty"`
}

func coldPacketHash(f *DBFinding) string {
	if f == nil {
		return ""
	}
	// F5 (slice-6 review): length-prefixed encoding makes boundaries injective so
	// summary/evidence/report boundary shifts cannot collide.
	fields := []string{
		coldAcceptancePacketVersion, fmt.Sprint(f.ID), fmt.Sprint(f.EvidenceVersion), fmt.Sprint(f.ReportEvidenceVersion),
		f.Status, f.Severity, f.VulnClass, f.Summary, f.Evidence, f.Report,
	}
	var b strings.Builder
	for _, field := range fields {
		fmt.Fprintf(&b, "%d:%s;", len(field), field)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// ColdAcceptancePacketHash computes the deterministic current packet hash for a
// finding (exposed for operators/tests to bind an acceptance).
func (d *DB) ColdAcceptancePacketHash(ctx context.Context, findingID int64) (hash string, evidenceVersion int64, err error) {
	f, err := d.GetFinding(findingID)
	if err != nil || f == nil {
		return "", 0, err
	}
	return coldPacketHash(f), f.EvidenceVersion, nil
}

func (d *DB) getColdBindingQ(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, findingID int64) (ColdAcceptanceBinding, error) {
	var b ColdAcceptanceBinding
	var hash string
	var accepted sql.NullTime
	err := q.QueryRowContext(ctx, `SELECT cold_accepted_evidence_version, COALESCE(cold_accepted_packet_hash,''), cold_accepted_at FROM findings WHERE id=$1`, findingID).
		Scan(&b.EvidenceVersion, &hash, &accepted)
	if err != nil {
		return b, err
	}
	b.FindingID = findingID
	b.PacketHash = hash
	if accepted.Valid {
		t := accepted.Time
		b.AcceptedAt = &t
	}
	return b, nil
}

// loadColdPacketFindingTx locks the finding row and loads the fields that make
// up the deterministic acceptance packet hash. Every acceptance decision reads
// these fields under the same row lock before comparing cold-review coverage, so
// a slower cold reader cannot stamp an older verdict onto a newer packet.
func loadColdPacketFindingTx(ctx context.Context, tx *sql.Tx, findingID int64) (*DBFinding, error) {
	f := &DBFinding{ID: findingID}
	err := tx.QueryRowContext(ctx, `SELECT evidence_version, COALESCE(report_evidence_version,0),
COALESCE(status,''), COALESCE(severity,''), COALESCE(vulnclass,''), COALESCE(summary,''),
COALESCE(evidence,''), COALESCE(report,'')
FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(
		&f.EvidenceVersion, &f.ReportEvidenceVersion, &f.Status, &f.Severity,
		&f.VulnClass, &f.Summary, &f.Evidence, &f.Report)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func coldDetailsVersion(raw any) int64 {
	switch v := raw.(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	default:
		return 0
	}
}

func coldVerdictPasses(role, verdict string) bool {
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	switch role {
	case ColdRoleValidator, ColdRoleComponentOwner:
		return verdict == "accept"
	case ColdRoleSecondAccountReplay:
		switch verdict {
		case "replay_stable", "replay_ok", "poc_verified":
			return true
		}
	}
	return false
}

// coldReviewsCoverPacketTx requires the newest verdict for each of the three
// cold roles to be a passing verdict recorded against the exact current
// evidence_version and acceptance packet hash. Historical/stale rows (including
// legacy rows with no packet identity) never satisfy a binding.
func coldReviewsCoverPacketTx(ctx context.Context, tx *sql.Tx, f *DBFinding, currentHash string) error {
	rows, err := tx.QueryContext(ctx, `SELECT role, verdict, COALESCE(details,'{}'::jsonb)
FROM finding_cold_reviews WHERE finding_id=$1 ORDER BY id DESC`, f.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	type verdictRow struct {
		verdict string
		details map[string]any
	}
	latest := map[string]verdictRow{}
	for rows.Next() {
		var role, verdict string
		var raw []byte
		if err := rows.Scan(&role, &verdict, &raw); err != nil {
			return err
		}
		if _, seen := latest[role]; seen {
			continue
		}
		var details map[string]any
		if len(raw) > 0 {
			if uerr := json.Unmarshal(raw, &details); uerr != nil {
				// An unreadable review cannot prove coverage; treat it as stale.
				details = nil
			}
		}
		latest[role] = verdictRow{verdict: verdict, details: details}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, role := range []string{ColdRoleValidator, ColdRoleComponentOwner, ColdRoleSecondAccountReplay} {
		row, ok := latest[role]
		if !ok {
			return fmt.Errorf("%w: cold review does not cover current packet: missing %s", ErrCriticInvalid, role)
		}
		if row.details == nil {
			return fmt.Errorf("%w: cold review %s has no packet identity; re-review required", ErrCriticInvalid, role)
		}
		ev := coldDetailsVersion(row.details["evidence_version"])
		hash, _ := row.details["acceptance_packet_hash"].(string)
		if ev != f.EvidenceVersion || hash == "" || hash != currentHash {
			return fmt.Errorf("%w: cold review %s does not cover current packet (reviewed evidence_version=%d packet=%q, current evidence_version=%d)",
				ErrCriticInvalid, role, ev, hash, f.EvidenceVersion)
		}
		if !coldVerdictPasses(role, row.verdict) {
			return fmt.Errorf("%w: latest cold review %s verdict %q is not accepting for current packet", ErrCriticInvalid, role, row.verdict)
		}
	}
	return nil
}

// writeColdAcceptanceBindingTx persists a binding inside the acceptance
// transaction. f is the finding as it will exist after that transaction's
// changes (for triage acceptance its status is the new accepted status).
func writeColdAcceptanceBindingTx(ctx context.Context, tx *sql.Tx, f *DBFinding, hash, actor, reason string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET cold_accepted_evidence_version=$2, cold_accepted_packet_hash=$3, cold_accepted_at=now() WHERE id=$1`, f.ID, f.EvidenceVersion, hash); err != nil {
		return err
	}
	_, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "finding.cold_acceptance.bind", ObjectKind: "finding", ObjectID: fmt.Sprintf("%d", f.ID), Reason: strings.TrimSpace(reason),
		Before: map[string]any{"bound": false}, After: map[string]any{"evidence_version": f.EvidenceVersion, "packet_hash": hash},
	})
	return err
}

// RecordColdAcceptanceBinding binds a finding's current evidence_version and
// packet hash after a successful cold review (operator/acceptance). Requires a
// passing validator, component-owner and clean-replay verdict for the exact
// current evidence_version + packet hash; stale/rejecting/legacy rows fail
// closed.
func (d *DB) RecordColdAcceptanceBinding(ctx context.Context, findingID int64, actor, reason string) (ColdAcceptanceBinding, error) {
	if d == nil {
		return ColdAcceptanceBinding{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return ColdAcceptanceBinding{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	f, err := loadColdPacketFindingTx(ctx, tx, findingID)
	if err != nil {
		return ColdAcceptanceBinding{}, err
	}
	hash := coldPacketHash(f)
	if err := coldReviewsCoverPacketTx(ctx, tx, f, hash); err != nil {
		return ColdAcceptanceBinding{}, err
	}
	if err := writeColdAcceptanceBindingTx(ctx, tx, f, hash, actor, reason); err != nil {
		return ColdAcceptanceBinding{}, err
	}
	if err := tx.Commit(); err != nil {
		return ColdAcceptanceBinding{}, err
	}
	return d.GetColdAcceptanceBinding(ctx, findingID)
}

// GetColdAcceptanceBinding returns the binding + live validity against the
// finding's current evidence version and packet hash. Accepted findings without
// a binding are flagged Legacy=true, Valid=false.
func (d *DB) GetColdAcceptanceBinding(ctx context.Context, findingID int64) (ColdAcceptanceBinding, error) {
	if d == nil {
		return ColdAcceptanceBinding{}, fmt.Errorf("no database")
	}
	f, err := d.GetFinding(findingID)
	if err != nil {
		return ColdAcceptanceBinding{}, err
	}
	if f == nil {
		return ColdAcceptanceBinding{}, sql.ErrNoRows
	}
	b, err := d.getColdBindingQ(ctx, d, findingID)
	if err != nil {
		return b, err
	}
	b.CurrentEvidenceVersion = f.EvidenceVersion
	b.CurrentPacketHash = coldPacketHash(f)
	// An accepted binding at evidence_version 0 is valid when accepted_at is set;
	// legacy_unbound is specifically "never bound" (no accepted_at).
	if b.AcceptedAt == nil && b.EvidenceVersion == 0 {
		b.Legacy = true
		b.Valid = false
		if f.Status == FindingConfirmed || f.Status == FindingResolved || f.Status == FindingFixed {
			b.Reason = "legacy_unbound: accepted before cold-review evidence binding; re-review required"
		}
		return b, nil
	}
	if b.EvidenceVersion != f.EvidenceVersion {
		b.Valid = false
		b.Reason = "evidence_version_changed"
		return b, nil
	}
	if b.PacketHash == "" || b.PacketHash != b.CurrentPacketHash {
		b.Valid = false
		b.Reason = "packet_hash_changed"
		return b, nil
	}
	b.Valid = true
	return b, nil
}

// invalidateColdBindingTx is the transaction-scoped automatic invalidation used
// by every evidence-change write path (T101). It clears an existing binding and
// records findings_events + audit; unbound findings are untouched. Actor is
// "system" (or caller) and failure is returned so callers can decide.
func invalidateColdBindingTx(ctx context.Context, tx *sql.Tx, findingID int64, reason, actor string) (bool, error) {
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if len([]rune(reason)) > 500 {
		reason = string([]rune(reason)[:500])
	}
	var ver int64
	var hash string
	var accepted sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT cold_accepted_evidence_version, COALESCE(cold_accepted_packet_hash,''), cold_accepted_at FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&ver, &hash, &accepted)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if ver == 0 && hash == "" && !accepted.Valid {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET cold_accepted_evidence_version=0, cold_accepted_packet_hash='', cold_accepted_at=NULL WHERE id=$1`, findingID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO findings_events(finding_id,kind,actor,field,old_value,new_value) VALUES($1,'cold_acceptance_invalidated',$2,'cold_accepted_evidence_version',$3,'0')`, findingID, actor, fmt.Sprintf("%d", ver)); err != nil {
		return false, err
	}
	_, err = AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "finding.cold_acceptance.invalidated", ObjectKind: "finding", ObjectID: fmt.Sprintf("%d", findingID), Reason: reason,
		Before: map[string]any{"evidence_version": ver, "packet_hash": hash}, After: map[string]any{"evidence_version": 0, "packet_hash": ""},
	})
	return err == nil, err
}

// regradeColdFindingTx is the T101 "re-gate" step for evidence/packet changes:
// a deliverable finding whose cold acceptance was invalidated moves to
// needs_evidence (evidence version changed) or needs_review (packet changed),
// with status event + notification (via SetFindingStatusTx) and audit. Findings
// in other states are left to their existing lifecycle.
func regradeColdFindingTx(ctx context.Context, tx *sql.Tx, findingID int64, targetStatus, reason string) error {
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	switch status {
	case FindingConfirmed, FindingResolved, FindingRiskAccepted, FindingFixed:
	default:
		return nil
	}
	if _, _, _, _, err := SetFindingStatusTx(ctx, tx, findingID, targetStatus); err != nil {
		return err
	}
	_, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: "system", Action: "finding.cold_acceptance.regated", ObjectKind: "finding", ObjectID: fmt.Sprintf("%d", findingID), Reason: reason,
		Before: map[string]any{"status": status}, After: map[string]any{"status": targetStatus},
	})
	return err
}

// InvalidateColdAcceptance clears a binding when evidence/packet changes and
// records findings_events + audit (history kept in events/audit, never silently
// dropped). Returns whether a live binding was invalidated.
func (d *DB) InvalidateColdAcceptance(ctx context.Context, findingID int64, reason, actor string) (bool, error) {
	if d == nil {
		return false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = defaultActor(actor)
	reason = strings.TrimSpace(reason)
	if len(reason) > 500 {
		reason = reason[:500]
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	b, err := d.getColdBindingQ(ctx, tx, findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if b.EvidenceVersion == 0 && b.PacketHash == "" {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET cold_accepted_evidence_version=0, cold_accepted_packet_hash='', cold_accepted_at=NULL WHERE id=$1`, findingID); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO findings_events(finding_id,kind,actor,field,old_value,new_value) VALUES($1,'cold_acceptance_invalidated',$2,'cold_accepted_evidence_version',$3,'0')`, findingID, actor, fmt.Sprintf("%d", b.EvidenceVersion)); err != nil {
		return false, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "finding.cold_acceptance.invalidated", ObjectKind: "finding", ObjectID: fmt.Sprintf("%d", findingID), Reason: reason,
		Before: map[string]any{"evidence_version": b.EvidenceVersion, "packet_hash": b.PacketHash}, After: map[string]any{"evidence_version": 0, "packet_hash": ""},
	}); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
