package db

import (
	"fmt"
)

// Machine-checked verification state of a finding (S1). Kept apart from
// findings.status, which is the human disposition. Values are validated here
// (server-side), not by a CHECK constraint, like the other findings columns.
const (
	VerificationVerified      = "verified"
	VerificationUnverified    = "unverified"
	VerificationBlocked       = "blocked"
	VerificationNotAssessed   = "not_assessed"
	VerificationFalsePositive = "false_positive"
)

// ValidVerificationStatus reports whether s is a known verification state.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationVerified, VerificationUnverified, VerificationBlocked,
		VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
}

// SetFindingVerification records the verification state, POE level and note on
// the standalone findings row. It does not touch status, report or evidence.
func (d *DB) SetFindingVerification(findingID int64, status string, poe int, note string) error {
	if !ValidVerificationStatus(status) {
		return fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	res, err := d.Exec(`UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1`,
		findingID, status, poe, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	// DB-5: the audit event is part of the write contract — surface failures
	// instead of swallowing them (the caller can retry the whole set).
	if err := d.AppendFindingEvent(FindingEvent{
		FindingID: findingID, Kind: "verification", Actor: "system",
		Field: "verification", NewValue: fmt.Sprintf("%s/L%d", status, poe), Note: note,
	}); err != nil {
		return fmt.Errorf("record verification event for finding %d: %w", findingID, err)
	}
	return nil
}

// FindingVerification returns the stored verification state for one finding.
func (d *DB) FindingVerification(findingID int64) (status string, poe int, note string, err error) {
	err = d.QueryRow(`SELECT verification_status, poe_level, verification_note FROM findings WHERE id=$1`, findingID).
		Scan(&status, &poe, &note)
	return
}
