package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// FindingCVSS is the triager's structured CVSS v3.1 record for one finding:
// vector, score, band, reasoning, the severity the reporter claimed and the
// delta between the two. Stored apart from the finding row so it is a
// first-class triage output rather than prose inside the report.
type FindingCVSS struct {
	FindingID        int64     `json:"finding_id"`
	Vector           string    `json:"vector"`
	Score            float64   `json:"score"`
	Band             string    `json:"band"`
	Reasoning        string    `json:"reasoning"`
	ReportedSeverity string    `json:"reported_severity"`
	Delta            string    `json:"delta"`
	Actor            string    `json:"actor,omitempty"`
	UpdatedAt        time.Time `json:"updated_at,omitempty"`
}

// CVSSBands are the four severity bands a triage verdict can carry.
var CVSSBands = []string{"critical", "high", "medium", "low"}

// CVSSBandForScore maps a CVSS v3.1 base score to its qualitative rating band
// (9.0-10.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low). Score 0.0
// ("none") has no band and returns "".
func CVSSBandForScore(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	}
	return ""
}

// ValidCVSSBand reports whether band is one of the four CVSS qualitative bands.
func ValidCVSSBand(band string) bool {
	switch strings.ToLower(strings.TrimSpace(band)) {
	case "critical", "high", "medium", "low":
		return true
	}
	return false
}

// CVSSSeverityRank orders severity words for the delta computation.
func CVSSSeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return 0
}

// CVSSSeverityDelta describes the triager's assessed band relative to the
// severity the reporter claimed, e.g. "down 1 band: reported high -> assessed
// medium" or "same as reported (high)".
func CVSSSeverityDelta(reported, assessed string) string {
	r, a := strings.ToLower(strings.TrimSpace(reported)), strings.ToLower(strings.TrimSpace(assessed))
	rr, ar := CVSSSeverityRank(r), CVSSSeverityRank(a)
	if rr == 0 || ar == 0 {
		return fmt.Sprintf("reported %s -> assessed %s", r, a)
	}
	switch {
	case ar == rr:
		return fmt.Sprintf("same as reported (%s)", a)
	case ar > rr:
		return fmt.Sprintf("up %d band(s): reported %s -> assessed %s", ar-rr, r, a)
	default:
		return fmt.Sprintf("down %d band(s): reported %s -> assessed %s", rr-ar, r, a)
	}
}

// UpsertFindingCVSS validates and stores the structured CVSS record for a finding.
func (d *DB) UpsertFindingCVSS(c *FindingCVSS) error {
	if d == nil || c == nil || c.FindingID <= 0 {
		return fmt.Errorf("finding_cvss: finding_id is required")
	}
	c.Band = strings.ToLower(strings.TrimSpace(c.Band))
	c.Vector = strings.TrimSpace(c.Vector)
	c.Reasoning = strings.TrimSpace(c.Reasoning)
	c.ReportedSeverity = strings.ToLower(strings.TrimSpace(c.ReportedSeverity))
	if !ValidCVSSBand(c.Band) {
		return fmt.Errorf("finding_cvss: band must be one of critical|high|medium|low")
	}
	if c.Score < 0 || c.Score > 10 {
		return fmt.Errorf("finding_cvss: score must be between 0.0 and 10.0")
	}
	if c.Vector == "" {
		return fmt.Errorf("finding_cvss: vector is required")
	}
	if want := CVSSBandForScore(c.Score); want != "" && want != c.Band {
		return fmt.Errorf("finding_cvss: band %q does not match score %.1f (expected %q)", c.Band, c.Score, want)
	}
	if c.Delta == "" {
		c.Delta = CVSSSeverityDelta(c.ReportedSeverity, c.Band)
	}
	if c.Actor == "" {
		c.Actor = "triager"
	}
	_, err := d.Exec(`
INSERT INTO finding_cvss (finding_id, vector, score, band, reasoning, reported_severity, delta, actor, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
ON CONFLICT (finding_id) DO UPDATE SET
  vector=EXCLUDED.vector, score=EXCLUDED.score, band=EXCLUDED.band, reasoning=EXCLUDED.reasoning,
  reported_severity=EXCLUDED.reported_severity, delta=EXCLUDED.delta, actor=EXCLUDED.actor, updated_at=now()`,
		c.FindingID, c.Vector, c.Score, c.Band, c.Reasoning, c.ReportedSeverity, c.Delta, c.Actor)
	return err
}

// GetFindingCVSS returns the CVSS record for a finding, or (nil, nil) when none
// was recorded.
func (d *DB) GetFindingCVSS(findingID int64) (*FindingCVSS, error) {
	if d == nil || findingID <= 0 {
		return nil, nil
	}
	c := &FindingCVSS{}
	err := d.QueryRow(`SELECT finding_id, vector, score, band, reasoning, reported_severity, delta, actor, updated_at FROM finding_cvss WHERE finding_id=$1`, findingID).
		Scan(&c.FindingID, &c.Vector, &c.Score, &c.Band, &c.Reasoning, &c.ReportedSeverity, &c.Delta, &c.Actor, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}
