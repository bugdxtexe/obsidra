package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Cold-review roles. A cold read is a structured review by an actor that is
// NOT the finding's writer and does not share the writer's transcript, tools or
// prompt; the three roles are mutually exclusive and each is persisted
// separately:
//   - cold_triager  = independent validator (reproducibility / validity / duplicate)
//   - cold_owner    = adversarial component owner (intended behavior / negative control / self-only impact)
//   - clean_replay  = deterministic clean-replay + second-account replay outcome
const (
	ColdRoleValidator           = "cold_triager"
	ColdRoleComponentOwner      = "cold_owner"
	ColdRoleSecondAccountReplay = "clean_replay"
	// historical aliases used by the original port
	ColdRoleTriager     = ColdRoleValidator
	ColdRoleOwner       = ColdRoleComponentOwner
	ColdRoleCleanReplay = ColdRoleSecondAccountReplay
)

// FindingColdReview is one persisted cold-reader verdict or clean-replay
// outcome. Details carries actor separation metadata (writer, reviewer,
// role_label, prompt_sha256, context_sha256, replay receipt pointers).
type FindingColdReview struct {
	ID          int64          `json:"id"`
	FindingID   int64          `json:"finding_id"`
	Role        string         `json:"role"`
	Verdict     string         `json:"verdict"`
	Confidence  string         `json:"confidence"`
	DuplicateOf *int64         `json:"duplicate_of,omitempty"`
	Summary     string         `json:"summary"`
	Details     map[string]any `json:"details,omitempty"`
	Model       string         `json:"model,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
}

// ValidateColdRoleActors enforces writer != validator != component-owner and
// keeps the second-account replay host actor distinct as well. Empty actors
// fail closed: an unattributed review is not a cold review.
func ValidateColdRoleActors(writer, validator, owner, replay string) error {
	w := strings.TrimSpace(writer)
	v := strings.TrimSpace(validator)
	o := strings.TrimSpace(owner)
	r := strings.TrimSpace(replay)
	if w == "" || v == "" || o == "" {
		return errors.New("cold_review: writer, validator and component-owner actors are all required")
	}
	if w == v || w == o || v == o {
		return errors.New("cold_review: writer, validator and component-owner must be distinct actors")
	}
	if r != "" && (r == w || r == v || r == o) {
		return errors.New("cold_review: replay actor must differ from writer, validator and component-owner")
	}
	return nil
}

// RecordFindingColdReview persists one isolated cold-reader verdict.
func (d *DB) RecordFindingColdReview(ctx context.Context, r FindingColdReview) (FindingColdReview, error) {
	if r.FindingID <= 0 {
		return FindingColdReview{}, errors.New("cold_review: finding_id must be positive")
	}
	switch r.Role {
	case ColdRoleValidator, ColdRoleComponentOwner, ColdRoleSecondAccountReplay:
	default:
		return FindingColdReview{}, errors.New("cold_review: invalid role")
	}
	if strings.TrimSpace(r.Verdict) == "" {
		return FindingColdReview{}, errors.New("cold_review: verdict is required")
	}
	if strings.TrimSpace(r.Confidence) == "" {
		r.Confidence = "medium"
	}
	// Bind every cold-reader verdict to the exact evidence version and DB
	// acceptance packet it reviewed. The server's cache hash covers additional
	// context, but acceptance binding needs a deterministic hash that the DB can
	// recompute while holding the finding row lock. Legacy rows without these
	// fields cannot prove which packet they reviewed and are therefore not
	// accepted for a binding.
	f, ferr := d.GetFinding(r.FindingID)
	if ferr != nil {
		return FindingColdReview{}, ferr
	}
	if f == nil {
		return FindingColdReview{}, errors.New("cold_review: finding not found")
	}
	det := make(map[string]any, len(r.Details)+2)
	for k, v := range r.Details {
		det[k] = v
	}
	det["evidence_version"] = f.EvidenceVersion
	det["acceptance_packet_hash"] = coldPacketHash(f)
	// If actor attribution is supplied, the reviewer must differ from the
	// finding's writer. Server callers always pass this through RunColdReview;
	// the DB guard keeps direct inserts from collapsing the roles.
	if r.Details != nil {
		wr, _ := r.Details["writer"].(string)
		rv, _ := r.Details["reviewer"].(string)
		if strings.TrimSpace(wr) != "" && strings.TrimSpace(rv) != "" && strings.EqualFold(strings.TrimSpace(wr), strings.TrimSpace(rv)) {
			return FindingColdReview{}, errors.New("cold_review: reviewer must differ from writer")
		}
	}
	detRaw, _ := json.Marshal(det)
	if len(detRaw) == 0 || string(detRaw) == "null" {
		detRaw = []byte("{}")
	}
	err := d.QueryRowContext(ctx, `
INSERT INTO finding_cold_reviews (finding_id, role, verdict, confidence, duplicate_of, summary, details, model)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
RETURNING id, created_at`,
		r.FindingID, r.Role, strings.TrimSpace(r.Verdict), strings.TrimSpace(r.Confidence), r.DuplicateOf,
		strings.TrimSpace(r.Summary), string(detRaw), strings.TrimSpace(r.Model),
	).Scan(&r.ID, &r.CreatedAt)
	return r, err
}

// ListFindingColdReviews returns all cold-reader verdicts for a finding, newest
// first.
func (d *DB) ListFindingColdReviews(ctx context.Context, findingID int64) ([]FindingColdReview, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, finding_id, role, verdict, confidence, duplicate_of, summary, COALESCE(details, '{}'::jsonb), model, created_at
FROM finding_cold_reviews WHERE finding_id = $1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingColdReview{}
	for rows.Next() {
		var r FindingColdReview
		var detRaw []byte
		if err := rows.Scan(&r.ID, &r.FindingID, &r.Role, &r.Verdict, &r.Confidence, &r.DuplicateOf,
			&r.Summary, &detRaw, &r.Model, &r.CreatedAt); err != nil {
			return nil, err
		}
		if len(detRaw) > 0 {
			if err := json.Unmarshal(detRaw, &r.Details); err != nil {
				return nil, fmt.Errorf("cold_review: decode details for id %d: %w", r.ID, err)
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
