package server

import (
	"context"
	"database/sql"
	"errors"
)

// enrichFindingHardening adds the US6/U7 additive advisory fields (risk tier and
// cold-review acceptance binding/live validity) to a finding DTO. Failures are
// non-fatal: the base finding response is always returned.
func (s *Server) enrichFindingHardening(ctx context.Context, d *FindingDTO, findingID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || d == nil || findingID <= 0 {
		return
	}
	if tier, err := s.m.pg.FindingRiskTier(ctx, findingID); err == nil {
		d.RiskTier = tier
	}
	b, err := s.m.pg.GetColdAcceptanceBinding(ctx, findingID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return
		}
		return
	}
	d.ColdAcceptedEvidenceVersion = b.EvidenceVersion
	d.ColdAcceptedPacketHash = b.PacketHash
	if b.AcceptedAt != nil {
		d.ColdAcceptedAt = rfc3339(*b.AcceptedAt)
	}
	d.ColdAcceptanceValid = b.Valid
	d.ColdAcceptanceLegacy = b.Legacy
}
