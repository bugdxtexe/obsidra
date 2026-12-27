package server

import (
	"context"
	"strings"

	"obsidra/account"
	"obsidra/agent"
	pgdb "obsidra/db"
	"obsidra/traffic"
)

// bindAccountSessionPrincipal links a saved vault session to the traffic
// principal carrying the same credential. The raw session headers are used
// only to derive the short fingerprint; they are never stored in the principal
// row or logged.
func bindAccountSessionPrincipal(ctx context.Context, m *Manager, taskID int64, pub account.PublicAccount, authHeader, cookie string) error {
	if m == nil || m.pg == nil || taskID <= 0 || strings.TrimSpace(pub.ID) == "" {
		return nil
	}
	var raw strings.Builder
	raw.WriteString("GET / HTTP/1.1\r\nHost: ")
	raw.WriteString(strings.TrimSpace(pub.Host))
	raw.WriteString("\r\n")
	if v := strings.TrimSpace(authHeader); v != "" {
		if !strings.HasPrefix(strings.ToLower(v), "authorization:") {
			v = "Authorization: " + v
		}
		raw.WriteString(v)
		raw.WriteString("\r\n")
	}
	if v := strings.TrimSpace(cookie); v != "" {
		if !strings.HasPrefix(strings.ToLower(v), "cookie:") {
			v = "Cookie: " + v
		}
		raw.WriteString(v)
		raw.WriteString("\r\n")
	}
	raw.WriteString("\r\n")
	art := traffic.ExtractAuthArtifactFromExchange(pub.Host, "", "GET", "/", 200, raw.String(), nil)
	if art == nil || strings.TrimSpace(art.AuthFingerprint) == "" {
		return nil
	}
	label := strings.TrimSpace(pub.Email)
	if label == "" {
		label = "account_" + strings.TrimSpace(pub.ID)
	}
	_, err := m.pg.BindVaultPrincipal(ctx, taskID, pub.Host, pub.ID, pub.Role, art.AuthFingerprint, label, art.AuthScheme)
	return err
}

// recordAuthMatrixProbe maps one AuthMatrix replay result into the persisted
// auth_matrix_cells row. Leads are stored as anomaly_candidate, never as a
// confirmed bypass; a second-account replay or triage verification is required
// for proof. Results whose route/principal coordinates cannot be resolved are
// skipped instead of guessed.
func recordAuthMatrixProbe(ctx context.Context, m *Manager, rec agent.AuthMatrixProbeRecord) (bool, error) {
	if m == nil || m.pg == nil {
		return false, nil
	}
	res, err := m.pg.ResolveAuthMatrixProbe(ctx, rec.TaskID, rec.SourceExchangeID, rec.Method, rec.SourceURL, rec.OwnerFingerprint, rec.ActorFingerprint)
	if err != nil {
		return false, err
	}
	if !res.OK || res.RouteID <= 0 {
		return false, nil
	}
	verdict := ""
	switch strings.ToLower(strings.TrimSpace(rec.Class)) {
	case "access_gap":
		verdict = "anomaly_candidate"
	case "denied":
		verdict = "enforced"
	case "public_identical":
		// Public content identical to the anonymous answer is not a missing
		// authorization check for an unauthenticated cell. For a cross-account
		// cell it is still only a lead.
		if res.Relation == "unauthenticated" {
			return false, nil
		}
		verdict = "anomaly_candidate"
	case "inconclusive":
		verdict = "blocked_env"
	default:
		return false, nil
	}
	var similarity *float64
	if rec.SamePercent > 0 && rec.SamePercent <= 100 {
		v := float64(rec.SamePercent) / 100
		similarity = &v
	}
	var intent *int64
	if rec.IntentID > 0 {
		v := rec.IntentID
		intent = &v
	}
	_, err = m.pg.RecordAuthMatrixProbe(ctx, pgdb.AuthMatrixProbeInput{
		TaskID:           rec.TaskID,
		RouteID:          res.RouteID,
		ObjectID:         res.ObjectID,
		ActorPrincipalID: res.ActorPrincipalID,
		IntentID:         intent,
		Relation:         res.Relation,
		ProbeExchangeID:  rec.ExchangeID,
		ProbeStatus:      rec.Status,
		SimilarityScore:  similarity,
		Verdict:          verdict,
	})
	if err != nil {
		return false, err
	}
	return true, nil
}
