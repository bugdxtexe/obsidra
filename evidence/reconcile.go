// Package evidence: reconcile.go holds the read-only evidence reconciliation
// core used at triage/report projection time.
//
// It is a deliberate port of Biaz's report-time reconciliation idea: unbound
// evidence references are restored only from recorded provenance that
// unambiguously belongs to the finding, stale/missing/ambiguous candidates are
// classified and disclosed instead of guessed, and nothing is bound, deleted,
// or promoted by the read. The caller assembles FindingEvidenceSource from
// durable records; this file performs no database or filesystem I/O and never
// touches findings.evidence_version, finding_traffic_bindings, or verification.
//
// Deterministic ownership is intentionally narrow. Only two provenance sources
// are authoritative:
//
//   - the hint node recorded on the finding (evidence_hint_node_id), and
//   - capability facts whose proving_ids explicitly name the finding's
//     exploration node (their traffic_refs are strings, so they carry no role).
//
// Unlinked hints, prose embedded in findings.evidence, worker traces, and
// traffic-search history are never mined for IDs.
package evidence

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxReconcileRefs bounds how many provenance candidate references one pass
// examines. Candidates beyond the cap are not examined; ReconcileResult.
// Truncated is set and a note says so, so nothing disappears silently.
const MaxReconcileRefs = 16

// Classification reasons used by ReconcileResult entries.
const (
	ReconcileReasonInvalidTrafficID    = "invalid_traffic_id"
	ReconcileReasonInvalidRole         = "invalid_role"
	ReconcileReasonMissingExchange     = "missing_exchange"
	ReconcileReasonMissingBody         = "missing_body"
	ReconcileReasonResolverUnavailable = "resolver_unavailable"
	ReconcileReasonResolveError        = "resolve_error"
	ReconcileReasonRoleConflict        = "role_conflict"
	ReconcileReasonUnreadableBound     = "unreadable_bound_snapshot"
	ReconcileReasonInvalidBound        = "invalid_bound_snapshot_id"
)

const (
	reconcileDetailLimit = 240
	reconcileNoteIDLimit = 120
)

// RefCheck is the read-only answer of a RefResolver for one captured traffic
// ID. Detail is optional resolver-supplied context (for example "body missing"
// vs "pruned"); it is truncated and exposed on StrippedRef, never used as a
// decision rule.
type RefCheck struct {
	Found       bool
	BodyPresent bool
	Detail      string
}

// RefResolver checks whether a captured traffic exchange still exists with
// both request and response bodies available. Implementations must be strictly
// read-only: never bind, copy, delete, or bump evidence_version. A returned
// error is classified as resolve_error (fail closed, no restore).
type RefResolver interface {
	CheckRef(ctx context.Context, trafficID string) (RefCheck, error)
}

// SnapshotChecker verifies that the stored bodies of an already-bound evidence
// snapshot are readable. A nil SnapshotChecker means "not checked" (bound
// refs are trusted as durable snapshots); a non-nil checker that errors for a
// snapshot only strips that binding from this projection, never from the DB.
type SnapshotChecker interface {
	CheckSnapshot(ctx context.Context, snapshotID string) error
}

// HintRef is one structured traffic reference carried by a hint payload.
// It mirrors db.TrafficRef without importing the database package.
type HintRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

// HintProvenance is the hint node recorded as the finding's evidence handoff.
type HintProvenance struct {
	NodeID int64     `json:"node_id"`
	Refs   []HintRef `json:"traffic_refs"`
}

// CapabilityProvenance is one capability fact (kind=fact, subtype=capability).
// Refs are the capability's traffic_refs strings; because that schema has no
// role, they are restored as "supporting" unless a linked hint names a role.
type CapabilityProvenance struct {
	NodeID     int64    `json:"node_id"`
	Summary    string   `json:"summary,omitempty"`
	ProvingIDs []int64  `json:"proving_ids,omitempty"`
	Refs       []string `json:"traffic_refs,omitempty"`
}

// BoundRef is one explicit finding_traffic_bindings row with its snapshot.
type BoundRef struct {
	BindingID       int64  `json:"binding_id"`
	SnapshotID      string `json:"snapshot_id"`
	SourceTrafficID string `json:"source_traffic_id"`
	Role            string `json:"role"`
	Note            string `json:"note"`
	Position        int    `json:"position"`
}

// FindingEvidenceSource is the pure input assembled from durable records.
// ReportPresent distinguishes "no report yet" from an empty report; it is
// used only to decide whether the report is stale.
type FindingEvidenceSource struct {
	FindingID             int64                  `json:"finding_id"`
	TaskID                int64                  `json:"task_id"`
	ExplorationID         int64                  `json:"exploration_id"`
	FindingNodeID         int64                  `json:"finding_node_id"`
	EvidenceHintNodeID    int64                  `json:"evidence_hint_node_id,omitempty"`
	EvidenceVersion       int64                  `json:"evidence_version"`
	ReportEvidenceVersion int64                  `json:"report_evidence_version"`
	ReportPresent         bool                   `json:"report_present"`
	Bound                 []BoundRef             `json:"bound,omitempty"`
	Hint                  *HintProvenance        `json:"hint,omitempty"`
	Capabilities          []CapabilityProvenance `json:"capabilities,omitempty"`
}

// RestoredRef is an unbound reference that resolved successfully. It is
// disclosed only: it is NOT added to finding bindings and does not contribute
// to POE, verification, or triage acceptance.
type RestoredRef struct {
	TrafficID string   `json:"traffic_id"`
	Role      string   `json:"role"`
	Note      string   `json:"note,omitempty"`
	Source    string   `json:"source"`  // "hint:<node>" or "capability:<node>"
	Sources   []string `json:"sources"` // every explicit provenance source that named this id
}

// StrippedRef is a candidate reference that could not be restored.
type StrippedRef struct {
	TrafficID string `json:"traffic_id"`
	Reason    string `json:"reason"`
	Source    string `json:"source"`
	Detail    string `json:"detail,omitempty"`
}

// AmbiguousRef is a candidate reference left unresolved because provenance
// sources assigned it conflicting explicit roles. Ambiguous refs are never
// resolved, restored, or stripped as stale.
type AmbiguousRef struct {
	TrafficID string   `json:"traffic_id"`
	Reason    string   `json:"reason"`
	Roles     []string `json:"roles"`
	Sources   []string `json:"sources"`
}

// StrippedBoundRef is an explicit binding whose snapshot bodies could not be
// verified for the report projection. The DB binding is left untouched.
type StrippedBoundRef struct {
	BindingID       int64  `json:"binding_id"`
	SnapshotID      string `json:"snapshot_id"`
	SourceTrafficID string `json:"source_traffic_id,omitempty"`
	Role            string `json:"role,omitempty"`
	Reason          string `json:"reason"`
	Detail          string `json:"detail,omitempty"`
}

// ReconcileResult is the deterministic, read-only projection returned by
// Reconcile. All slices are non-nil; ordering is deterministic and idempotent.
type ReconcileResult struct {
	FindingID             int64              `json:"finding_id"`
	EvidenceVersion       int64              `json:"evidence_version"`
	ReportEvidenceVersion int64              `json:"report_evidence_version"`
	ReportStale           bool               `json:"report_stale"`
	Restored              []RestoredRef      `json:"restored"`
	Stripped              []StrippedRef      `json:"stripped"`
	Ambiguous             []AmbiguousRef     `json:"ambiguous"`
	BoundStripped         []StrippedBoundRef `json:"bound_stripped"`
	AlreadyBound          []string           `json:"already_bound"`
	Notes                 []string           `json:"notes"`
	Truncated             bool               `json:"truncated,omitempty"`
}

type reconcileCandidateGroup struct {
	id            string
	explicitRoles map[string]bool
	sources       []string
	seenSources   map[string]bool
	notes         []string
	note          string
}

// Reconcile projects a finding's evidence references without mutating
// anything. It returns restored candidates (hint/capability provenance only),
// stripped candidates (invalid/missing), ambiguous candidates (conflicting
// explicit roles), unreadable bound snapshots, and disclosure notes.
//
// Restored refs are disclosure only. Callers must not treat them as bound
// evidence for POE, verification, or triage acceptance; an explicit
// bind action is a separate, audited write.
func Reconcile(ctx context.Context, src FindingEvidenceSource, resolver RefResolver, snapshots SnapshotChecker) ReconcileResult {
	if ctx == nil {
		ctx = context.Background()
	}
	out := ReconcileResult{
		FindingID:             src.FindingID,
		EvidenceVersion:       src.EvidenceVersion,
		ReportEvidenceVersion: src.ReportEvidenceVersion,
		ReportStale:           src.ReportPresent && src.EvidenceVersion != src.ReportEvidenceVersion,
		Restored:              []RestoredRef{},
		Stripped:              []StrippedRef{},
		Ambiguous:             []AmbiguousRef{},
		BoundStripped:         []StrippedBoundRef{},
		AlreadyBound:          []string{},
		Notes:                 []string{},
	}

	boundTraffic := map[string]bool{}
	for _, b := range src.Bound {
		if id := strings.TrimSpace(b.SourceTrafficID); id != "" {
			boundTraffic[id] = true
		}
	}

	groups := map[string]*reconcileCandidateGroup{}
	var groupOrder []string
	alreadyBoundSeen := map[string]bool{}
	seenCount := 0
	truncated := false

	addCandidate := func(ref HintRef, source string) {
		if seenCount >= MaxReconcileRefs {
			truncated = true
			return
		}
		seenCount++

		id := strings.TrimSpace(ref.TrafficID)
		if !validReconcileTrafficID(id) {
			out.Stripped = append(out.Stripped, StrippedRef{
				TrafficID: id,
				Reason:    ReconcileReasonInvalidTrafficID,
				Source:    source,
			})
			return
		}
		// An explicitly bound ref is authoritative. A candidate naming an
		// already-bound traffic ID is deduped and never re-resolved.
		if boundTraffic[id] {
			if !alreadyBoundSeen[id] {
				alreadyBoundSeen[id] = true
				out.AlreadyBound = append(out.AlreadyBound, id)
			}
			return
		}
		role, explicit, ok := normalizeReconcileRole(ref.Role)
		if !ok {
			out.Stripped = append(out.Stripped, StrippedRef{
				TrafficID: id,
				Reason:    ReconcileReasonInvalidRole,
				Source:    source,
				Detail:    truncateReconcileText(fmt.Sprintf("role %q is not baseline|proof|verification|supporting", ref.Role), reconcileDetailLimit),
			})
			return
		}

		g := groups[id]
		if g == nil {
			g = &reconcileCandidateGroup{
				id:            id,
				explicitRoles: map[string]bool{},
				seenSources:   map[string]bool{},
			}
			groups[id] = g
			groupOrder = append(groupOrder, id)
		}
		if !g.seenSources[source] {
			g.seenSources[source] = true
			g.sources = append(g.sources, source)
		}
		if explicit {
			g.explicitRoles[role] = true
		}
		if note := strings.TrimSpace(ref.Note); note != "" {
			g.notes = append(g.notes, truncateReconcileText(note, reconcileDetailLimit))
		}
	}

	// 1. Hint provenance: authoritative only when the finding records it and
	// the loaded node matches that recorded id.
	unlinkedHint := false
	if src.Hint != nil && len(src.Hint.Refs) > 0 {
		linked := src.EvidenceHintNodeID > 0 && src.Hint.NodeID == src.EvidenceHintNodeID
		if linked {
			for _, ref := range src.Hint.Refs {
				addCandidate(HintRef{TrafficID: ref.TrafficID, Role: ref.Role, Note: ref.Note}, fmt.Sprintf("hint:%d", src.Hint.NodeID))
			}
		} else {
			unlinkedHint = true
		}
	}

	// 2. Capability provenance: only capabilities whose proving_ids explicitly
	// contain the finding node. Sorted by node id for deterministic order.
	unlinkedCapabilities := 0
	caps := append([]CapabilityProvenance(nil), src.Capabilities...)
	sort.SliceStable(caps, func(i, j int) bool { return caps[i].NodeID < caps[j].NodeID })
	for _, c := range caps {
		if len(c.Refs) == 0 {
			continue
		}
		if src.FindingNodeID <= 0 || !containsInt64(c.ProvingIDs, src.FindingNodeID) {
			unlinkedCapabilities++
			continue
		}
		note := fmt.Sprintf("cited by capability #%d", c.NodeID)
		if summary := strings.TrimSpace(c.Summary); summary != "" {
			note += ": " + summary
		}
		for _, id := range c.Refs {
			addCandidate(HintRef{TrafficID: id, Note: note}, fmt.Sprintf("capability:%d", c.NodeID))
		}
	}

	// 3. Classify grouped candidates in deterministic first-seen order.
	for _, id := range groupOrder {
		g := groups[id]
		if len(g.explicitRoles) > 1 {
			roles := make([]string, 0, len(g.explicitRoles))
			for role := range g.explicitRoles {
				roles = append(roles, role)
			}
			sort.Strings(roles)
			out.Ambiguous = append(out.Ambiguous, AmbiguousRef{
				TrafficID: id,
				Reason:    ReconcileReasonRoleConflict,
				Roles:     roles,
				Sources:   append([]string(nil), g.sources...),
			})
			continue
		}
		role := "supporting"
		for r := range g.explicitRoles {
			role = r
		}
		note := ""
		if len(g.notes) > 0 {
			note = g.notes[0]
		}
		if resolver == nil {
			out.Stripped = append(out.Stripped, StrippedRef{
				TrafficID: id,
				Reason:    ReconcileReasonResolverUnavailable,
				Source:    g.sources[0],
			})
			continue
		}
		check, err := resolver.CheckRef(ctx, id)
		if err != nil {
			out.Stripped = append(out.Stripped, StrippedRef{
				TrafficID: id,
				Reason:    ReconcileReasonResolveError,
				Source:    g.sources[0],
				Detail:    truncateReconcileText(err.Error(), reconcileDetailLimit),
			})
			continue
		}
		switch {
		case !check.Found:
			out.Stripped = append(out.Stripped, StrippedRef{
				TrafficID: id,
				Reason:    ReconcileReasonMissingExchange,
				Source:    g.sources[0],
				Detail:    truncateReconcileText(check.Detail, reconcileDetailLimit),
			})
		case !check.BodyPresent:
			out.Stripped = append(out.Stripped, StrippedRef{
				TrafficID: id,
				Reason:    ReconcileReasonMissingBody,
				Source:    g.sources[0],
				Detail:    truncateReconcileText(check.Detail, reconcileDetailLimit),
			})
		default:
			out.Restored = append(out.Restored, RestoredRef{
				TrafficID: id,
				Role:      role,
				Note:      note,
				Source:    g.sources[0],
				Sources:   append([]string(nil), g.sources...),
			})
		}
	}

	// 4. Bound snapshots: a bound body that fails verification is removed from
	// this projection with disclosure; the DB binding is untouched.
	bounds := append([]BoundRef(nil), src.Bound...)
	sort.SliceStable(bounds, func(i, j int) bool {
		if bounds[i].Position != bounds[j].Position {
			return bounds[i].Position < bounds[j].Position
		}
		if bounds[i].BindingID != bounds[j].BindingID {
			return bounds[i].BindingID < bounds[j].BindingID
		}
		return bounds[i].SnapshotID < bounds[j].SnapshotID
	})
	for _, b := range bounds {
		sid := strings.TrimSpace(b.SnapshotID)
		if sid == "" {
			out.BoundStripped = append(out.BoundStripped, StrippedBoundRef{
				BindingID:       b.BindingID,
				SnapshotID:      "",
				SourceTrafficID: b.SourceTrafficID,
				Role:            b.Role,
				Reason:          ReconcileReasonInvalidBound,
			})
			continue
		}
		if snapshots == nil {
			continue
		}
		if err := snapshots.CheckSnapshot(ctx, sid); err != nil {
			out.BoundStripped = append(out.BoundStripped, StrippedBoundRef{
				BindingID:       b.BindingID,
				SnapshotID:      sid,
				SourceTrafficID: b.SourceTrafficID,
				Role:            b.Role,
				Reason:          ReconcileReasonUnreadableBound,
				Detail:          truncateReconcileText(err.Error(), reconcileDetailLimit),
			})
		}
	}

	// 5. Disclosure notes in deterministic order.
	if len(out.Restored) > 0 {
		parts := make([]string, 0, len(out.Restored))
		for _, r := range out.Restored {
			parts = append(parts, fmt.Sprintf("%s (%s from %s)", displayReconcileID(r.TrafficID), r.Role, r.Source))
		}
		out.Notes = append(out.Notes, fmt.Sprintf(
			"Reconciled %d unbound evidence reference(s) from recorded provenance: %s. Not added to finding bindings; verification and POE remain unchanged.",
			len(out.Restored), strings.Join(parts, ", ")))
	}
	if len(out.Stripped) > 0 {
		parts := make([]string, 0, len(out.Stripped))
		for _, s := range out.Stripped {
			parts = append(parts, fmt.Sprintf("%s (%s)", displayReconcileID(s.TrafficID), s.Reason))
		}
		out.Notes = append(out.Notes, fmt.Sprintf(
			"Stripped %d stale or invalid candidate reference(s) without restoring: %s.",
			len(out.Stripped), strings.Join(parts, ", ")))
	}
	if len(out.Ambiguous) > 0 {
		parts := make([]string, 0, len(out.Ambiguous))
		for _, a := range out.Ambiguous {
			parts = append(parts, fmt.Sprintf("%s (%s: roles=%s; sources=%s)",
				displayReconcileID(a.TrafficID), a.Reason, strings.Join(a.Roles, ","), strings.Join(a.Sources, ",")))
		}
		out.Notes = append(out.Notes, fmt.Sprintf(
			"Left %d candidate reference(s) ambiguous and not restored: %s.",
			len(out.Ambiguous), strings.Join(parts, ", ")))
	}
	if len(out.BoundStripped) > 0 {
		parts := make([]string, 0, len(out.BoundStripped))
		for _, b := range out.BoundStripped {
			parts = append(parts, fmt.Sprintf("binding #%d snapshot=%q (%s)", b.BindingID, b.SnapshotID, b.Reason))
		}
		out.Notes = append(out.Notes, fmt.Sprintf(
			"Removed %d unreadable bound evidence binding(s) from the report projection: %s.",
			len(out.BoundStripped), strings.Join(parts, ", ")))
	}
	if len(out.AlreadyBound) > 0 {
		ids := make([]string, 0, len(out.AlreadyBound))
		for _, id := range out.AlreadyBound {
			ids = append(ids, displayReconcileID(id))
		}
		out.Notes = append(out.Notes, fmt.Sprintf(
			"Skipped %d candidate reference(s) already explicitly bound: %s.",
			len(out.AlreadyBound), strings.Join(ids, ", ")))
	}
	if unlinkedHint && src.Hint != nil {
		out.Notes = append(out.Notes, fmt.Sprintf(
			"Ignored unlinked hint provenance (node=%d, finding evidence_hint_node_id=%d); only the hint recorded on the finding is authoritative.",
			src.Hint.NodeID, src.EvidenceHintNodeID))
	}
	if unlinkedCapabilities > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf(
			"Ignored %d capability provenance record(s) that do not explicitly name finding node %d in proving_ids.",
			unlinkedCapabilities, src.FindingNodeID))
	}
	if out.ReportStale {
		out.Notes = append(out.Notes, fmt.Sprintf(
			"Report is stale: written against evidence version %d but current evidence version is %d.",
			src.ReportEvidenceVersion, src.EvidenceVersion))
	}
	if truncated {
		out.Truncated = true
		out.Notes = append(out.Notes, fmt.Sprintf(
			"Candidate provenance exceeded the %d-reference reconciliation cap; remaining references were not examined.",
			MaxReconcileRefs))
	}
	if len(out.Notes) == 0 {
		out.Notes = append(out.Notes, "No recorded evidence provenance or bound traffic was available for reconciliation.")
	}
	return out
}

// validReconcileTrafficID mirrors db.NormalizeTrafficRefs's rejection of IDs
// that cannot be a real exchange id: empty, whitespace, control characters,
// zero-width/format characters, and invalid UTF-8.
func validReconcileTrafficID(id string) bool {
	if id == "" || !utf8.ValidString(id) || len(id) > 512 {
		return false
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// normalizeReconcileRole normalizes a candidate role. Empty means "no explicit
// role" (restored as supporting); an unknown role is rejected, never coerced.
func normalizeReconcileRole(role string) (normalized string, explicit bool, ok bool) {
	role = strings.ToLower(strings.TrimSpace(role))
	switch role {
	case "":
		return "supporting", false, true
	case "baseline", "proof", "verification", "supporting":
		return role, true, true
	default:
		return "", false, false
	}
}

func containsInt64(values []int64, want int64) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func displayReconcileID(id string) string {
	if id == "" {
		return `""`
	}
	clean := len(id) <= reconcileNoteIDLimit
	if clean {
		for _, r := range id {
			if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				clean = false
				break
			}
		}
	}
	if clean {
		return id
	}
	return strconv.Quote(truncateReconcileText(id, reconcileNoteIDLimit))
}

func truncateReconcileText(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "…"
}
