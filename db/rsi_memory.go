package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// RSI memory lifecycle (US3 / schema v65).
//
// Facts are exploration_nodes(kind='fact'). Current memory is determined by
// claim_key + supersession: a fact is current iff it is not retracted, has no
// incoming supersedes edge (rel='supersedes', dst_id=fact.id), and carries no
// payload superseded_by. Inferred observations never supersede observed or
// verified evidence; that conflict is recorded as a contradicts edge and both
// facts remain visible as conflicting until a stronger fact or operator action
// resolves it. Re-importing a superseded claim never clears its superseded
// annotation (no resurrection).

const (
	FactConfidenceObserved = "observed"
	FactConfidenceInferred = "inferred"
	FactConfidenceVerified = "verified"

	EdgeRelSupersedes  = "supersedes"
	EdgeRelContradicts = "contradicts"
	EdgeRelDerivedFrom = "derived_from"

	MemoryProposalStatusPending   = "pending"
	MemoryProposalStatusApplied   = "applied"
	MemoryProposalStatusRejected  = "rejected"
	MemoryProposalStatusWithdrawn = "withdrawn"

	MemoryProposalKindFact      = "fact"
	MemoryProposalKindRelation  = "relation"
	MemoryProposalKindBlindspot = "blindspot"
	MemoryProposalKindCaution   = "caution"
	MemoryProposalKindOther     = "other"

	BlindspotSourceDreamer  = "dreamer"
	BlindspotSourceReviewer = "reviewer"
	BlindspotSourcePlanner  = "planner"
	BlindspotSourceWorker   = "worker"
	BlindspotSourceConflict = "conflict"
	BlindspotSourceEdge     = "edge"
	BlindspotSourceOperator = "operator"

	BlindspotCategoryGap             = "gap"
	BlindspotCategoryUnknown         = "unknown"
	BlindspotCategoryContradiction   = "contradiction"
	BlindspotCategoryMissingEvidence = "missing_evidence"
	BlindspotCategoryOther           = "other"

	BlindspotStatusOpen      = "open"
	BlindspotStatusReviewed  = "reviewed"
	BlindspotStatusResolved  = "resolved"
	BlindspotStatusDismissed = "dismissed"

	LearningScopeTask    = "task"
	LearningScopeCompany = "company"
	LearningScopeProgram = "program"

	factSummaryMax       = 4000
	factDetailMax        = 16000
	factEvidenceMax      = 8000
	factClaimKeyMax      = 200
	memoryProposalMax    = 128 << 10
	blindspotSummaryMax  = 500
	blindspotDetailMax   = 4000
	blindspotEvidenceMax = 32 << 10
	memoryReasonMax      = 2000
)

var (
	// ErrFactMemoryInvalid marks invalid fact/claim input.
	ErrFactMemoryInvalid = errors.New("invalid fact memory input")
	// ErrFactSupersedeForbidden marks an inferred write attempting to override
	// observed/verified evidence (recorded as a conflict instead).
	ErrFactSupersedeForbidden = errors.New("fact supersession not permitted")
	// ErrMemoryProposalInvalid marks invalid memory proposals/actions.
	ErrMemoryProposalInvalid = errors.New("invalid memory proposal")
	// ErrMemoryProposalNotFound marks a missing proposal.
	ErrMemoryProposalNotFound = errors.New("memory proposal not found")
	// ErrBlindspotInvalid marks invalid blindspot input.
	ErrBlindspotInvalid = errors.New("invalid blindspot")
	// ErrBlindspotNotFound marks a missing blindspot.
	ErrBlindspotNotFound = errors.New("blindspot not found")
)

// NormalizeClaimKey produces the deterministic claim key used for fact
// dedupe/supersession: lowercased, punctuation collapsed to single spaces,
// trimmed, bounded. Structured subject/predicate/object callers may pass their
// own key through this normalization.
func NormalizeClaimKey(text string) string {
	lower := strings.ToLower(strings.TrimSpace(text))
	var b strings.Builder
	prevSpace := true
	for _, r := range lower {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			b.WriteRune(r)
			prevSpace = false
			continue
		}
		if !prevSpace {
			b.WriteByte(' ')
			prevSpace = true
		}
	}
	out := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(out) > factClaimKeyMax {
		out = string([]rune(out)[:factClaimKeyMax])
	}
	return out
}

func claimTokens(claim string) map[string]bool {
	out := map[string]bool{}
	for _, f := range strings.Fields(claim) {
		if f != "" {
			out[f] = true
		}
	}
	return out
}

// ClaimKeysNearDuplicate reports whether two normalized claims are lexically
// near-duplicates (exact match or token Jaccard >= 0.9 with at least 3 shared
// tokens), used to catch punctuation/wording drift beyond exact claim keys.
func ClaimKeysNearDuplicate(a, b string) bool {
	a, b = NormalizeClaimKey(a), NormalizeClaimKey(b)
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	ta, tb := claimTokens(a), claimTokens(b)
	if len(ta) < 3 || len(tb) < 3 {
		return false
	}
	inter := 0
	for t := range ta {
		if tb[t] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return false
	}
	return float64(inter)/float64(union) >= 0.9
}

func factConfidenceRank(c string) int {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case FactConfidenceVerified:
		return 3
	case FactConfidenceObserved:
		return 2
	case FactConfidenceInferred:
		return 1
	default:
		return 0
	}
}

func normalizeFactConfidence(c string) string {
	c = strings.ToLower(strings.TrimSpace(c))
	switch c {
	case FactConfidenceInferred, FactConfidenceObserved, FactConfidenceVerified:
		return c
	case "":
		return FactConfidenceObserved
	default:
		return ""
	}
}

func decodeFactPayload(raw []byte) map[string]any {
	m := map[string]any{}
	if len(raw) > 0 {
		logDiscarded("memory payload unmarshal", json.Unmarshal(raw, &m))
	}
	if m == nil {
		m = map[string]any{}
	}
	return m
}

func factRetracted(m map[string]any) bool {
	if b, ok := m["retracted"].(bool); ok && b {
		return true
	}
	if s, ok := m["retracted"].(string); ok && strings.EqualFold(s, "true") {
		return true
	}
	return false
}

func factSupersededBy(m map[string]any) int64 {
	switch v := m["superseded_by"].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

// FactMemoryInput describes one fact write. SupersedesFactID forces supersession
// of a specific prior fact; otherwise current facts with the same/near claim key
// are deduped or superseded according to confidence safety rules.
type FactMemoryInput struct {
	ExplorationID     int64
	Summary           string
	Detail            string
	Evidence          string
	EvidenceRefs      []string
	Confidence        string
	Source            string
	Provenance        string
	ProvenanceNote    string
	ClaimKey          string
	SupersedesFactID  int64
	ContradictsFactID int64
	SupersedesReason  string
	ProposalID        int64
	Anchors           []int64
	Origin            string
	Priority          int
}

// FactMemoryResult is the additive result of a fact memory write.
type FactMemoryResult struct {
	Node               Node    `json:"node"`
	ID                 int64   `json:"id"`
	ClaimKey           string  `json:"claim_key"`
	Duplicate          bool    `json:"duplicate"`
	SupersededFactIDs  []int64 `json:"superseded_fact_ids,omitempty"`
	ConflictFactIDs    []int64 `json:"conflict_fact_ids,omitempty"`
	SupersededPriorID  int64   `json:"superseded_prior_id,omitempty"`
	BlockedVerifiedIDs []int64 `json:"blocked_verified_ids,omitempty"`
}

type currentFactRow struct {
	ID        int64
	Payload   map[string]any
	Raw       json.RawMessage
	Conf      string
	State     string
	Origin    string
	CreatedAt time.Time
}

func listCurrentFactsByClaimTx(ctx context.Context, q rsiQueryer, expID int64, claim string) ([]currentFactRow, error) {
	rows, err := q.QueryContext(ctx, `
SELECT n.id, n.payload, n.state, COALESCE(n.origin,''), n.created_at
FROM exploration_nodes n
WHERE n.exploration_id=$1 AND n.kind='fact' AND n.state <> 'origin'
  AND COALESCE(n.payload->>'claim_key','') = $2
  AND COALESCE(n.payload->>'superseded_by','') = ''
  AND COALESCE(n.payload->>'retracted','false') <> 'true'
  AND NOT EXISTS (
      SELECT 1 FROM exploration_edges e
      WHERE e.exploration_id=n.exploration_id AND e.rel='supersedes' AND e.dst_id=n.id
  )
ORDER BY n.id DESC LIMIT 8`, expID, claim)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []currentFactRow
	for rows.Next() {
		var r currentFactRow
		var raw []byte
		if err := rows.Scan(&r.ID, &raw, &r.State, &r.Origin, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Raw = json.RawMessage(raw)
		r.Payload = decodeFactPayload(raw)
		r.Conf, _ = r.Payload["confidence"].(string)
		out = append(out, r)
	}
	return out, rows.Err()
}

func getFactRowTx(ctx context.Context, q rsiQueryer, expID, id int64) (*currentFactRow, error) {
	var r currentFactRow
	var raw []byte
	err := q.QueryRowContext(ctx, `SELECT id, payload, state, COALESCE(origin,''), created_at
FROM exploration_nodes WHERE exploration_id=$1 AND id=$2 AND kind='fact'`, expID, id).Scan(&r.ID, &raw, &r.State, &r.Origin, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Raw = json.RawMessage(raw)
	r.Payload = decodeFactPayload(raw)
	r.Conf, _ = r.Payload["confidence"].(string)
	return &r, nil
}

func appendInt64Field(m map[string]any, key string, ids ...int64) {
	if len(ids) == 0 {
		return
	}
	var existing []int64
	switch v := m[key].(type) {
	case []any:
		for _, x := range v {
			if f, ok := x.(float64); ok {
				existing = append(existing, int64(f))
			}
		}
	case []int64:
		existing = append(existing, v...)
	}
	seen := map[int64]bool{}
	for _, id := range existing {
		seen[id] = true
	}
	for _, id := range ids {
		if id > 0 && !seen[id] {
			existing = append(existing, id)
			seen[id] = true
		}
	}
	m[key] = existing
}

// RecordFactMemory inserts a fact node and applies dedupe/supersession/conflict
// semantics atomically. It is used by record_fact, Dreamer writebacks, proposal
// approval, and tests.
func (d *DB) RecordFactMemory(ctx context.Context, in FactMemoryInput) (FactMemoryResult, error) {
	var res FactMemoryResult
	if d == nil {
		return res, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	in.Summary = strings.TrimSpace(in.Summary)
	if in.ExplorationID <= 0 || in.Summary == "" {
		return res, fmt.Errorf("%w: exploration_id and summary are required", ErrFactMemoryInvalid)
	}
	if len([]rune(in.Summary)) > factSummaryMax || len([]rune(in.Detail)) > factDetailMax || len([]rune(in.Evidence)) > factEvidenceMax {
		return res, fmt.Errorf("%w: fact text exceeds bounds", ErrFactMemoryInvalid)
	}
	conf := normalizeFactConfidence(in.Confidence)
	if conf == "" {
		return res, fmt.Errorf("%w: confidence must be observed, inferred or verified", ErrFactMemoryInvalid)
	}
	claim := NormalizeClaimKey(in.ClaimKey)
	if claim == "" {
		claim = NormalizeClaimKey(in.Summary)
	}
	if claim == "" {
		return res, fmt.Errorf("%w: claim key could not be derived", ErrFactMemoryInvalid)
	}
	if in.ProposalID < 0 || in.SupersedesFactID < 0 || in.ContradictsFactID < 0 {
		return res, fmt.Errorf("%w: negative ids are not allowed", ErrFactMemoryInvalid)
	}
	if len(in.EvidenceRefs) > 32 {
		in.EvidenceRefs = in.EvidenceRefs[:32]
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck
	// F8: serialize same-claim fact writes per exploration so concurrent identical
	// records cannot both pass the check-then-insert dedupe.
	if _, lerr := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, fmt.Sprintf("factmem:%d:%s", in.ExplorationID, claim)); lerr != nil {
		return res, lerr
	}

	// Candidate current facts for dedupe/supersession: explicit supersedes target
	// plus current facts sharing the claim key (or near-duplicate).
	candidates := []currentFactRow{}
	seen := map[int64]bool{}
	if in.SupersedesFactID > 0 {
		if row, err := getFactRowTx(ctx, tx, in.ExplorationID, in.SupersedesFactID); err != nil {
			return res, err
		} else if row == nil {
			return res, fmt.Errorf("%w: supersedes fact %d not found in exploration %d", ErrFactMemoryInvalid, in.SupersedesFactID, in.ExplorationID)
		} else if row.State == "origin" || row.Origin == "origin" {
			return res, fmt.Errorf("%w: the task origin fact cannot be superseded", ErrFactMemoryInvalid)
		} else {
			candidates = append(candidates, *row)
			seen[row.ID] = true
		}
	}
	sameClaim, err := listCurrentFactsByClaimTx(ctx, tx, in.ExplorationID, claim)
	if err != nil {
		return res, err
	}
	for _, row := range sameClaim {
		if seen[row.ID] {
			continue
		}
		candidates = append(candidates, row)
		seen[row.ID] = true
	}
	// Near-duplicate lexical fallback when no exact claim-key match exists.
	if len(candidates) == 0 {
		rows, qerr := tx.QueryContext(ctx, `
SELECT id, payload, state, COALESCE(origin,''), created_at FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND state <> 'origin'
  AND COALESCE(payload->>'superseded_by','') = ''
  AND COALESCE(payload->>'retracted','false') <> 'true'
ORDER BY id DESC LIMIT 40`, in.ExplorationID)
		if qerr != nil {
			return res, qerr
		}
		for rows.Next() {
			var r currentFactRow
			var raw []byte
			if err := rows.Scan(&r.ID, &raw, &r.State, &r.Origin, &r.CreatedAt); err != nil {
				rows.Close()
				return res, err
			}
			r.Raw = json.RawMessage(raw)
			r.Payload = decodeFactPayload(raw)
			r.Conf, _ = r.Payload["confidence"].(string)
			otherClaim, _ := r.Payload["claim_key"].(string)
			if otherClaim == "" {
				if s, ok := r.Payload["summary"].(string); ok {
					otherClaim = NormalizeClaimKey(s)
				}
			}
			if ClaimKeysNearDuplicate(claim, otherClaim) {
				candidates = append(candidates, r)
				seen[r.ID] = true
			}
		}
		rows.Close()
		if rerr := rows.Err(); rerr != nil {
			return res, rerr
		}
	}
	// Dedupe identical re-record: same claim, same rank, same normalized summary,
	// no explicit supersede/conflict request and no proposal/evidence additions.
	if in.SupersedesFactID == 0 && in.ContradictsFactID == 0 && in.ProposalID == 0 && len(in.EvidenceRefs) == 0 {
		newRank := factConfidenceRank(conf)
		for _, old := range candidates {
			oldRank := factConfidenceRank(old.Conf)
			oldSummary, _ := old.Payload["summary"].(string)
			if oldRank == newRank && NormalizeClaimKey(oldSummary) == NormalizeClaimKey(in.Summary) && old.State != "origin" {
				// Duplicate: return existing node without creating a new row.
				res.Duplicate = true
				res.ID = old.ID
				res.ClaimKey = claim
				res.Node = Node{ID: old.ID, Kind: KindFact, Payload: old.Raw, State: old.State, Origin: old.Origin, CreatedAt: old.CreatedAt}
				// Record the duplicate attempt as audit-free but still transactional.
				if err := tx.Commit(); err != nil {
					return res, err
				}
				return res, nil
			}
		}
	}

	newRank := factConfidenceRank(conf)
	nonOperatorWrite := in.Origin != "" && in.Origin != "operator" && in.Origin != "obsidra"
	var supersede []int64
	var conflicts []int64
	var blocked []int64
	for _, old := range candidates {
		oldRank := factConfidenceRank(old.Conf)
		if old.State == "origin" || old.Origin == "origin" {
			continue
		}
		// F3 defense-in-depth: non-operator writers may never override a verified
		// fact at equal rank (they cannot mint verified through agent paths anyway).
		if nonOperatorWrite && newRank == factConfidenceRank(FactConfidenceVerified) && oldRank == factConfidenceRank(FactConfidenceVerified) {
			conflicts = append(conflicts, old.ID)
			blocked = append(blocked, old.ID)
			continue
		}
		if in.SupersedesFactID > 0 && old.ID == in.SupersedesFactID && in.SupersedesReason == "" {
			// explicit supersede without reason still allowed; reason recorded empty
		}
		if newRank < oldRank {
			conflicts = append(conflicts, old.ID)
			blocked = append(blocked, old.ID)
			continue
		}
		// Same rank with explicit contradiction target: record conflict unless the
		// caller explicitly supersedes it.
		if in.ContradictsFactID > 0 && old.ID == in.ContradictsFactID && in.SupersedesFactID != old.ID {
			conflicts = append(conflicts, old.ID)
			continue
		}
		supersede = append(supersede, old.ID)
	}
	if in.ContradictsFactID > 0 && !seen[in.ContradictsFactID] {
		row, err := getFactRowTx(ctx, tx, in.ExplorationID, in.ContradictsFactID)
		if err != nil {
			return res, err
		}
		if row == nil {
			return res, fmt.Errorf("%w: contradicts fact %d not found in exploration %d", ErrFactMemoryInvalid, in.ContradictsFactID, in.ExplorationID)
		}
		if row.State == "origin" || row.Origin == "origin" {
			return res, fmt.Errorf("%w: the task origin fact cannot be contradicted", ErrFactMemoryInvalid)
		}
		conflicts = append(conflicts, row.ID)
		blocked = append(blocked, row.ID)
	}

	now := time.Now().UTC()
	payload := map[string]any{
		"summary": in.Summary, "claim_key": claim, "confidence": conf,
		"recorded_at": now.Format(time.RFC3339),
	}
	if in.Detail != "" {
		payload["detail"] = in.Detail
	}
	if in.Evidence != "" {
		payload["evidence"] = in.Evidence
	}
	if in.Source != "" {
		payload["source"] = in.Source
	}
	if in.Provenance != "" {
		payload["provenance"] = in.Provenance
	}
	if in.ProvenanceNote != "" {
		payload["provenance_note"] = in.ProvenanceNote
	}
	if len(in.EvidenceRefs) > 0 {
		payload["evidence_refs"] = in.EvidenceRefs
	}
	if in.ProposalID > 0 {
		payload["proposal_id"] = in.ProposalID
	}
	if in.SupersedesReason != "" {
		payload["supersedes_reason"] = in.SupersedesReason
	}
	if len(supersede) > 0 {
		payload["supersedes"] = supersede
	}
	if len(conflicts) > 0 {
		payload["conflicts_with"] = conflicts
	}
	origin := strings.TrimSpace(in.Origin)
	if origin == "" {
		origin = "agent"
	}
	priority := in.Priority
	if priority == 0 {
		priority = 5
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return res, err
	}
	var newID int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES($1,'fact',$2,$3,'confirmed',$4) RETURNING id`, in.ExplorationID, string(raw), priority, origin).Scan(&newID); err != nil {
		return res, err
	}
	for _, anchor := range in.Anchors {
		if anchor <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id, asset_id)
SELECT $1, id FROM assets WHERE id=$2 ON CONFLICT DO NOTHING`, newID, anchor); err != nil {
			return res, err
		}
	}
	// Supersession edges + annotations on prior facts (history retained).
	for _, oldID := range supersede {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES($1,$2,'supersedes',$3) ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, in.ExplorationID, newID, oldID); err != nil {
			return res, err
		}
		if err := annotateFactPayloadTx(ctx, tx, oldID, map[string]any{
			"superseded_by": newID, "superseded_at": now.Format(time.RFC3339),
		}); err != nil {
			return res, err
		}
		if err := annotateFactPayloadTx(ctx, tx, newID, map[string]any{"supersedes": appendUniqueInt64(payload["supersedes"], oldID)}); err != nil {
			return res, err
		}
	}
	// Contradiction edges + annotations; both sides remain current/conflicting.
	for _, oldID := range conflicts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES($1,$2,'contradicts',$3) ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, in.ExplorationID, newID, oldID); err != nil {
			return res, err
		}
		if err := annotateFactPayloadTx(ctx, tx, oldID, map[string]any{
			"contradicted_by": appendUniqueInt64(existingPayloadField(ctx, tx, oldID, "contradicted_by"), newID),
		}); err != nil {
			return res, err
		}
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	res.ID = newID
	res.ClaimKey = claim
	res.SupersededFactIDs = supersede
	res.ConflictFactIDs = conflicts
	res.BlockedVerifiedIDs = blocked
	if len(supersede) > 0 {
		res.SupersededPriorID = supersede[0]
	}
	res.Node = Node{ID: newID, Kind: KindFact, Payload: json.RawMessage(raw), Priority: priority, State: "confirmed", Origin: origin, CreatedAt: now}
	return res, nil
}

func appendUniqueInt64(existing any, id int64) []int64 {
	out := []int64{}
	switch v := existing.(type) {
	case []int64:
		out = append(out, v...)
	case []any:
		for _, x := range v {
			if f, ok := x.(float64); ok {
				out = append(out, int64(f))
			}
		}
	}
	for _, x := range out {
		if x == id {
			return out
		}
	}
	return append(out, id)
}

func existingPayloadField(ctx context.Context, q rsiQueryer, id int64, field string) any {
	var raw []byte
	if err := q.QueryRowContext(ctx, `SELECT payload FROM exploration_nodes WHERE id=$1`, id).Scan(&raw); err != nil {
		return nil
	}
	m := decodeFactPayload(raw)
	return m[field]
}

func annotateFactPayloadTx(ctx context.Context, tx *sql.Tx, factID int64, updates map[string]any) error {
	var raw []byte
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM exploration_nodes WHERE id=$1 AND kind='fact' FOR UPDATE`, factID).Scan(&raw); err != nil {
		return err
	}
	m := decodeFactPayload(raw)
	for k, v := range updates {
		m[k] = v
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=$2, content_version=content_version+1 WHERE id=$1`, factID, string(encoded))
	return err
}

// ListFacts returns facts for one exploration (own only), current-only by
// default; include_superseded returns the full history.
type FactListFilter struct {
	ExplorationID     int64
	IncludeSuperseded bool
	Q                 string
	Limit             int
	BeforeID          int64
}

// ListFacts queries facts for an exploration, newest first.
func (d *DB) ListFacts(ctx context.Context, f FactListFilter) ([]Node, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if f.ExplorationID <= 0 {
		return nil, false, fmt.Errorf("%w: exploration_id is required", ErrFactMemoryInvalid)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	where := []string{"n.exploration_id=$1", "n.kind='fact'", "n.state <> 'origin'"}
	args := []any{f.ExplorationID}
	if q := strings.TrimSpace(f.Q); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		where = append(where, fmt.Sprintf("LOWER(COALESCE(n.payload->>'summary','')) LIKE $%d", len(args)))
	}
	if f.BeforeID > 0 {
		args = append(args, f.BeforeID)
		where = append(where, fmt.Sprintf("n.id < $%d", len(args)))
	}
	if !f.IncludeSuperseded {
		where = append(where, `COALESCE(n.payload->>'superseded_by','') = ''`,
			`COALESCE(n.payload->>'retracted','false') <> 'true'`,
			`NOT EXISTS (SELECT 1 FROM exploration_edges e WHERE e.exploration_id=n.exploration_id AND e.rel='supersedes' AND e.dst_id=n.id)`)
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT n.id, n.kind, n.payload, n.priority, n.state, COALESCE(n.origin,''), n.created_at
FROM exploration_nodes n WHERE %s ORDER BY n.id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []Node{}
	for rows.Next() {
		var n Node
		var raw []byte
		if err := rows.Scan(&n.ID, &n.Kind, &raw, &n.Priority, &n.State, &n.Origin, &n.CreatedAt); err != nil {
			return nil, false, err
		}
		n.Payload = json.RawMessage(raw)
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// CountCurrentFacts returns the number of current (non-superseded/retracted)
// facts in an exploration.
func (d *DB) CountCurrentFacts(ctx context.Context, expID int64) (int, error) {
	if d == nil {
		return 0, fmt.Errorf("no database")
	}
	var n int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM exploration_nodes n
WHERE n.exploration_id=$1 AND n.kind='fact' AND n.state <> 'origin'
  AND COALESCE(n.payload->>'superseded_by','') = ''
  AND COALESCE(n.payload->>'retracted','false') <> 'true'
  AND NOT EXISTS (SELECT 1 FROM exploration_edges e WHERE e.exploration_id=n.exploration_id AND e.rel='supersedes' AND e.dst_id=n.id)`, expID).Scan(&n)
	return n, err
}

// FactHistory returns the supersession chain containing factID (newest first,
// bounded depth 16) in the same exploration.
func (d *DB) FactHistory(ctx context.Context, expID, factID int64) ([]Node, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := d.QueryContext(ctx, `
WITH RECURSIVE chain(id, depth) AS (
    SELECT $2::bigint, 0
    UNION
    SELECT nxt.id, c.depth + 1 FROM chain c
    CROSS JOIN LATERAL (
        SELECT e.dst_id AS id FROM exploration_edges e
        WHERE e.exploration_id=$1 AND e.rel='supersedes' AND e.src_id=c.id AND c.depth < 16
        UNION
        SELECT e.src_id AS id FROM exploration_edges e
        WHERE e.exploration_id=$1 AND e.rel='supersedes' AND e.dst_id=c.id AND c.depth < 16
    ) nxt
)
SELECT DISTINCT n.id, n.kind, n.payload, n.priority, n.state, COALESCE(n.origin,''), n.created_at
FROM exploration_nodes n JOIN chain ON chain.id=n.id
WHERE n.exploration_id=$1 AND n.kind='fact'
ORDER BY n.id DESC`, expID, factID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Node{}
	for rows.Next() {
		var n Node
		var raw []byte
		if err := rows.Scan(&n.ID, &n.Kind, &raw, &n.Priority, &n.State, &n.Origin, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.Payload = json.RawMessage(raw)
		out = append(out, n)
	}
	return out, rows.Err()
}

// --- Blindspots ---

// Blindspot is one deduped operator-visible memory gap.
type Blindspot struct {
	ID             int64           `json:"id"`
	DedupeKey      string          `json:"dedupe_key"`
	TaskID         int64           `json:"task_id,omitempty"`
	ExplorationID  int64           `json:"exploration_id,omitempty"`
	CompanyID      int64           `json:"company_id,omitempty"`
	Source         string          `json:"source"`
	Category       string          `json:"category"`
	Summary        string          `json:"summary"`
	Detail         string          `json:"detail,omitempty"`
	Evidence       json.RawMessage `json:"evidence"`
	Status         string          `json:"status"`
	Occurrences    int             `json:"occurrences"`
	FirstSeenAt    time.Time       `json:"first_seen_at"`
	LastSeenAt     time.Time       `json:"last_seen_at"`
	ResolvedBy     string          `json:"resolved_by,omitempty"`
	ResolvedAt     *time.Time      `json:"resolved_at,omitempty"`
	ResolutionNote string          `json:"resolution_note,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// BlindspotInput creates/upserts a blindspot. DedupeKey may be supplied; when
// empty it is derived from task/company scope + category + normalized summary.
type BlindspotInput struct {
	DedupeKey     string
	TaskID        int64
	ExplorationID int64
	CompanyID     int64
	Source        string
	Category      string
	Summary       string
	Detail        string
	Evidence      json.RawMessage
	Actor         string
}

// BlindspotDedupeKey derives a deterministic scope+category+signature key.
func BlindspotDedupeKey(scope, category, summary string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(scope) + "|" + strings.ToLower(strings.TrimSpace(category)) + "|" + NormalizeClaimKey(summary)))
	return "bs:" + hex.EncodeToString(sum[:16])
}

// UpsertBlindspot increments occurrences/last_seen_at on dedupe conflict and
// preserves existing status/summary; missing detail/evidence are filled. It
// never drops a blindspot silently.
func (d *DB) UpsertBlindspot(ctx context.Context, in BlindspotInput) (Blindspot, bool, error) {
	if d == nil {
		return Blindspot{}, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	in.Source = strings.ToLower(strings.TrimSpace(in.Source))
	if in.Source == "" {
		in.Source = BlindspotSourceOperator
	}
	in.Category = strings.ToLower(strings.TrimSpace(in.Category))
	if in.Category == "" {
		in.Category = BlindspotCategoryOther
	}
	in.Summary = strings.TrimSpace(in.Summary)
	if in.Summary == "" || len([]rune(in.Summary)) > blindspotSummaryMax {
		return Blindspot{}, false, fmt.Errorf("%w: summary must be 1..%d characters", ErrBlindspotInvalid, blindspotSummaryMax)
	}
	if len([]rune(in.Detail)) > blindspotDetailMax {
		return Blindspot{}, false, fmt.Errorf("%w: detail exceeds %d characters", ErrBlindspotInvalid, blindspotDetailMax)
	}
	switch in.Source {
	case BlindspotSourceDreamer, BlindspotSourceReviewer, BlindspotSourcePlanner, BlindspotSourceWorker, BlindspotSourceConflict, BlindspotSourceEdge, BlindspotSourceOperator:
	default:
		return Blindspot{}, false, fmt.Errorf("%w: unknown source %q", ErrBlindspotInvalid, in.Source)
	}
	switch in.Category {
	case BlindspotCategoryGap, BlindspotCategoryUnknown, BlindspotCategoryContradiction, BlindspotCategoryMissingEvidence, BlindspotCategoryOther:
	default:
		return Blindspot{}, false, fmt.Errorf("%w: unknown category %q", ErrBlindspotInvalid, in.Category)
	}
	evidence := in.Evidence
	if len(evidence) == 0 {
		evidence = json.RawMessage(`[]`)
	}
	if len(evidence) > blindspotEvidenceMax || !json.Valid(evidence) {
		return Blindspot{}, false, fmt.Errorf("%w: evidence must be valid JSON under %d bytes", ErrBlindspotInvalid, blindspotEvidenceMax)
	}
	key := strings.TrimSpace(in.DedupeKey)
	if key == "" {
		key = BlindspotDedupeKey(fmt.Sprintf("task:%d|company:%d|exp:%d", in.TaskID, in.CompanyID, in.ExplorationID), in.Category, in.Summary)
	}
	if len(key) > 200 {
		return Blindspot{}, false, fmt.Errorf("%w: dedupe_key too long", ErrBlindspotInvalid)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return Blindspot{}, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	var b Blindspot
	var evidenceRaw []byte
	var resolvedAt sql.NullTime
	err = tx.QueryRowContext(ctx, `
INSERT INTO rsi_blindspots(dedupe_key,task_id,exploration_id,company_id,source,category,summary,detail,evidence,status,occurrences)
VALUES($1,NULLIF($2,0),NULLIF($3,0),NULLIF($4,0),$5,$6,$7,$8,$9::jsonb,'open',1)
ON CONFLICT (dedupe_key) DO UPDATE SET
    occurrences = rsi_blindspots.occurrences + 1,
    last_seen_at = now(),
    updated_at = now(),
    task_id = COALESCE(rsi_blindspots.task_id, EXCLUDED.task_id),
    exploration_id = COALESCE(rsi_blindspots.exploration_id, EXCLUDED.exploration_id),
    company_id = COALESCE(rsi_blindspots.company_id, EXCLUDED.company_id),
    detail = CASE WHEN rsi_blindspots.detail = '' THEN EXCLUDED.detail ELSE rsi_blindspots.detail END,
    evidence = CASE WHEN rsi_blindspots.evidence = '[]'::jsonb THEN EXCLUDED.evidence ELSE rsi_blindspots.evidence END
RETURNING id,dedupe_key,COALESCE(task_id,0),COALESCE(exploration_id,0),COALESCE(company_id,0),source,category,summary,detail,evidence,status,occurrences,first_seen_at,last_seen_at,COALESCE(resolved_by,''),resolved_at,COALESCE(resolution_note,''),created_at,updated_at`,
		key, in.TaskID, in.ExplorationID, in.CompanyID, in.Source, in.Category, in.Summary, in.Detail, string(evidence)).Scan(
		&b.ID, &b.DedupeKey, &b.TaskID, &b.ExplorationID, &b.CompanyID, &b.Source, &b.Category, &b.Summary, &b.Detail, &evidenceRaw,
		&b.Status, &b.Occurrences, &b.FirstSeenAt, &b.LastSeenAt, &b.ResolvedBy, &resolvedAt, &b.ResolutionNote, &b.CreatedAt, &b.UpdatedAt)
	if err != nil {
		return Blindspot{}, false, err
	}
	b.Evidence = json.RawMessage(evidenceRaw)
	if resolvedAt.Valid {
		t := resolvedAt.Time
		b.ResolvedAt = &t
	}
	created := b.Occurrences == 1
	if created {
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: defaultActor(in.Actor), Action: "blindspot.create", ObjectKind: "blindspot", ObjectID: fmt.Sprintf("%d", b.ID),
			After: map[string]any{"dedupe_key": b.DedupeKey, "source": b.Source, "category": b.Category, "task_id": b.TaskID, "status": b.Status},
		}); err != nil {
			return Blindspot{}, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Blindspot{}, false, err
	}
	return b, created, nil
}

func defaultActor(a string) string {
	a = strings.TrimSpace(a)
	if a == "" || utf8.RuneCountInString(a) > candidateActorMax {
		return "obsidra"
	}
	return a
}

const blindspotCols = `id,dedupe_key,COALESCE(task_id,0),COALESCE(exploration_id,0),COALESCE(company_id,0),source,category,summary,detail,evidence,status,occurrences,first_seen_at,last_seen_at,COALESCE(resolved_by,''),resolved_at,COALESCE(resolution_note,''),created_at,updated_at`

func scanBlindspot(sc interface{ Scan(...any) error }) (Blindspot, error) {
	var b Blindspot
	var ev []byte
	var resolvedAt sql.NullTime
	err := sc.Scan(&b.ID, &b.DedupeKey, &b.TaskID, &b.ExplorationID, &b.CompanyID, &b.Source, &b.Category, &b.Summary, &b.Detail, &ev,
		&b.Status, &b.Occurrences, &b.FirstSeenAt, &b.LastSeenAt, &b.ResolvedBy, &resolvedAt, &b.ResolutionNote, &b.CreatedAt, &b.UpdatedAt)
	if err != nil {
		return b, err
	}
	b.Evidence = json.RawMessage(ev)
	if resolvedAt.Valid {
		t := resolvedAt.Time
		b.ResolvedAt = &t
	}
	return b, nil
}

// BlindspotFilter selects blindspots for list queries.
type BlindspotFilter struct {
	TaskID   int64
	Status   string
	Source   string
	Category string
}

// ListBlindspots lists blindspots, open/most-recent first by last_seen_at.
func (d *DB) ListBlindspots(ctx context.Context, f BlindspotFilter, limit int, beforeID int64) ([]Blindspot, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	if f.TaskID > 0 {
		args = append(args, f.TaskID)
		where = append(where, fmt.Sprintf("task_id=$%d", len(args)))
	}
	if s := strings.TrimSpace(f.Status); s != "" {
		if !ValidBlindspotStatus(s) {
			return nil, false, fmt.Errorf("%w: unknown status %q", ErrBlindspotInvalid, s)
		}
		args = append(args, s)
		where = append(where, fmt.Sprintf("status=$%d", len(args)))
	}
	if s := strings.TrimSpace(f.Source); s != "" {
		args = append(args, s)
		where = append(where, fmt.Sprintf("source=$%d", len(args)))
	}
	if c := strings.TrimSpace(f.Category); c != "" {
		args = append(args, c)
		where = append(where, fmt.Sprintf("category=$%d", len(args)))
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+blindspotCols+` FROM rsi_blindspots WHERE %s ORDER BY CASE WHEN status='open' THEN 0 ELSE 1 END, last_seen_at DESC, id DESC LIMIT $%d`,
		strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []Blindspot{}
	for rows.Next() {
		b, err := scanBlindspot(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// GetBlindspot returns one blindspot or nil.
func (d *DB) GetBlindspot(ctx context.Context, id int64) (*Blindspot, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	b, err := scanBlindspot(d.QueryRowContext(ctx, `SELECT `+blindspotCols+` FROM rsi_blindspots WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// ValidBlindspotStatus reports whether a status is valid.
func ValidBlindspotStatus(s string) bool {
	switch s {
	case BlindspotStatusOpen, BlindspotStatusReviewed, BlindspotStatusResolved, BlindspotStatusDismissed:
		return true
	}
	return false
}

// TransitionBlindspot moves a blindspot's review state and records audit.
func (d *DB) TransitionBlindspot(ctx context.Context, id int64, status, actor, note string) (Blindspot, error) {
	if d == nil {
		return Blindspot{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if !ValidBlindspotStatus(status) {
		return Blindspot{}, fmt.Errorf("%w: unknown status %q", ErrBlindspotInvalid, status)
	}
	actor = defaultActor(actor)
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > memoryReasonMax {
		return Blindspot{}, fmt.Errorf("%w: note exceeds %d characters", ErrBlindspotInvalid, memoryReasonMax)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return Blindspot{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	old, err := scanBlindspot(tx.QueryRowContext(ctx, `SELECT `+blindspotCols+` FROM rsi_blindspots WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Blindspot{}, ErrBlindspotNotFound
	}
	if err != nil {
		return Blindspot{}, err
	}
	var resolvedBy string
	var resolvedAt any
	if status == BlindspotStatusResolved || status == BlindspotStatusDismissed {
		resolvedBy = actor
		resolvedAt = time.Now().UTC()
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE rsi_blindspots SET status=$2,
  resolved_by = CASE WHEN $3 <> '' THEN $3 ELSE resolved_by END,
  resolved_at = CASE WHEN $4::timestamptz IS NOT NULL THEN $4::timestamptz ELSE resolved_at END,
  resolution_note = CASE WHEN $5 <> '' THEN $5 ELSE resolution_note END,
  updated_at = now()
WHERE id=$1`, id, status, resolvedBy, resolvedAt, note); err != nil {
		return Blindspot{}, err
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
		Actor: actor, Action: "blindspot.transition", ObjectKind: "blindspot", ObjectID: fmt.Sprintf("%d", id), Reason: note,
		Before: map[string]any{"status": old.Status}, After: map[string]any{"status": status},
	}); err != nil {
		return Blindspot{}, err
	}
	b, err := scanBlindspot(tx.QueryRowContext(ctx, `SELECT `+blindspotCols+` FROM rsi_blindspots WHERE id=$1`, id))
	if err != nil {
		return Blindspot{}, err
	}
	if err := tx.Commit(); err != nil {
		return Blindspot{}, err
	}
	return b, nil
}

// --- Memory proposals ---

// MemoryProposal is one Dreamer/operator memory-proposal record.
type MemoryProposal struct {
	ID                int64           `json:"id"`
	TaskID            int64           `json:"task_id,omitempty"`
	ExplorationID     int64           `json:"exploration_id,omitempty"`
	BatchID           int64           `json:"batch_id,omitempty"`
	ProposalIndex     int             `json:"proposal_index"`
	Kind              string          `json:"kind"`
	Payload           json.RawMessage `json:"payload"`
	Confidence        string          `json:"confidence"`
	Provenance        string          `json:"provenance"`
	Status            string          `json:"status"`
	AutoApplied       bool            `json:"auto_applied"`
	AppliedFactNodeID *int64          `json:"applied_fact_node_id,omitempty"`
	SupersedesFactID  *int64          `json:"supersedes_fact_id,omitempty"`
	ReviewedBy        string          `json:"reviewed_by,omitempty"`
	ReviewedAt        *time.Time      `json:"reviewed_at,omitempty"`
	ReviewReason      string          `json:"review_reason,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
}

// MemoryProposalInput creates a proposal.
type MemoryProposalInput struct {
	TaskID        int64
	ExplorationID int64
	BatchID       int64
	ProposalIndex int
	Kind          string
	Payload       json.RawMessage
	Confidence    string
	Provenance    string
}

// MemoryProposalFilter selects proposals.
type MemoryProposalFilter struct {
	TaskID  int64
	Status  string
	Kind    string
	BatchID int64
}

// MemoryProposalAction is approve | reject | withdraw.
type MemoryProposalAction string

const (
	MemoryProposalApprove  MemoryProposalAction = "approve"
	MemoryProposalReject   MemoryProposalAction = "reject"
	MemoryProposalWithdraw MemoryProposalAction = "withdraw"
)

var (
	// ErrInvalidMemoryProposalTransition marks an illegal proposal state move.
	ErrInvalidMemoryProposalTransition = errors.New("invalid memory proposal transition")
	// ErrMemoryProposalRejected marks an auto-apply blocked because the claim was
	// previously rejected by an operator.
	ErrMemoryProposalRejected = errors.New("memory proposal previously rejected")
)

func normalizeMemoryProposalKind(k string) (string, bool) {
	k = strings.ToLower(strings.TrimSpace(k))
	switch k {
	case "candidate_fact", "fact":
		return MemoryProposalKindFact, true
	case "relation":
		return MemoryProposalKindRelation, true
	case "advice", "blindspot":
		return MemoryProposalKindBlindspot, true
	case "caution":
		return MemoryProposalKindCaution, true
	case "other":
		return MemoryProposalKindOther, true
	}
	return "", false
}

const memoryProposalCols = `id,COALESCE(task_id,0),COALESCE(exploration_id,0),COALESCE(batch_id,0),proposal_index,kind,payload,confidence,provenance,status,auto_applied,applied_fact_node_id,supersedes_fact_id,COALESCE(reviewed_by,''),reviewed_at,COALESCE(review_reason,''),created_at`

func scanMemoryProposal(sc interface{ Scan(...any) error }) (MemoryProposal, error) {
	var p MemoryProposal
	var payload []byte
	var applied, supersedes sql.NullInt64
	var reviewedAt sql.NullTime
	err := sc.Scan(&p.ID, &p.TaskID, &p.ExplorationID, &p.BatchID, &p.ProposalIndex, &p.Kind, &payload,
		&p.Confidence, &p.Provenance, &p.Status, &p.AutoApplied, &applied, &supersedes, &p.ReviewedBy, &reviewedAt, &p.ReviewReason, &p.CreatedAt)
	if err != nil {
		return p, err
	}
	p.Payload = json.RawMessage(payload)
	if applied.Valid {
		x := applied.Int64
		p.AppliedFactNodeID = &x
	}
	if supersedes.Valid {
		x := supersedes.Int64
		p.SupersedesFactID = &x
	}
	if reviewedAt.Valid {
		t := reviewedAt.Time
		p.ReviewedAt = &t
	}
	return p, nil
}

func createMemoryProposalQ(ctx context.Context, q rsiQueryer, in MemoryProposalInput) (MemoryProposal, bool, error) {
	kind, ok := normalizeMemoryProposalKind(in.Kind)
	if !ok {
		return MemoryProposal{}, false, fmt.Errorf("%w: unknown kind %q", ErrMemoryProposalInvalid, in.Kind)
	}
	payload := in.Payload
	if len(payload) == 0 || !json.Valid(payload) || payload[0] != '{' {
		return MemoryProposal{}, false, fmt.Errorf("%w: payload must be a JSON object", ErrMemoryProposalInvalid)
	}
	if len(payload) > memoryProposalMax {
		return MemoryProposal{}, false, fmt.Errorf("%w: payload exceeds %d bytes", ErrMemoryProposalInvalid, memoryProposalMax)
	}
	if in.ProposalIndex < 0 || in.TaskID < 0 || in.ExplorationID < 0 || in.BatchID < 0 {
		return MemoryProposal{}, false, fmt.Errorf("%w: negative ids/index not allowed", ErrMemoryProposalInvalid)
	}
	conf := strings.TrimSpace(in.Confidence)
	if conf == "" {
		conf = FactConfidenceInferred
	}
	if conf != FactConfidenceInferred {
		return MemoryProposal{}, false, fmt.Errorf("%w: Dreamer/memory proposals must be inferred", ErrMemoryProposalInvalid)
	}
	prov := strings.TrimSpace(in.Provenance)
	if prov == "" {
		prov = "unverified"
	}
	var id int64
	var createdAt time.Time
	var taskArg, expArg, batchArg any
	if in.TaskID > 0 {
		taskArg = in.TaskID
	}
	if in.ExplorationID > 0 {
		expArg = in.ExplorationID
	}
	if in.BatchID > 0 {
		batchArg = in.BatchID
	}
	err := q.QueryRowContext(ctx, `
INSERT INTO rsi_memory_proposals(task_id,exploration_id,batch_id,proposal_index,kind,payload,confidence,provenance,status)
VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,'pending')
ON CONFLICT (batch_id, proposal_index) WHERE batch_id IS NOT NULL DO NOTHING
RETURNING id, created_at`, taskArg, expArg, batchArg, in.ProposalIndex, kind, string(payload), conf, prov).Scan(&id, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		// Existing row for this batch/index: return it (idempotent publication).
		row := q.QueryRowContext(ctx, `SELECT `+memoryProposalCols+` FROM rsi_memory_proposals WHERE batch_id=$1 AND proposal_index=$2`, in.BatchID, in.ProposalIndex)
		p, serr := scanMemoryProposal(row)
		if serr != nil {
			return MemoryProposal{}, false, serr
		}
		return p, false, nil
	}
	if err != nil {
		return MemoryProposal{}, false, err
	}
	row := q.QueryRowContext(ctx, `SELECT `+memoryProposalCols+` FROM rsi_memory_proposals WHERE id=$1`, id)
	p, serr := scanMemoryProposal(row)
	if serr != nil {
		return MemoryProposal{}, false, serr
	}
	return p, true, nil
}

// CreateMemoryProposal stores a pending proposal (idempotent per batch/index).
func (d *DB) CreateMemoryProposal(ctx context.Context, in MemoryProposalInput) (MemoryProposal, bool, error) {
	if d == nil {
		return MemoryProposal{}, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return createMemoryProposalQ(ctx, d, in)
}

// ListMemoryProposals lists proposals newest first.
func (d *DB) ListMemoryProposals(ctx context.Context, f MemoryProposalFilter, limit int, beforeID int64) ([]MemoryProposal, bool, error) {
	if d == nil {
		return nil, false, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	where := []string{"1=1"}
	args := []any{}
	if f.TaskID > 0 {
		args = append(args, f.TaskID)
		where = append(where, fmt.Sprintf("task_id=$%d", len(args)))
	}
	if f.BatchID > 0 {
		args = append(args, f.BatchID)
		where = append(where, fmt.Sprintf("batch_id=$%d", len(args)))
	}
	if s := strings.TrimSpace(f.Status); s != "" {
		args = append(args, s)
		where = append(where, fmt.Sprintf("status=$%d", len(args)))
	}
	if k := strings.TrimSpace(f.Kind); k != "" {
		if norm, ok := normalizeMemoryProposalKind(k); ok {
			args = append(args, norm)
			where = append(where, fmt.Sprintf("kind=$%d", len(args)))
		} else {
			return nil, false, fmt.Errorf("%w: unknown kind %q", ErrMemoryProposalInvalid, k)
		}
	}
	if beforeID > 0 {
		args = append(args, beforeID)
		where = append(where, fmt.Sprintf("id < $%d", len(args)))
	}
	args = append(args, limit+1)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`SELECT `+memoryProposalCols+` FROM rsi_memory_proposals WHERE %s ORDER BY id DESC LIMIT $%d`, strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []MemoryProposal{}
	for rows.Next() {
		p, err := scanMemoryProposal(rows)
		if err != nil {
			return nil, false, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// GetMemoryProposal returns one proposal or nil.
func (d *DB) GetMemoryProposal(ctx context.Context, id int64) (*MemoryProposal, error) {
	if d == nil {
		return nil, fmt.Errorf("no database")
	}
	row := d.QueryRowContext(ctx, `SELECT `+memoryProposalCols+` FROM rsi_memory_proposals WHERE id=$1`, id)
	p, err := scanMemoryProposal(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func memoryProposalClaimKey(p MemoryProposal) string {
	m := decodeFactPayload(p.Payload)
	if k, _ := m["claim_key"].(string); strings.TrimSpace(k) != "" {
		return NormalizeClaimKey(k)
	}
	for _, field := range []string{"summary", "text"} {
		if s, ok := m[field].(string); ok && strings.TrimSpace(s) != "" {
			return NormalizeClaimKey(s)
		}
	}
	return ""
}

func memoryProposalSummary(p MemoryProposal) string {
	m := decodeFactPayload(p.Payload)
	for _, field := range []string{"summary", "text"} {
		if s, ok := m[field].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// rejectedProposalLikeTx checks whether an operator already rejected a fact
// proposal for the same/near claim in this task; rejected proposals never
// auto-reapply.
func relationSuppressionKey(m map[string]any) string {
	from := firstInt64(m, "from_fact_id")
	to := firstInt64(m, "to_fact_id")
	rel := strings.ToLower(strings.TrimSpace(firstString(m, "relation")))
	if rel == "" {
		rel = "derived_from"
	}
	if from <= 0 || to <= 0 {
		return ""
	}
	return fmt.Sprintf("relation|%s|%d|%d", rel, from, to)
}

// proposalSuppressionKey derives the stable suppression key for an auto-applicable
// proposal (fact/advice claim or relation endpoints).
func proposalSuppressionKey(kind string, m map[string]any) string {
	if kind == MemoryProposalKindRelation {
		return relationSuppressionKey(m)
	}
	if k, _ := m["claim_key"].(string); strings.TrimSpace(k) != "" {
		return NormalizeClaimKey(k)
	}
	for _, f := range []string{"summary", "text"} {
		if s, ok := m[f].(string); ok && strings.TrimSpace(s) != "" {
			return NormalizeClaimKey(s)
		}
	}
	return ""
}

func memoryProposalSuppressionKey(p MemoryProposal) string {
	return proposalSuppressionKey(p.Kind, decodeFactPayload(p.Payload))
}

// rejectedProposalLikeTx checks whether an operator already rejected a
// fact/relation/advice proposal with the same/near claim or relation endpoints
// in this task; rejected proposals never auto-reapply (F2).
func rejectedProposalLikeTx(ctx context.Context, tx *sql.Tx, taskID int64, key string) (bool, error) {
	if taskID <= 0 || key == "" {
		return false, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT kind, payload FROM rsi_memory_proposals
WHERE task_id=$1 AND status='rejected' AND kind IN ('fact','relation','blindspot','caution') ORDER BY id DESC LIMIT 100`, taskID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var raw []byte
		if err := rows.Scan(&kind, &raw); err != nil {
			return false, err
		}
		other := proposalSuppressionKey(kind, decodeFactPayload(raw))
		if other == "" {
			continue
		}
		if other == key {
			return true, nil
		}
		if kind != MemoryProposalKindRelation && !strings.HasPrefix(key, "relation|") && !strings.HasPrefix(other, "relation|") && ClaimKeysNearDuplicate(other, key) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// applyFactProposalTx applies a fact proposal as an inferred fact node.
func applyFactProposalTx(ctx context.Context, tx *sql.Tx, p MemoryProposal, actor, reason string) (nodeID int64, superseded int64, err error) {
	m := decodeFactPayload(p.Payload)
	summary := memoryProposalSummary(p)
	if summary == "" {
		return 0, 0, fmt.Errorf("%w: fact proposal requires summary or text", ErrMemoryProposalInvalid)
	}
	conf := FactConfidenceInferred
	if c, ok := m["confidence"].(string); ok && strings.TrimSpace(c) != "" {
		if normalizeFactConfidence(c) == FactConfidenceVerified {
			conf = FactConfidenceVerified // operator approval may mark verified only if explicitly requested in payload? default stays inferred
		}
	}
	// Dreamer/proposal writes are inferred unless the operator explicitly sets a
	// different confidence at approval? Never silently upgrade: keep inferred.
	conf = FactConfidenceInferred
	var evidenceRefs []string
	if raw, ok := m["evidence_refs"]; ok {
		if b, err := json.Marshal(raw); err != nil {
			logDiscarded("evidence_refs marshal", err)
		} else if uerr := json.Unmarshal(b, &evidenceRefs); uerr != nil {
			logDiscarded("evidence_refs unmarshal", uerr)
		}
	}
	var evidence string
	if e, ok := m["evidence"].(string); ok {
		evidence = e
	} else if raw, ok := m["evidence"]; ok {
		if b, err := json.Marshal(raw); err == nil {
			evidence = string(b)
		}
	}
	var supersedesID int64
	if f, ok := m["supersedes_fact_id"].(float64); ok {
		supersedesID = int64(f)
	}
	if supersedesID == 0 {
		if f, ok := m["from_fact_id"].(float64); ok {
			supersedesID = int64(f)
		}
	}
	origins := p.Kind
	_ = origins
	origin := "dreamer"
	if actor == "operator" || actor == "obsidra" {
		origin = "operator"
	}
	// Use a nested transaction-like savepoint via the same tx: RecordFactMemory
	// expects *DB, so implement the minimal inline write with the same rules.
	res, err := recordFactMemoryTx(ctx, tx, FactMemoryInput{
		ExplorationID: p.ExplorationID, Summary: summary,
		Detail:            firstString(m, "detail"),
		Evidence:          evidence,
		EvidenceRefs:      evidenceRefs,
		Confidence:        conf,
		Source:            firstString(m, "source"),
		Provenance:        "unverified",
		ProvenanceNote:    "applied from memory proposal " + fmt.Sprintf("#%d", p.ID),
		ClaimKey:          memoryProposalClaimKey(p),
		SupersedesFactID:  supersedesID,
		ContradictsFactID: firstInt64(m, "contradicts_fact_id"),
		SupersedesReason:  firstString(m, "supersedes_reason"),
		ProposalID:        p.ID,
		Origin:            origin,
	}, true)
	if err != nil {
		return 0, 0, err
	}
	return res.ID, res.SupersededPriorID, nil
}

func firstString(m map[string]any, key string) string {
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func firstInt64(m map[string]any, key string) int64 {
	switch v := m[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	}
	return 0
}

// recordFactMemoryTx is the transaction-scoped core of RecordFactMemory (used
// by proposal approval/auto-apply where the caller already holds a tx).
func recordFactMemoryTx(ctx context.Context, tx *sql.Tx, in FactMemoryInput, autoApply bool) (FactMemoryResult, error) {
	// Reuse RecordFactMemory logic by running it on a DB wrapper bound to the tx
	// is not possible with database/sql; implement a small forwarding transaction:
	// call the same helper through a dedicated *DB would escape the tx. To keep
	// atomicity, we duplicate the essential insertion path here for proposals.
	var res FactMemoryResult
	in.Summary = strings.TrimSpace(in.Summary)
	if in.ExplorationID <= 0 || in.Summary == "" {
		return res, fmt.Errorf("%w: exploration_id and summary are required", ErrFactMemoryInvalid)
	}
	conf := normalizeFactConfidence(in.Confidence)
	if conf == "" {
		conf = FactConfidenceInferred
	}
	claim := NormalizeClaimKey(in.ClaimKey)
	if claim == "" {
		claim = NormalizeClaimKey(in.Summary)
	}
	// F8: serialize same-claim fact writes per exploration (outer tx).
	if _, lerr := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, fmt.Sprintf("factmem:%d:%s", in.ExplorationID, claim)); lerr != nil {
		return res, lerr
	}
	// Find current facts same claim / explicit supersedes target.
	candidates := []currentFactRow{}
	seen := map[int64]bool{}
	if in.SupersedesFactID > 0 {
		row, err := getFactRowTx(ctx, tx, in.ExplorationID, in.SupersedesFactID)
		if err != nil {
			return res, err
		}
		if row == nil {
			return res, fmt.Errorf("%w: supersedes fact %d not found in exploration %d", ErrFactMemoryInvalid, in.SupersedesFactID, in.ExplorationID)
		}
		if row.State == "origin" || row.Origin == "origin" {
			return res, fmt.Errorf("%w: the task origin fact cannot be superseded", ErrFactMemoryInvalid)
		}
		candidates = append(candidates, *row)
		seen[row.ID] = true
	}
	same, err := listCurrentFactsByClaimTx(ctx, tx, in.ExplorationID, claim)
	if err != nil {
		return res, err
	}
	for _, r := range same {
		if !seen[r.ID] && r.State != "origin" {
			candidates = append(candidates, r)
			seen[r.ID] = true
		}
	}
	newRank := factConfidenceRank(conf)
	nonOperatorWrite := in.Origin != "" && in.Origin != "operator" && in.Origin != "obsidra"
	var supersede, conflicts, blocked []int64
	for _, old := range candidates {
		oldRank := factConfidenceRank(old.Conf)
		if nonOperatorWrite && newRank == factConfidenceRank(FactConfidenceVerified) && oldRank == factConfidenceRank(FactConfidenceVerified) {
			conflicts = append(conflicts, old.ID)
			blocked = append(blocked, old.ID)
			continue
		}
		if newRank < oldRank {
			conflicts = append(conflicts, old.ID)
			blocked = append(blocked, old.ID)
			continue
		}
		if in.ContradictsFactID > 0 && old.ID == in.ContradictsFactID && in.SupersedesFactID != old.ID {
			conflicts = append(conflicts, old.ID)
			continue
		}
		supersede = append(supersede, old.ID)
	}
	// F-L09: an explicit contradiction target with a different claim is not in the
	// same-claim candidate set; load it directly (same semantics as RecordFactMemory)
	// so operator-approved contradiction evidence is persisted, never dropped.
	if in.ContradictsFactID > 0 && !seen[in.ContradictsFactID] {
		row, err := getFactRowTx(ctx, tx, in.ExplorationID, in.ContradictsFactID)
		if err != nil {
			return res, err
		}
		if row == nil {
			return res, fmt.Errorf("%w: contradicts fact %d not found in exploration %d", ErrFactMemoryInvalid, in.ContradictsFactID, in.ExplorationID)
		}
		if row.State == "origin" || row.Origin == "origin" {
			return res, fmt.Errorf("%w: the task origin fact cannot be contradicted", ErrFactMemoryInvalid)
		}
		conflicts = append(conflicts, row.ID)
		blocked = append(blocked, row.ID)
	}
	now := time.Now().UTC()
	payload := map[string]any{"summary": in.Summary, "claim_key": claim, "confidence": conf, "recorded_at": now.Format(time.RFC3339)}
	if in.Detail != "" {
		payload["detail"] = in.Detail
	}
	if in.Evidence != "" {
		payload["evidence"] = in.Evidence
	}
	if in.Source != "" {
		payload["source"] = in.Source
	}
	if in.Provenance != "" {
		payload["provenance"] = in.Provenance
	}
	if in.ProvenanceNote != "" {
		payload["provenance_note"] = in.ProvenanceNote
	}
	if len(in.EvidenceRefs) > 0 {
		payload["evidence_refs"] = in.EvidenceRefs
	}
	if in.ProposalID > 0 {
		payload["proposal_id"] = in.ProposalID
	}
	if in.SupersedesReason != "" {
		payload["supersedes_reason"] = in.SupersedesReason
	}
	if len(supersede) > 0 {
		payload["supersedes"] = supersede
	}
	if len(conflicts) > 0 {
		payload["conflicts_with"] = conflicts
	}
	origin := strings.TrimSpace(in.Origin)
	if origin == "" {
		origin = "agent"
	}
	raw, _ := json.Marshal(payload)
	var newID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'fact',$2,5,'confirmed',$3) RETURNING id`, in.ExplorationID, string(raw), origin).Scan(&newID); err != nil {
		return res, err
	}
	for _, oldID := range supersede {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
VALUES($1,$2,'supersedes',$3) ON CONFLICT (exploration_id,src_id,rel,dst_id) DO NOTHING`, in.ExplorationID, newID, oldID); err != nil {
			return res, err
		}
		if err := annotateFactPayloadTx(ctx, tx, oldID, map[string]any{"superseded_by": newID, "superseded_at": now.Format(time.RFC3339)}); err != nil {
			return res, err
		}
	}
	for _, oldID := range conflicts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
VALUES($1,$2,'contradicts',$3) ON CONFLICT (exploration_id,src_id,rel,dst_id) DO NOTHING`, in.ExplorationID, newID, oldID); err != nil {
			return res, err
		}
		if err := annotateFactPayloadTx(ctx, tx, oldID, map[string]any{"contradicted_by": appendUniqueInt64(existingPayloadField(ctx, tx, oldID, "contradicted_by"), newID)}); err != nil {
			return res, err
		}
	}
	res = FactMemoryResult{ID: newID, ClaimKey: claim, SupersededFactIDs: supersede, ConflictFactIDs: conflicts, BlockedVerifiedIDs: blocked,
		Node: Node{ID: newID, Kind: KindFact, Payload: json.RawMessage(raw), Priority: 5, State: "confirmed", Origin: origin, CreatedAt: now}}
	if len(supersede) > 0 {
		res.SupersededPriorID = supersede[0]
	}
	return res, nil
}

// applyRelationProposalTx applies a relation proposal as an edge (without
// mutating observed/verified fact content).
func applyRelationProposalTx(ctx context.Context, tx *sql.Tx, p MemoryProposal, actor, reason string) (int64, int64, error) {
	m := decodeFactPayload(p.Payload)
	from := firstInt64(m, "from_fact_id")
	to := firstInt64(m, "to_fact_id")
	if from <= 0 || to <= 0 || from == to {
		return 0, 0, fmt.Errorf("%w: relation proposal requires distinct from_fact_id/to_fact_id", ErrMemoryProposalInvalid)
	}
	fromRow, err := getFactRowTx(ctx, tx, p.ExplorationID, from)
	if err != nil {
		return 0, 0, err
	}
	toRow, err := getFactRowTx(ctx, tx, p.ExplorationID, to)
	if err != nil {
		return 0, 0, err
	}
	if fromRow == nil || toRow == nil {
		return 0, 0, fmt.Errorf("%w: relation endpoints must be facts in the same exploration", ErrMemoryProposalInvalid)
	}
	// F-L04: the task origin fact is the immutable root of provenance. Relation
	// proposals must not supersede, contradict or otherwise annotate it (same
	// invariant as RecordFactMemory).
	if fromRow.State == "origin" || fromRow.Origin == "origin" || toRow.State == "origin" || toRow.Origin == "origin" {
		return 0, 0, fmt.Errorf("%w: relation proposals may not involve the task origin fact", ErrFactSupersedeForbidden)
	}
	// F1: relation endpoints must be current/non-retracted; stale (superseded or
	// retracted) facts cannot be sources/targets of new relation effects.
	stale := func(row *currentFactRow) bool {
		if row == nil {
			return true
		}
		if factSupersededBy(row.Payload) != 0 {
			return true
		}
		if r, _ := row.Payload["retracted"].(bool); r {
			return true
		}
		return false
	}
	if stale(fromRow) || stale(toRow) {
		return 0, 0, fmt.Errorf("%w: relation endpoints must be current non-retracted facts", ErrMemoryProposalInvalid)
	}
	rel, _ := m["relation"].(string)
	var edgeRel string
	switch strings.ToLower(strings.TrimSpace(rel)) {
	case "supersedes":
		if factConfidenceRank(toRow.Conf) >= factConfidenceRank(FactConfidenceObserved) {
			return 0, 0, fmt.Errorf("%w: cannot supersede observed/verified fact %d", ErrFactSupersedeForbidden, to)
		}
		if factConfidenceRank(fromRow.Conf) < factConfidenceRank(toRow.Conf) {
			return 0, 0, fmt.Errorf("%w: source rank must be >= target rank for supersedes", ErrFactSupersedeForbidden)
		}
		edgeRel = EdgeRelSupersedes
	case "contradicts":
		edgeRel = EdgeRelContradicts
	case "supports", "duplicates", "derived_from", "":
		edgeRel = EdgeRelDerivedFrom
	default:
		return 0, 0, fmt.Errorf("%w: unsupported relation %q", ErrMemoryProposalInvalid, rel)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
VALUES($1,$2,$3,$4) ON CONFLICT (exploration_id,src_id,rel,dst_id) DO NOTHING`, p.ExplorationID, from, edgeRel, to); err != nil {
		return 0, 0, err
	}
	now := time.Now().UTC()
	if edgeRel == EdgeRelSupersedes {
		if err := annotateFactPayloadTx(ctx, tx, to, map[string]any{"superseded_by": from, "superseded_at": now.Format(time.RFC3339)}); err != nil {
			return 0, 0, err
		}
		_ = annotateFactPayloadTx(ctx, tx, from, map[string]any{"supersedes": appendUniqueInt64(existingPayloadField(ctx, tx, from, "supersedes"), to)})
		return 0, to, nil
	}
	if edgeRel == EdgeRelContradicts {
		_ = annotateFactPayloadTx(ctx, tx, to, map[string]any{"contradicted_by": appendUniqueInt64(existingPayloadField(ctx, tx, to, "contradicted_by"), from)})
		_ = annotateFactPayloadTx(ctx, tx, from, map[string]any{"conflicts_with": appendUniqueInt64(existingPayloadField(ctx, tx, from, "conflicts_with"), to)})
	}
	return 0, 0, nil
}

func applyBlindspotProposalTx(ctx context.Context, tx *sql.Tx, p MemoryProposal, actor string) (int64, error) {
	m := decodeFactPayload(p.Payload)
	summary := memoryProposalSummary(p)
	if summary == "" {
		return 0, fmt.Errorf("%w: blindspot proposal requires text/summary", ErrMemoryProposalInvalid)
	}
	category := strings.ToLower(strings.TrimSpace(firstString(m, "category")))
	switch category {
	case BlindspotCategoryGap, BlindspotCategoryUnknown, BlindspotCategoryContradiction, BlindspotCategoryMissingEvidence, BlindspotCategoryOther:
	default:
		category = BlindspotCategoryGap
	}
	source := strings.ToLower(strings.TrimSpace(firstString(m, "source")))
	switch source {
	case BlindspotSourceDreamer, BlindspotSourceReviewer, BlindspotSourcePlanner, BlindspotSourceWorker, BlindspotSourceConflict, BlindspotSourceEdge, BlindspotSourceOperator:
	default:
		if actor == "obsidra" || actor == "operator" {
			source = BlindspotSourceOperator
		} else {
			source = BlindspotSourceDreamer
		}
	}
	evidence := json.RawMessage(`[]`)
	if raw, ok := m["evidence"]; ok {
		if b, err := json.Marshal(raw); err == nil {
			evidence = b
		}
	}
	key := firstString(m, "dedupe_key")
	if key == "" {
		key = BlindspotDedupeKey(fmt.Sprintf("task:%d|company:%d|exp:%d", p.TaskID, firstInt64(m, "company_id"), p.ExplorationID), category, summary)
	}
	detail := firstString(m, "detail")
	var id int64
	err := tx.QueryRowContext(ctx, `
INSERT INTO rsi_blindspots(dedupe_key,task_id,exploration_id,company_id,source,category,summary,detail,evidence,status,occurrences)
VALUES($1,NULLIF($2,0),NULLIF($3,0),NULLIF($4,0),$5,$6,$7,$8,$9::jsonb,'open',1)
ON CONFLICT (dedupe_key) DO UPDATE SET occurrences = rsi_blindspots.occurrences + 1, last_seen_at=now(), updated_at=now()
RETURNING id`, key, p.TaskID, p.ExplorationID, firstInt64(m, "company_id"), source, category, summary, detail, string(evidence)).Scan(&id)
	return id, err
}

// ReviewMemoryProposal approves/rejects/withdraws a proposal. Approving applies
// eligible fact/relation/blindspot proposals; rejecting an applied inferred
// fact retracts it without deleting history; rejected proposals never
// auto-reapply.
func (d *DB) ReviewMemoryProposal(ctx context.Context, id int64, action MemoryProposalAction, actor, reason string) (MemoryProposal, error) {
	if d == nil {
		return MemoryProposal{}, fmt.Errorf("no database")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return MemoryProposal{}, fmt.Errorf("%w: actor is required", ErrMemoryProposalInvalid)
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > memoryReasonMax {
		return MemoryProposal{}, fmt.Errorf("%w: reason exceeds %d characters", ErrMemoryProposalInvalid, memoryReasonMax)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return MemoryProposal{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	row := tx.QueryRowContext(ctx, `SELECT `+memoryProposalCols+` FROM rsi_memory_proposals WHERE id=$1 FOR UPDATE`, id)
	p, err := scanMemoryProposal(row)
	if errors.Is(err, sql.ErrNoRows) {
		return MemoryProposal{}, ErrMemoryProposalNotFound
	}
	if err != nil {
		return MemoryProposal{}, err
	}
	now := time.Now().UTC()
	updateProposal := func(status string, auto bool, appliedFact, supersedes *int64, reviewedBy, reviewReason string) (MemoryProposal, error) {
		if _, err := tx.ExecContext(ctx, `
UPDATE rsi_memory_proposals SET status=$2, auto_applied=$3, applied_fact_node_id=$4, supersedes_fact_id=$5,
reviewed_by=$6, reviewed_at=$7, review_reason=$8 WHERE id=$1`,
			id, status, auto, nullableInt64(appliedFact), nullableInt64(supersedes), reviewedBy, now, reviewReason); err != nil {
			return MemoryProposal{}, err
		}
		updated, err := scanMemoryProposal(tx.QueryRowContext(ctx, `SELECT `+memoryProposalCols+` FROM rsi_memory_proposals WHERE id=$1`, id))
		if err != nil {
			return MemoryProposal{}, err
		}
		return updated, nil
	}
	switch action {
	case MemoryProposalApprove:
		if p.Status == MemoryProposalStatusApplied {
			return MemoryProposal{}, ErrInvalidMemoryProposalTransition
		}
		if p.Status != MemoryProposalStatusPending {
			return MemoryProposal{}, fmt.Errorf("%w: only pending proposals can be approved (got %s)", ErrInvalidMemoryProposalTransition, p.Status)
		}
		var appliedFactID, supersedesID *int64
		switch p.Kind {
		case MemoryProposalKindFact:
			nodeID, sup, aerr := applyFactProposalTx(ctx, tx, p, actor, reason)
			if aerr != nil {
				return MemoryProposal{}, aerr
			}
			appliedFactID = &nodeID
			if sup > 0 {
				supersedesID = &sup
			}
		case MemoryProposalKindRelation:
			_, sup, aerr := applyRelationProposalTx(ctx, tx, p, actor, reason)
			if aerr != nil {
				return MemoryProposal{}, aerr
			}
			if sup > 0 {
				supersedesID = &sup
			}
		case MemoryProposalKindBlindspot:
			if _, berr := applyBlindspotProposalTx(ctx, tx, p, actor); berr != nil {
				return MemoryProposal{}, berr
			}
		case MemoryProposalKindCaution:
			// Applied as acknowledgement; no graph mutation.
		default:
			return MemoryProposal{}, fmt.Errorf("%w: proposal kind %q cannot be approved", ErrMemoryProposalInvalid, p.Kind)
		}
		updated, uerr := updateProposal(MemoryProposalStatusApplied, false, appliedFactID, supersedesID, actor, reason)
		if uerr != nil {
			return MemoryProposal{}, uerr
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: defaultActor(actor), Action: "memory_proposal.approve", ObjectKind: "memory_proposal", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
			Before: map[string]any{"status": p.Status}, After: map[string]any{"status": MemoryProposalStatusApplied, "kind": p.Kind, "applied_fact_node_id": appliedFactID, "supersedes_fact_id": supersedesID},
		}); err != nil {
			return MemoryProposal{}, err
		}
		if err := tx.Commit(); err != nil {
			return MemoryProposal{}, err
		}
		return updated, nil
	case MemoryProposalReject:
		if p.Status == MemoryProposalStatusRejected || p.Status == MemoryProposalStatusWithdrawn {
			return MemoryProposal{}, ErrInvalidMemoryProposalTransition
		}
		if p.Status == MemoryProposalStatusApplied {
			// Reverse every graph effect of the applied proposal (F2): retract the
			// applied fact/writeback node, restore facts it superseded, remove
			// contradiction annotations and relation edges. History is retained;
			// observed/verified facts are never retracted by rejection.
			if err := retractAppliedProposalEffectsTx(ctx, tx, p, id, reason, now); err != nil {
				return MemoryProposal{}, err
			}
		}
		if p.Kind == MemoryProposalKindBlindspot {
			// Advice rejection is durable beyond the proposal row: dismiss the
			// matching blindspot and withdraw this batch's Dreamer lesson evidence
			// (applied or still-pending advice; shadow mode has no lesson rows).
			if err := retractDreamerAdviceEffectsTx(ctx, tx, p, id, actor, reason, now); err != nil {
				return MemoryProposal{}, err
			}
		}
		updated, uerr := updateProposal(MemoryProposalStatusRejected, p.AutoApplied, p.AppliedFactNodeID, p.SupersedesFactID, actor, reason)
		if uerr != nil {
			return MemoryProposal{}, uerr
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: defaultActor(actor), Action: "memory_proposal.reject", ObjectKind: "memory_proposal", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
			Before: map[string]any{"status": p.Status}, After: map[string]any{"status": MemoryProposalStatusRejected, "applied_fact_node_id": p.AppliedFactNodeID},
		}); err != nil {
			return MemoryProposal{}, err
		}
		if err := tx.Commit(); err != nil {
			return MemoryProposal{}, err
		}
		return updated, nil
	case MemoryProposalWithdraw:
		if p.Status != MemoryProposalStatusPending {
			return MemoryProposal{}, fmt.Errorf("%w: only pending proposals can be withdrawn (got %s)", ErrInvalidMemoryProposalTransition, p.Status)
		}
		updated, uerr := updateProposal(MemoryProposalStatusWithdrawn, p.AutoApplied, p.AppliedFactNodeID, p.SupersedesFactID, actor, reason)
		if uerr != nil {
			return MemoryProposal{}, uerr
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: defaultActor(actor), Action: "memory_proposal.withdraw", ObjectKind: "memory_proposal", ObjectID: fmt.Sprintf("%d", id), Reason: reason,
			Before: map[string]any{"status": p.Status}, After: map[string]any{"status": MemoryProposalStatusWithdrawn},
		}); err != nil {
			return MemoryProposal{}, err
		}
		if err := tx.Commit(); err != nil {
			return MemoryProposal{}, err
		}
		return updated, nil
	default:
		return MemoryProposal{}, fmt.Errorf("%w: unknown action %q", ErrMemoryProposalInvalid, action)
	}
}

// clearFactPayloadKeysTx removes keys from a fact payload (used to restore
// facts whose superseded_by/contradicted_by annotation is reversed on rejection).
func clearFactPayloadKeysTx(ctx context.Context, tx *sql.Tx, nodeID int64, keys ...string) error {
	var raw []byte
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM exploration_nodes WHERE id=$1 FOR UPDATE`, nodeID).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	for _, k := range keys {
		delete(m, k)
	}
	out, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=$2 WHERE id=$1`, nodeID, string(out))
	return err
}

func removeInt64FromPayloadTx(ctx context.Context, tx *sql.Tx, nodeID int64, key string, removeID int64) error {
	var raw []byte
	if err := tx.QueryRowContext(ctx, `SELECT payload FROM exploration_nodes WHERE id=$1 FOR UPDATE`, nodeID).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	cur, _ := m[key].([]any)
	next := []any{}
	for _, v := range cur {
		switch x := v.(type) {
		case float64:
			if int64(x) != removeID {
				next = append(next, x)
			}
		case int64:
			if x != removeID {
				next = append(next, float64(x))
			}
		}
	}
	if len(next) == 0 {
		delete(m, key)
	} else {
		m[key] = next
	}
	out, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=$2 WHERE id=$1`, nodeID, string(out))
	return err
}

// retractAppliedProposalEffectsTx reverses an applied proposal's graph effects
// transactionally (F2): retract inferred applied fact/writeback nodes, restore
// superseded predecessors, remove contradiction annotations and relation edges.
func retractAppliedProposalEffectsTx(ctx context.Context, tx *sql.Tx, p MemoryProposal, proposalID int64, reason string, now time.Time) error {
	m := decodeFactPayload(p.Payload)
	if p.AppliedFactNodeID != nil && *p.AppliedFactNodeID > 0 {
		appliedID := *p.AppliedFactNodeID
		fact, ferr := getFactRowTx(ctx, tx, p.ExplorationID, appliedID)
		if ferr != nil {
			return ferr
		}
		if fact != nil {
			if factConfidenceRank(fact.Conf) >= factConfidenceRank(FactConfidenceObserved) {
				return fmt.Errorf("%w: applied fact %d is %s and cannot be retracted by proposal rejection", ErrFactSupersedeForbidden, fact.ID, fact.Conf)
			}
			rows, qerr := tx.QueryContext(ctx, `SELECT dst_id FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3`, p.ExplorationID, appliedID, EdgeRelSupersedes)
			if qerr != nil {
				return qerr
			}
			var restored []int64
			for rows.Next() {
				var oldID int64
				if err := rows.Scan(&oldID); err != nil {
					rows.Close()
					return err
				}
				restored = append(restored, oldID)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			if p.SupersedesFactID != nil && *p.SupersedesFactID > 0 {
				found := false
				for _, rid := range restored {
					if rid == *p.SupersedesFactID {
						found = true
					}
				}
				if !found {
					restored = append(restored, *p.SupersedesFactID)
				}
			}
			for _, oldID := range restored {
				if _, err := tx.ExecContext(ctx, `DELETE FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4`, p.ExplorationID, appliedID, EdgeRelSupersedes, oldID); err != nil {
					return err
				}
				oldFact, oerr := getFactRowTx(ctx, tx, p.ExplorationID, oldID)
				if oerr != nil {
					return oerr
				}
				if oldFact != nil && factSupersededBy(oldFact.Payload) == appliedID {
					if err := clearFactPayloadKeysTx(ctx, tx, oldID, "superseded_by", "superseded_at", "supersedes_reason"); err != nil {
						return err
					}
				}
			}
			crows, cerr := tx.QueryContext(ctx, `SELECT dst_id FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3`, p.ExplorationID, appliedID, EdgeRelContradicts)
			if cerr != nil {
				return cerr
			}
			var contradicted []int64
			for crows.Next() {
				var oldID int64
				if err := crows.Scan(&oldID); err != nil {
					crows.Close()
					return err
				}
				contradicted = append(contradicted, oldID)
			}
			crows.Close()
			for _, oldID := range contradicted {
				if _, err := tx.ExecContext(ctx, `DELETE FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4`, p.ExplorationID, appliedID, EdgeRelContradicts, oldID); err != nil {
					return err
				}
				if err := removeInt64FromPayloadTx(ctx, tx, oldID, "contradicted_by", appliedID); err != nil {
					return err
				}
			}
			if err := annotateFactPayloadTx(ctx, tx, appliedID, map[string]any{
				"retracted": true, "retracted_by_proposal": proposalID, "retracted_at": now.Format(time.RFC3339), "retracted_reason": reason,
			}); err != nil {
				return err
			}
		}
	}
	rel := strings.ToLower(strings.TrimSpace(firstString(m, "relation")))
	from := firstInt64(m, "from_fact_id")
	to := firstInt64(m, "to_fact_id")
	if from > 0 && to > 0 && from != to && rel != "" {
		edgeRel := ""
		switch rel {
		case "supersedes":
			edgeRel = EdgeRelSupersedes
		case "contradicts":
			edgeRel = EdgeRelContradicts
		case "", "supports", "duplicates", "derived_from":
			edgeRel = EdgeRelDerivedFrom
		}
		if edgeRel != "" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4`, p.ExplorationID, from, edgeRel, to); err != nil {
				return err
			}
			switch edgeRel {
			case EdgeRelSupersedes:
				toFact, terr := getFactRowTx(ctx, tx, p.ExplorationID, to)
				if terr != nil {
					return terr
				}
				if toFact != nil && factSupersededBy(toFact.Payload) == from {
					if err := clearFactPayloadKeysTx(ctx, tx, to, "superseded_by", "superseded_at", "supersedes_reason"); err != nil {
						return err
					}
				}
				if err := removeInt64FromPayloadTx(ctx, tx, from, "supersedes", to); err != nil {
					return err
				}
			case EdgeRelContradicts:
				if err := removeInt64FromPayloadTx(ctx, tx, to, "contradicted_by", from); err != nil {
					return err
				}
				if err := removeInt64FromPayloadTx(ctx, tx, from, "conflicts_with", to); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// retractDreamerAdviceEffectsTx makes an operator's rejection of a Dreamer advice
// proposal durable (F-L03): the matching blindspot is dismissed (if still open or
// reviewed) and only that advice's Dreamer-source lesson evidence (this batch +
// lesson action) is withdrawn. Lessons left without live evidence are retired;
// shared lessons with other live evidence remain. The proposal row and its
// rejected status remain the durable suppression key for later batches.
func retractDreamerAdviceEffectsTx(ctx context.Context, tx *sql.Tx, p MemoryProposal, proposalID int64, actor, reason string, now time.Time) error {
	m := decodeFactPayload(p.Payload)
	summary := memoryProposalSummary(p)
	if summary == "" {
		return nil
	}
	category := strings.ToLower(strings.TrimSpace(firstString(m, "category")))
	switch category {
	case BlindspotCategoryGap, BlindspotCategoryUnknown, BlindspotCategoryContradiction, BlindspotCategoryMissingEvidence, BlindspotCategoryOther:
	default:
		category = BlindspotCategoryGap
	}
	key := firstString(m, "dedupe_key")
	if key == "" {
		key = BlindspotDedupeKey(fmt.Sprintf("task:%d|company:%d|exp:%d", p.TaskID, firstInt64(m, "company_id"), p.ExplorationID), category, summary)
	}
	note := strings.TrimSpace(reason)
	if utf8.RuneCountInString(note) > memoryReasonMax {
		note = string([]rune(note)[:memoryReasonMax])
	}
	var blindspotID int64
	var blindspotStatus string
	berr := tx.QueryRowContext(ctx, `SELECT id,status FROM rsi_blindspots WHERE dedupe_key=$1 FOR UPDATE`, key).Scan(&blindspotID, &blindspotStatus)
	if berr != nil && !errors.Is(berr, sql.ErrNoRows) {
		return berr
	}
	if berr == nil && (blindspotStatus == BlindspotStatusOpen || blindspotStatus == BlindspotStatusReviewed) {
		if _, err := tx.ExecContext(ctx, `UPDATE rsi_blindspots
SET status='dismissed', resolved_by=$2, resolved_at=$3,
  resolution_note=CASE WHEN $4<>'' THEN $4 ELSE resolution_note END, updated_at=now()
WHERE id=$1`, blindspotID, defaultActor(actor), now, note); err != nil {
			return err
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: defaultActor(actor), Action: "blindspot.transition", ObjectKind: "blindspot", ObjectID: fmt.Sprintf("%d", blindspotID), Reason: note,
			Before: map[string]any{"status": blindspotStatus}, After: map[string]any{"status": BlindspotStatusDismissed, "memory_proposal_id": proposalID},
		}); err != nil {
			return err
		}
	}
	// Withdraw the advice's lesson evidence by its exact source batch and lesson
	// action. Other advice from the same batch or other batches stays intact.
	if p.BatchID <= 0 {
		return nil
	}
	action := lessonText(summary, lessonActionMax)
	if action == "" {
		return nil
	}
	if err := lockLessonRowsQ(ctx, tx, `
SELECT l.id FROM rsi_lessons l
WHERE l.kind='caution' AND lower(l.action)=lower($2)
  AND l.id IN (SELECT e.lesson_id FROM rsi_lesson_evidence e
               WHERE e.withdrawn_at IS NULL AND e.source_kind='dreamer' AND e.source_id=$1)
ORDER BY l.id FOR UPDATE`, p.BatchID, action); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `
UPDATE rsi_lesson_evidence e
SET withdrawn_at=now()
FROM rsi_lessons l
WHERE e.lesson_id=l.id
  AND e.withdrawn_at IS NULL
  AND e.source_kind='dreamer'
  AND e.source_id=$1
  AND l.kind='caution'
  AND lower(l.action)=lower($2)
RETURNING e.lesson_id`, p.BatchID, action)
	if err != nil {
		return err
	}
	ids, err := collectLessonIDs(rows)
	if err != nil {
		return err
	}
	return retireLessonsIfEmptyQ(ctx, tx, ids)
}

// autoApplyMemoryProposalTx auto-applies an eligible fact/relation proposal for
// Dreamer "on" writebacks. Blindspot proposals are always queued (pending) so
// operators see them; rejected same-claim fact proposals are never reapplied.
func autoApplyMemoryProposalTx(ctx context.Context, tx *sql.Tx, p MemoryProposal) (MemoryProposal, error) {
	now := time.Now().UTC()
	switch p.Kind {
	case MemoryProposalKindFact, MemoryProposalKindRelation:
		rejected, err := rejectedProposalLikeTx(ctx, tx, p.TaskID, memoryProposalSuppressionKey(p))
		if err != nil {
			return p, err
		}
		if rejected {
			// Leave pending (never auto-reapply a rejected claim/relation).
			return p, nil
		}
		var appliedFact, supersedes *int64
		switch p.Kind {
		case MemoryProposalKindFact:
			nodeID, sup, aerr := applyFactProposalTx(ctx, tx, p, "dreamer", "auto-applied by Dreamer (on mode)")
			if aerr != nil {
				if errors.Is(aerr, ErrFactSupersedeForbidden) {
					return p, nil
				}
				return p, aerr
			}
			appliedFact = &nodeID
			if sup > 0 {
				supersedes = &sup
			}
		case MemoryProposalKindRelation:
			_, sup, aerr := applyRelationProposalTx(ctx, tx, p, "dreamer", "auto-applied by Dreamer (on mode)")
			if aerr != nil {
				if errors.Is(aerr, ErrFactSupersedeForbidden) || errors.Is(aerr, ErrMemoryProposalInvalid) {
					return p, nil // leave pending for operator review
				}
				return p, aerr
			}
			if sup > 0 {
				supersedes = &sup
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE rsi_memory_proposals SET status='applied', auto_applied=true,
applied_fact_node_id=$2, supersedes_fact_id=$3, reviewed_by='dreamer-auto', reviewed_at=$4, review_reason='auto-applied in on mode' WHERE id=$1`,
			p.ID, nullableInt64(appliedFact), nullableInt64(supersedes), now); err != nil {
			return p, err
		}
		if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
			Actor: "dreamer", Action: "memory_proposal.auto_apply", ObjectKind: "memory_proposal", ObjectID: fmt.Sprintf("%d", p.ID),
			After: map[string]any{"status": "applied", "kind": p.Kind, "applied_fact_node_id": appliedFact, "supersedes_fact_id": supersedes},
		}); err != nil {
			return p, err
		}
	case MemoryProposalKindBlindspot:
		if _, err := applyBlindspotProposalTx(ctx, tx, p, "dreamer"); err != nil {
			return p, err
		}
		// Blindspot proposals remain operator-reviewable in the queue.
	}
	return scanMemoryProposal(tx.QueryRowContext(ctx, `SELECT `+memoryProposalCols+` FROM rsi_memory_proposals WHERE id=$1`, p.ID))
}

// DreamerProposalPayload is the subset of agent.DreamerProposal persisted by
// Dreamer memory proposals.
type DreamerProposalPayload struct {
	Kind       string `json:"kind"`
	Text       string `json:"text"`
	Relation   string `json:"relation,omitempty"`
	FromFactID int64  `json:"from_fact_id,omitempty"`
	ToFactID   int64  `json:"to_fact_id,omitempty"`
	Evidence   []struct {
		Kind  string `json:"kind"`
		ID    int64  `json:"id"`
		Quote string `json:"quote"`
	} `json:"evidence,omitempty"`
}

// storeDreamerMemoryProposalsTx persists proposals (and blindspots) from a
// Dreamer batch publication. In "on" mode writebacks are non-empty and
// eligible fact/relation proposals are auto-applied; in shadow mode writebacks
// are empty and proposals stay pending. Blindspot (advice) proposals are
// queued/deduped in both modes.
func storeDreamerMemoryProposalsTx(ctx context.Context, tx *sql.Tx, taskID, expID, batchID int64, payload json.RawMessage, writebacks []DreamerWriteback, recordIDs []int64) error {
	var batch struct {
		Proposals []DreamerProposalPayload `json:"proposals"`
	}
	if err := json.Unmarshal(payload, &batch); err != nil {
		return nil
	}
	applyMode := len(writebacks) > 0
	now := time.Now().UTC()
	for i, prop := range batch.Proposals {
		kind, _ := normalizeMemoryProposalKind(prop.Kind)
		payloadMap := map[string]any{
			"text": prop.Text, "kind": prop.Kind,
			"confidence": FactConfidenceInferred, "provenance": "unverified",
		}
		if kind == MemoryProposalKindFact {
			payloadMap["summary"] = prop.Text
			payloadMap["claim_key"] = NormalizeClaimKey(prop.Text)
		}
		if len(prop.Evidence) > 0 {
			ev := make([]map[string]any, 0, len(prop.Evidence))
			for _, c := range prop.Evidence {
				ev = append(ev, map[string]any{"kind": c.Kind, "id": c.ID, "quote": c.Quote})
			}
			payloadMap["evidence"] = ev
		}
		if prop.Kind == "relation" {
			payloadMap["relation"] = prop.Relation
			payloadMap["from_fact_id"] = prop.FromFactID
			payloadMap["to_fact_id"] = prop.ToFactID
		}
		if kind == MemoryProposalKindBlindspot {
			payloadMap["source"] = BlindspotSourceDreamer
			payloadMap["category"] = BlindspotCategoryGap
			payloadMap["detail"] = "Dreamer advice proposal from batch " + fmt.Sprintf("#%d", batchID)
		}
		rawPayload, _ := json.Marshal(payloadMap)
		index := i
		if index < len(recordIDs) && recordIDs[index] > 0 {
			// Recorded node ids are kept in proposal payload for provenance.
			payloadMap["writeback_node_id"] = recordIDs[index]
			marshaled, merr := json.Marshal(payloadMap)
			if merr != nil {
				return merr
			}
			rawPayload = marshaled
		}
		if kind == MemoryProposalKindBlindspot {
			// An operator-rejected advice claim is suppressed for later Dreamer
			// batches: do not queue a new pending proposal (and therefore do not
			// apply/re-upsert its blindspot or re-admit its lesson).
			rejected, rerr := rejectedProposalLikeTx(ctx, tx, taskID, proposalSuppressionKey(kind, payloadMap))
			if rerr != nil {
				return rerr
			}
			if rejected {
				continue
			}
		}
		p, created, err := createMemoryProposalQ(ctx, tx, MemoryProposalInput{
			TaskID: taskID, ExplorationID: expID, BatchID: batchID, ProposalIndex: index, Kind: kind,
			Payload: rawPayload, Confidence: FactConfidenceInferred, Provenance: "unverified",
		})
		if err != nil {
			return err
		}
		if !created {
			continue
		}
		wbNode := int64(0)
		if index < len(recordIDs) {
			wbNode = recordIDs[index]
		}
		if applyMode && wbNode > 0 {
			// On-mode writebacks already promoted the candidate into a node. Link
			// the proposal to that node (and apply relation/blindspot effects)
			// instead of creating a second fact node.
			var appliedFact, supersedes *int64
			appliedFact = &wbNode
			switch kind {
			case MemoryProposalKindFact:
				// Linked directly to the writeback fact node.
			case MemoryProposalKindRelation:
				if rejected, rerr := rejectedProposalLikeTx(ctx, tx, p.TaskID, memoryProposalSuppressionKey(p)); rerr != nil {
					return rerr
				} else if rejected {
					// Rejected relations never re-apply in later batches.
					continue
				}
				_, sup, aerr := applyRelationProposalTx(ctx, tx, p, "dreamer", "auto-applied by Dreamer (on mode)")
				if aerr != nil {
					// Unsupported/invalid relation stays pending for operator review.
					continue
				}
				if sup > 0 {
					supersedes = &sup
				}
				// R2: keep the linked relation-text writeback node so rejection can
				// retract it along with the edge (appliedFact stays &wbNode).
			case MemoryProposalKindBlindspot:
				if _, berr := applyBlindspotProposalTx(ctx, tx, p, "dreamer"); berr != nil {
					return berr
				}
			case MemoryProposalKindCaution:
				appliedFact = nil
			default:
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE rsi_memory_proposals SET status='applied', auto_applied=true,
applied_fact_node_id=$2, supersedes_fact_id=$3, reviewed_by='dreamer-auto', reviewed_at=$4, review_reason='auto-applied in on mode' WHERE id=$1`,
				p.ID, nullableInt64(appliedFact), nullableInt64(supersedes), now); err != nil {
				return err
			}
			if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{
				Actor: "dreamer", Action: "memory_proposal.auto_apply", ObjectKind: "memory_proposal", ObjectID: fmt.Sprintf("%d", p.ID),
				After: map[string]any{"status": "applied", "kind": kind, "applied_fact_node_id": appliedFact, "supersedes_fact_id": supersedes},
			}); err != nil {
				return err
			}
			continue
		}
		if applyMode {
			if _, err := autoApplyMemoryProposalTx(ctx, tx, p); err != nil {
				return err
			}
		} else if kind == MemoryProposalKindBlindspot {
			if _, err := applyBlindspotProposalTx(ctx, tx, p, "dreamer"); err != nil {
				return err
			}
		}
	}
	return nil
}

// MemoryHealth is a compact operator view of memory lifecycle health.
type MemoryHealth struct {
	FactsTotal        int `json:"facts_total"`
	FactsCurrent      int `json:"facts_current"`
	FactsSuperseded   int `json:"facts_superseded"`
	FactsRetracted    int `json:"facts_retracted"`
	Conflicts         int `json:"conflicts"`
	ProposalsPending  int `json:"proposals_pending"`
	ProposalsApplied  int `json:"proposals_applied"`
	ProposalsRejected int `json:"proposals_rejected"`
	BlindspotsOpen    int `json:"blindspots_open"`
	BlindspotsTotal   int `json:"blindspots_total"`
}

// MemoryHealthForTask computes memory lifecycle counts for a task/exploration.
func (d *DB) MemoryHealthForTask(ctx context.Context, taskID, expID int64) (MemoryHealth, error) {
	var h MemoryHealth
	if d == nil {
		return h, fmt.Errorf("no database")
	}
	if err := d.QueryRowContext(ctx, `SELECT
  count(*) FILTER (WHERE kind='fact' AND state<>'origin'),
  count(*) FILTER (WHERE kind='fact' AND state<>'origin' AND COALESCE(payload->>'superseded_by','')='' AND COALESCE(payload->>'retracted','false')<>'true'),
  count(*) FILTER (WHERE kind='fact' AND state<>'origin' AND COALESCE(payload->>'superseded_by','')<>''),
  count(*) FILTER (WHERE kind='fact' AND state<>'origin' AND COALESCE(payload->>'retracted','false')='true')
FROM exploration_nodes WHERE exploration_id=$1`, expID).Scan(&h.FactsTotal, &h.FactsCurrent, &h.FactsSuperseded, &h.FactsRetracted); err != nil {
		return h, err
	}
	_ = d.QueryRowContext(ctx, `SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND rel='contradicts'`, expID).Scan(&h.Conflicts)
	if taskID > 0 {
		_ = d.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='pending'), count(*) FILTER (WHERE status='applied'), count(*) FILTER (WHERE status='rejected') FROM rsi_memory_proposals WHERE task_id=$1`, taskID).Scan(&h.ProposalsPending, &h.ProposalsApplied, &h.ProposalsRejected)
		_ = d.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE status='open'), count(*) FROM rsi_blindspots WHERE task_id=$1`, taskID).Scan(&h.BlindspotsOpen, &h.BlindspotsTotal)
	}
	return h, nil
}

// sortNodesDesc is a small helper kept for deterministic test helpers.
func sortNodesDesc(nodes []Node) {
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID })
}

// FactPayloadCurrent reports whether a fact payload is current (not superseded
// and not retracted). Used by agent memory views for payload-annotated facts.
func FactPayloadCurrent(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	m := decodeFactPayload(raw)
	if factRetracted(m) {
		return false
	}
	if factSupersededBy(m) != 0 {
		return false
	}
	switch v := m["superseded_by"].(type) {
	case nil:
		return true
	case string:
		t := strings.TrimSpace(v)
		return t == "" || t == "0"
	default:
		return false
	}
}

// ListCurrentFactsPageWithSources is the current-only sibling of
// ListByKindPageWithSources for facts: superseded/retracted facts are hidden
// and the total/has_more reflect current facts only. include_superseded callers
// keep using ListByKindPageWithSources.
func (s *ExplorationStore) ListCurrentFactsPageWithSources(before int64, limit int, q string) ([]*Node, bool, int, error) {
	if limit <= 0 {
		limit = 20
	}
	all, _, _, err := s.ListByKindPageWithSources(KindFact, 0, 5000, q)
	if err != nil {
		return nil, false, 0, err
	}
	filtered := make([]*Node, 0, len(all))
	for _, n := range all {
		if n == nil || n.Kind != KindFact || n.State == "origin" || !FactPayloadCurrent(n.Payload) {
			continue
		}
		if before > 0 && n.ID >= before {
			continue
		}
		filtered = append(filtered, n)
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].ID > filtered[j].ID })
	total := len(filtered)
	hasMore := total > limit
	if hasMore {
		filtered = filtered[:limit]
	}
	return filtered, hasMore, total, nil
}
