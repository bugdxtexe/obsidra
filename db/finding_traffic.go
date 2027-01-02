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
	"unicode"

	"obsidra/notify"
)

var (
	ErrEvidenceConflict = errors.New("traffic evidence has changed; refresh and try again")
	ErrFindingNotFound  = errors.New("finding not found")
	ErrEvidenceNotFound = errors.New("traffic evidence not found")
)

// This lock covers the evidence filesystem as well as its SQL references. All
// processes sharing the database use it, including readers, exports and GC.
const findingEvidenceLockKey int64 = 7337741004

func (d *DB) WithEvidenceTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	// FlowID is an alias for the captured exchange/flow id (gori-style flow
	// citations); either field identifies the exchange.
	FlowID string `json:"flow_id,omitempty"`
	Role   string `json:"role"`
	Note   string `json:"note"`
}

func NormalizeTrafficRefs(refs []TrafficRef) ([]TrafficRef, error) {
	out := make([]TrafficRef, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref.TrafficID = strings.TrimSpace(ref.TrafficID)
		ref.FlowID = strings.TrimSpace(ref.FlowID)
		if ref.TrafficID == "" && ref.FlowID != "" {
			ref.TrafficID = ref.FlowID
		}
		if ref.TrafficID != "" && ref.FlowID != "" && ref.TrafficID != ref.FlowID {
			return nil, fmt.Errorf("traffic_id %q and flow_id %q refer to different exchanges; pass one id", ref.TrafficID, ref.FlowID)
		}
		if ref.TrafficID == "" {
			return nil, errors.New("traffic_id (or flow_id) must not be empty")
		}
		// Models occasionally paste a whole note/role sentence, a placeholder,
		// or an invisible-character copy into traffic_id. Those cannot be a
		// real exchange id; reject them before the evidence lookup so the
		// caller gets an actionable validation error instead of a raw SQL
		// "no rows" from ReadEvidence.
		for _, r := range ref.TrafficID {
			if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return nil, fmt.Errorf(
					"invalid traffic_id %q: contains whitespace, control or zero-width characters; pass the exact exchange id from traffic_search (for example 1797323142193253165-4049), not role/note text; omit traffic_refs if no real exchange matched",
					ref.TrafficID)
			}
		}
		if ref.Role == "" {
			ref.Role = "supporting"
		}
		if !ValidTrafficRole(ref.Role) {
			return nil, fmt.Errorf("invalid traffic role %q", ref.Role)
		}
		if !seen[ref.TrafficID] {
			out = append(out, ref)
			seen[ref.TrafficID] = true
		}
	}
	return out, nil
}

func ValidTrafficRole(role string) bool {
	return role == "baseline" || role == "proof" || role == "verification" || role == "supporting"
}

type TrafficEvidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	CreatedAt       time.Time `json:"created_at"`
}

type FindingTrafficBinding struct {
	ID         int64                   `json:"id,string"`
	FindingID  int64                   `json:"finding_id,string"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

type FindingTraffic struct {
	FindingID     int64                   `json:"finding_id,string"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
}

type PreparedTrafficEvidence struct {
	Ref      TrafficRef
	Snapshot TrafficEvidenceSnapshot
}

// Normalize makes the snapshot's text columns safe for PostgreSQL. URL and the
// head blocks come straight off the wire, so a target answering with a non-UTF-8
// header (a GBK `Content-Disposition: filename=...`, a NUL byte) would otherwise
// abort the INSERT and roll back the whole finding — losing a confirmed finding
// over a malformed response header. Applied before hashing so the ID always
// matches the bytes that actually land in the table.
func (s TrafficEvidenceSnapshot) Normalize() TrafficEvidenceSnapshot {
	s.SourceTrafficID = utf8Clean(s.SourceTrafficID)
	s.URL = utf8Clean(s.URL)
	s.Method = utf8Clean(s.Method)
	s.ContentType = utf8Clean(s.ContentType)
	s.ReqHead = utf8Clean(s.ReqHead)
	s.RespHead = utf8Clean(s.RespHead)
	return s
}

func TrafficSnapshotID(snapshot TrafficEvidenceSnapshot) string {
	snapshot = snapshot.Normalize()
	snapshot.ID = ""
	snapshot.CreatedAt = time.Time{}
	raw, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// LockTaskEvidenceTx serializes writes with archive queueing (which locks the
// same task row). Once queued, its snapshot must not acquire new evidence.
func LockTaskEvidenceTx(tx *sql.Tx, taskID int64) error {
	if taskID == 0 {
		return nil
	}
	var deleted sql.NullTime
	if err := tx.QueryRow(`SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&deleted); err != nil {
		return err
	}
	if deleted.Valid {
		return ErrTaskArchiveState
	}
	var state string
	err := tx.QueryRow(`SELECT state FROM task_archives WHERE task_id=$1`, taskID).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && state != ArchiveFailed {
		return ErrTaskArchiveState
	}
	return nil
}

func LockFindingEvidenceTx(tx *sql.Tx, findingID int64, version *int64) error {
	var taskID sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if err := LockTaskEvidenceTx(tx, taskID.Int64); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(`SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if version != nil && *version != current {
		return ErrEvidenceConflict
	}
	return nil
}

func InsertEvidenceSnapshotTx(tx *sql.Tx, s TrafficEvidenceSnapshot) error {
	if s.ID != TrafficSnapshotID(s) {
		return errors.New("evidence snapshot metadata hash mismatch")
	}
	// The ID was computed over the normalized form; store those same bytes.
	id := s.ID
	s = s.Normalize()
	s.ID = id
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	_, err := tx.Exec(`INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(id) DO NOTHING`,
		s.ID, s.SourceTrafficID, s.CapturedAt, s.URL, s.Method, s.Status, s.ContentType, s.ReqHead, s.RespHead, s.ReqHash, s.RespHash, s.ReqLen, s.RespLen, s.CreatedAt)
	return err
}

func AddFindingTrafficTx(tx *sql.Tx, findingID int64, prepared []PreparedTrafficEvidence) error {
	var position int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=$1`, findingID).Scan(&position); err != nil {
		return err
	}
	changed := false
	for _, item := range prepared {
		if err := InsertEvidenceSnapshotTx(tx, item.Snapshot); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1`, item.Snapshot.ID); err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING`, findingID, item.Snapshot.ID, item.Ref.Role, item.Ref.Note, position)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			changed = true
			position++
		}
	}
	if changed {
		return bumpEvidenceVersionTx(tx, findingID)
	}
	return nil
}

func bumpEvidenceVersionTx(tx *sql.Tx, findingID int64) error {
	if _, err := tx.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID); err != nil {
		return err
	}
	// T101: any evidence-version change invalidates cold-review acceptance in the
	// same transaction (clear + event + audit), then re-gates deliverable findings
	// to needs_evidence so stale proof cannot stay deliverable.
	had, ierr := invalidateColdBindingTx(context.Background(), tx, findingID, "evidence version changed", "system")
	if ierr != nil {
		return ierr
	}
	if had {
		return regradeColdFindingTx(context.Background(), tx, findingID, FindingNeedsEvidence, "evidence version changed")
	}
	return nil
}

func FindingTrafficTx(tx *sql.Tx, findingID int64) (*FindingTraffic, error) {
	out := &FindingTraffic{FindingID: findingID, Bindings: []FindingTrafficBinding{}}
	if err := tx.QueryRow(`SELECT evidence_version,report_evidence_version FROM findings WHERE id=$1`, findingID).Scan(&out.Version, &out.ReportVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}
	rows, err := tx.Query(`SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b FindingTrafficBinding
		var raw []byte
		if err := rows.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position, &b.CreatedAt, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &b.Snapshot); err != nil {
			return nil, err
		}
		out.Bindings = append(out.Bindings, b)
	}
	return out, rows.Err()
}

// FindingProofRefs returns the concrete proof references attached to a finding:
// bound traffic-evidence snapshot ids plus artifact receipt refs. Capability
// auto-extraction uses this gate so prose keyword mentions without attached
// proof never mint a verified capability.
func (d *DB) FindingProofRefs(ctx context.Context, findingID int64) ([]string, error) {
	if d == nil || findingID <= 0 {
		return nil, nil
	}
	out := []string{}
	rows, err := d.QueryContext(ctx, `SELECT snapshot_id FROM finding_traffic_bindings WHERE finding_id=$1 ORDER BY position, id`, findingID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		if id != "" {
			out = append(out, id)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	receipts, err := d.QueryContext(ctx, `SELECT id FROM finding_receipts WHERE finding_id=$1 ORDER BY id`, findingID)
	if err != nil {
		return nil, err
	}
	defer receipts.Close()
	for receipts.Next() {
		var id int64
		if err := receipts.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("receipt:%d", id))
	}
	return out, receipts.Err()
}

func (d *DB) GetFindingTraffic(ctx context.Context, findingID int64) (out *FindingTraffic, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = FindingTrafficTx(tx, findingID); return e })
	return
}

func (d *DB) EditFindingTraffic(ctx context.Context, findingID, bindingID, version int64, role, note *string, remove bool, order []int64) error {
	if role != nil && !ValidTrafficRole(*role) {
		return errors.New("invalid traffic role")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, &version); err != nil {
			return err
		}
		if order != nil {
			current, err := FindingTrafficTx(tx, findingID)
			if err != nil {
				return err
			}
			if len(order) != len(current.Bindings) {
				return ErrEvidenceConflict
			}
			ids := map[int64]bool{}
			for _, b := range current.Bindings {
				ids[b.ID] = true
			}
			for position, id := range order {
				if !ids[id] {
					return ErrEvidenceConflict
				}
				delete(ids, id)
				if _, err := tx.Exec(`UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3`, position, findingID, id); err != nil {
					return err
				}
			}
		} else {
			var res sql.Result
			var err error
			if remove {
				res, err = tx.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2`, findingID, bindingID)
			} else {
				res, err = tx.Exec(`UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2`, findingID, bindingID, role, note)
			}
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrEvidenceNotFound
			}
			// Removing or changing the role of a bound evidence snapshot invalidates any
			// prior verification verdict so a finding whose proof was removed or downgraded
			// cannot pass triage on a stale verified status.
			if remove || role != nil {
				if _, err := tx.Exec(`UPDATE findings SET verification_status=$2, verification_note='evidence bindings modified since last verification' WHERE id=$1 AND verification_status=$3`,
					findingID, VerificationNotAssessed, VerificationVerified); err != nil {
					return err
				}
			}
		}
		return bumpEvidenceVersionTx(tx, findingID)
	})
}

type RecordFindingInput struct {
	TaskID, ExplorationID, IntentID                      int64
	VulnClass, Name, Severity, Summary, Evidence, Worker string
	AssetIDs                                             []int64
	// Submit-ready sections, captured at filing time. Empty stays empty: an absent
	// impact section is honest, an invented one is not.
	Description, Impact, Remediation string
	// Structured claim boundary: conditions under which the effect was observed,
	// controls/baseline evidence, the raw observation, the inference drawn from
	// it, and what remains unknown. Stored on the finding node as "claim".
	Conditions, Controls, Observed, Inference, Unknowns string
	// NewInformation is required by report_finding when the same fingerprint was
	// previously dismissed; it is stored in the finding claim for reviewer context.
	NewInformation string
	// Status overrides the default 'pending' when the recorder decided the finding is
	// not collectable. AcceptanceReason documents that decision for the operator.
	Status           string
	AcceptanceReason string
	// EvidenceHintNodeID records the hint node the reporter cited at filing time.
	// Read-only reconciliation can then project its structured traffic_refs when
	// they were not bound at filing (auto-binding off, or a hint handoff that was
	// never expanded); it never writes bindings or changes verification. Zero =
	// unlinked.
	EvidenceHintNodeID int64
}

type RecordedFinding struct {
	FindingID int64           `json:"finding_id,string"`
	NodeID    int64           `json:"finding_node_id,string"`
	Traffic   *FindingTraffic `json:"traffic"`
}

// ctx is the caller's context for this transaction (not context.Background() taken
// internally): the push-event insert added inside the transaction must honor the caller's
// cancellation and timeout too.
func RecordFindingTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	// Enforce the title rule at this one write chokepoint so every caller complies; the detail
	// carried in an overlong name moves to the summary instead of being dropped.
	if title, shortened := DeriveFindingTitle(in.Name); shortened {
		in.Summary = PreserveFindingDetail(in.Name, in.Summary)
		in.Name = title
	}
	if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return nil, err
	}
	if in.TaskID > 0 {
		var expID int64
		if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, in.TaskID).Scan(&expID); err != nil {
			return nil, err
		}
		if expID != in.ExplorationID {
			return nil, errors.New("the finding's task does not match the exploration record")
		}
	}
	if in.IntentID > 0 {
		var ok bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')`, in.IntentID, in.ExplorationID).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("intent_id must be an intent of this task (linked-task intents are read-only)")
		}
	}
	// The payload carries the prose the deliverable renders. Description, impact and
	// remediation live here as well as in the findings row so the report can render a
	// finding straight from the graph without a second query.
	payloadFields := map[string]any{"vulnclass": in.VulnClass, "name": in.Name, "severity": in.Severity, "summary": in.Summary, "evidence": map[string]any{"by": in.Worker, "poc": in.Evidence}}
	for k, v := range map[string]string{"description": in.Description, "impact": in.Impact, "remediation": in.Remediation} {
		if v != "" {
			payloadFields[k] = v
		}
	}
	claim := map[string]any{}
	for k, v := range map[string]string{
		"conditions": in.Conditions, "controls": in.Controls, "observed": in.Observed,
		"inference": in.Inference, "unknowns": in.Unknowns,
	} {
		if strings.TrimSpace(v) != "" {
			claim[k] = v
		}
	}
	if strings.TrimSpace(in.NewInformation) != "" {
		claim["new_information"] = strings.TrimSpace(in.NewInformation)
	}
	if len(claim) > 0 {
		payloadFields["claim"] = claim
	}
	payload, _ := json.Marshal(payloadFields)
	out := &RecordedFinding{}
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'finding',$2,9,'confirmed',$3) RETURNING id`, in.ExplorationID, string(payload), in.Worker).Scan(&out.NodeID); err != nil {
		return nil, err
	}
	for _, asset := range in.AssetIDs {
		// Same rule as AddNode: a stale asset id must not abort the finding write.
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id)
SELECT $1, id FROM assets WHERE id=$2
ON CONFLICT DO NOTHING`, out.NodeID, asset); err != nil {
			return nil, err
		}
	}
	if in.IntentID > 0 {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4)`, in.ExplorationID, in.IntentID, RelYields, out.NodeID); err != nil {
			return nil, err
		}
	}
	assets := in.AssetIDs
	if assets == nil {
		assets = []int64{}
	}
	raw, _ := json.Marshal(assets)
	// One canonical class vocabulary: "information-disclosure", "Information Disclosure" and
	// "info disclosure" are the same root cause, and dedupe candidates compare this column.
	// Free-text classes at write time made cross-vocabulary duplicates invisible.
	class := NormalizeIntentClass(in.VulnClass)
	in.VulnClass = class
	if err := tx.QueryRow(`INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,
		description,impact,remediation,status,acceptance_reason,evidence_hint_node_id)
VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,COALESCE(NULLIF($13,''),'pending'),$14,NULLIF($15,0)) RETURNING id`,
		in.TaskID, out.NodeID, class, in.Name, in.Severity, in.Summary, in.Evidence, in.Worker, string(raw),
		in.Description, in.Impact, in.Remediation, in.Status, in.AcceptanceReason, in.EvidenceHintNodeID).Scan(&out.FindingID); err != nil {
		return nil, err
	}
	// Records a push event in the **same transaction**: committing guarantees "finding written"
	// and "push task exists" are atomic together, with no window where the commit succeeds but
	// nothing was queued and the message is lost forever. A failure here is isolated to the
	// savepoint and does not affect the finding write (see the function comment), so the return
	// value is ignored.
	RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, out.FindingID, notify.Snapshot{
		Kind:      notify.EventFindingCreated,
		FindingID: out.FindingID,
		TaskID:    in.TaskID,
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Severity:  in.Severity,
		Summary:   in.Summary,
		AssetIDs:  assets,
	})
	// Same transaction as the finding: the worker's report path used to skip case
	// linking entirely, so duplicates from report_finding never consolidated.
	if _, _, err := linkFindingCase(ctx, tx, out.FindingID); err != nil {
		logDiscarded(fmt.Sprintf("RecordFindingTx linkFindingCase finding_id=%d", out.FindingID), err)
	}
	if err := AddFindingTrafficTx(tx, out.FindingID, prepared); err != nil {
		return nil, err
	}
	var err error
	out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
	return out, err
}

// RecordFinding is the atomic legacy/no-recorder path used by tools and tests.
func (s *ExplorationStore) RecordFinding(ctx context.Context, in RecordFindingInput) (out *RecordedFinding, err error) {
	in.ExplorationID = s.expID
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = RecordFindingTx(ctx, tx, in, nil); return e })
	if err == nil && out != nil {
		s.db.ApplyFindingRecordHooks(context.WithoutCancel(ctx), out.FindingID)
	}
	return
}

func (d *DB) FindingIDByNodeID(nodeID int64) (id int64, err error) {
	err = d.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id)
	return
}

// PopulateFindingTrafficIDs only enriches already-visible nodes. It performs no
// discovery or ID guessing, and leaves the legacy node ID unchanged.
func (s *ExplorationStore) PopulateFindingTrafficIDs(nodes []*Node) error {
	byID := map[int64]*Node{}
	var args []any
	var placeholders []string
	for _, n := range nodes {
		if n == nil || n.Kind != KindFinding || byID[n.ID] != nil {
			continue
		}
		byID[n.ID] = n
		args = append(args, n.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(args) == 0 {
		return nil
	}
	rows, err := s.db.Query(`SELECT f.id,f.node_id,(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) FROM findings f WHERE f.node_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var findingID, nodeID int64
		var count int
		if err := rows.Scan(&findingID, &nodeID, &count); err != nil {
			return err
		}
		n := byID[nodeID]
		n.FindingID, n.FindingNodeID, n.TrafficCount = findingID, nodeID, count
	}
	return rows.Err()
}

func (d *DB) SetFindingReportVersionByNodeID(ctx context.Context, nodeID int64, report string, version *int64) (n int64, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var id int64
		if err := tx.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if err := LockFindingEvidenceTx(tx, id, version); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1`, id, report, version)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		if err == nil && n > 0 {
			logDiscarded(fmt.Sprintf("SetFindingReportVersionByNodeID appendFindingEvent finding_node_id=%d", nodeID), appendFindingEventTx(ctx, tx, FindingEvent{
				FindingID: id, Kind: "report", Actor: "system", Field: "report",
				NewValue: fmt.Sprintf("len=%d", len(report)),
			}))
			had, ierr := invalidateColdBindingTx(ctx, tx, id, "finding report changed", "system")
			if ierr != nil {
				return ierr
			}
			if had {
				if rerr := regradeColdFindingTx(ctx, tx, id, FindingNeedsReview, "finding report changed"); rerr != nil {
					return rerr
				}
			}
		}
		return err
	})
	return
}

// SetFindingReportAndClaimVersionByNodeID atomically replaces a finding's
// detailed report and its structured claim (conditions/controls/observed/
// inference/unknowns), bumping evidence_version so the old cold-review packet
// cannot be reused. The claim lives in the finding node payload; the report and
// version live on the findings row. A claim correction is new evidence for the
// cold reviewers, not a cosmetic edit.
func (d *DB) SetFindingReportAndClaimVersionByNodeID(ctx context.Context, nodeID int64, report string, claim map[string]string, version *int64) (n int64, err error) {
	if len(claim) == 0 {
		return d.SetFindingReportVersionByNodeID(ctx, nodeID, report, version)
	}
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var id int64
		if qerr := tx.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id); qerr != nil {
			if errors.Is(qerr, sql.ErrNoRows) {
				return nil
			}
			return qerr
		}
		if lerr := LockFindingEvidenceTx(tx, id, version); lerr != nil {
			return lerr
		}
		claimJSON, jerr := json.Marshal(claim)
		if jerr != nil {
			return jerr
		}
		res, uerr := tx.Exec(`UPDATE findings
SET report=$2, evidence_version=evidence_version+1, report_evidence_version=evidence_version+1
WHERE id=$1`, id, report)
		if uerr != nil {
			return uerr
		}
		n, uerr = res.RowsAffected()
		if uerr != nil || n == 0 {
			return uerr
		}
		// Merge the five corrected fields into the existing claim object so
		// non-corrected keys such as new_information survive a report update.
		nres, nerr := tx.Exec(`UPDATE exploration_nodes
SET payload=jsonb_set(payload, '{claim}', COALESCE(payload->'claim','{}'::jsonb) || $2::jsonb, true), content_version=content_version+1, updated_at=now()
WHERE id=$1`, nodeID, string(claimJSON))
		if nerr != nil {
			return nerr
		}
		if nn, _ := nres.RowsAffected(); nn != 1 {
			return fmt.Errorf("finding node %d claim update affected %d rows", nodeID, nn)
		}
		if aerr := appendFindingEventTx(ctx, tx, FindingEvent{
			FindingID: id, Kind: "report", Actor: "system", Field: "report",
			NewValue: fmt.Sprintf("len=%d", len(report)),
		}); aerr != nil {
			return aerr
		}
		if aerr := appendFindingEventTx(ctx, tx, FindingEvent{
			FindingID: id, Kind: "claim", Actor: "system", Field: "claim",
			NewValue: fmt.Sprintf("keys=%d bytes=%d", len(claim), len(claimJSON)),
			Note:     "structured claim corrected; evidence_version bumped for cold re-review",
		}); aerr != nil {
			return aerr
		}
		had, ierr := invalidateColdBindingTx(ctx, tx, id, "structured claim updated", "system")
		if ierr != nil {
			return ierr
		}
		if had {
			if rerr := regradeColdFindingTx(ctx, tx, id, FindingNeedsReview, "structured claim updated"); rerr != nil {
				return rerr
			}
		}
		return nil
	})
	return
}
