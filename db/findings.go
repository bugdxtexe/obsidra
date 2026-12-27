package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"obsidra/notify"
)

// DBFinding is a row in the standalone findings table. It persists across task
// deletion unless the caller explicitly requests related finding cleanup.
type DBFinding struct {
	TrafficCount          int
	EvidenceVersion       int64
	ReportEvidenceVersion int64
	TrafficBindings       []FindingTrafficBinding // populated only for export

	ID        int64
	TaskID    *int64
	NodeID    *int64
	VulnClass string
	Name      string // Vulnerability name (human-readable title); when empty the UI falls back to VulnClass
	Severity  string
	Summary   string
	Evidence  string
	Worker    string
	AssetIDs  []int64
	Status    string
	Report    string // Full report (Markdown); filled only by GetFinding, list queries omit it
	// Submit-ready report sections, captured when the finding is filed. The deliverable
	// renders them instead of asking a reviewer to reconstruct impact from the summary.
	Description      string
	Impact           string
	Remediation      string
	AcceptanceReason string // verdict rationale; empty when it was accepted at record time
	// Structured verdict provenance. MissingEvidence is the user-facing checklist (the reason
	// column used to carry it glued onto the prose); TriageActor/TriageAt say who set the current
	// verdict and when, so a quarantined/needs_evidence state is auditable, not just a badge.
	MissingEvidence []string
	TriageActor     string
	TriageAt        string
	// Triage explanation and links: duplicate_of points at the canonical finding, and
	// verification_* explain what proof the triager accepted or wants.
	DuplicateOf      int64
	Verification     string
	VerificationNote string
	POELevel         int
	CreatedAt        time.Time
	TaskDescription  string // populated via LEFT JOIN on tasks
}

// Finding triage states (findings.status).
const (
	FindingPending       = "pending"        // pending triage
	FindingInProgress    = "in_progress"    // in progress
	FindingConfirmed     = "confirmed"      // confirmed (real vulnerability, not yet fixed)
	FindingResolved      = "resolved"       // handled
	FindingFixed         = "fixed"          // fixed
	FindingFalsePositive = "false_positive" // false positive
	FindingIgnored       = "ignored"        // ignored
	FindingDuplicate     = "duplicate"      // duplicate
	FindingRiskAccepted  = "risk_accepted"  // risk accepted
	// Pending LLM triage states. The triager owns these transitions; no keyword
	// classifier may set them.
	FindingNeedsEvidence = "needs_evidence" // triager wants more proof
	FindingNeedsReview   = "needs_review"   // operator decision required
	// FindingQuarantined marks a finding whose class no bounty platform pays for. It is
	// recorded, never deleted, so the observation is not lost and an operator can release
	// it, but it stays out of the deliverable and out of push notifications.
	FindingQuarantined = "quarantined"
	// FindingPrimitive is a proven effect that is not yet reportable on its own.
	// It stays alive as a chain input for depth/escalation and is excluded from
	// the deliverable allowlist until promoted to confirmed with impact bound.
	FindingPrimitive = "primitive"
)

// DeliverableFindingStatus reports whether a finding in this triage state belongs in the
// report a hunter submits. It is an ALLOWLIST, not a denylist: a pending or in-progress
// finding has not been judged yet, so shipping it would present an un-triaged claim as
// evidence (observed live: 147 pending findings were deliverable). Only an accepted
// finding — or one already carried through resolution/fix — is evidence of something.
func DeliverableFindingStatus(status string) bool {
	switch status {
	case FindingConfirmed, FindingResolved, FindingFixed, FindingRiskAccepted:
		return true
	}
	return false
}

// ValidFindingStatus reports whether s is a known triage state.
func ValidFindingStatus(s string) bool {
	switch s {
	case FindingPending, FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed,
		FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted, FindingQuarantined,
		FindingNeedsEvidence, FindingNeedsReview, FindingPrimitive:
		return true
	}
	return false
}

// Finding severity levels (findings.severity).
const (
	SeverityCritical = "critical" // critical
	SeverityHigh     = "high"     // high
	SeverityMedium   = "medium"   // medium
	SeverityLow      = "low"      // low
)

// ValidSeverity reports whether s is a known severity level.
func ValidSeverity(s string) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return true
	}
	return false
}

// AddFinding inserts a finding into the standalone findings table. taskID and
// nodeID may be 0 (stored as NULL). name may be "" (frontend falls back to
// vulnclass). Returns the new finding id.
func (d *DB) AddFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	aidsJSON, _ := json.Marshal(assetIDs)
	if assetIDs == nil {
		aidsJSON = []byte("[]")
	}
	var tid, nid *int64
	if taskID > 0 {
		tid = &taskID
	}
	if nodeID > 0 {
		nid = &nodeID
	}
	var id int64
	err := d.QueryRow(
		`INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		tid, nid, vulnclass, name, severity, summary, evidence, worker, string(aidsJSON),
	).Scan(&id)
	if err == nil && taskID > 0 {
		d.LinkFindingCaseIfPossible(id)
	}
	if err == nil {
		d.ApplyFindingRecordHooks(context.Background(), id)
	}
	return id, err
}

// ApplyFindingRecordHooks runs the post-commit side effects of a finding write: it
// closes the surfaces the finding proved and records the winning technique as
// "worked" cross-task hunt memory. It reads the stored row rather than the caller's
// arguments so the class/name/hosts are exactly what was committed (RecordFindingTx
// normalizes the vulnclass and shortens an overlong title). Best-effort: a hook
// failure must never fail the finding write that already committed.
func (d *DB) ApplyFindingRecordHooks(ctx context.Context, findingID int64) {
	if d == nil || findingID <= 0 {
		return
	}
	var (
		taskID                              int64
		vulnclass, name, summary, rawAssets string
	)
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(task_id,0), COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(summary,''), COALESCE(asset_ids,'[]'::jsonb)::text FROM findings WHERE id=$1`, findingID).
		Scan(&taskID, &vulnclass, &name, &summary, &rawAssets); err != nil {
		logDiscarded(fmt.Sprintf("ApplyFindingRecordHooks load finding_id=%d", findingID), err)
		return
	}
	var assetIDs []int64
	logDiscarded(fmt.Sprintf("ApplyFindingRecordHooks asset_ids finding_id=%d", findingID), json.Unmarshal([]byte(rawAssets), &assetIDs))
	if taskID > 0 {
		d.autoVerifyFindingSurfaces(ctx, taskID, findingID, assetIDs)
	}
	// Cross-task memory: a confirmed finding is the strongest signal that a technique
	// works on this host, so it is worth carrying into the next task.
	d.rememberFinding(ctx, taskID, vulnclass, name, summary, assetIDs)
}

// rememberFinding records a confirmed finding as "worked" memory for the hosts it touched.
// It is best-effort: memory is a planning aid, and failing to record it must never fail the
// finding write that just succeeded.
func (d *DB) rememberFinding(ctx context.Context, taskID int64, vulnclass, name, summary string, assetIDs []int64) {
	hosts, err := d.HuntHostsForAssets(ctx, assetIDs)
	if err != nil || len(hosts) == 0 {
		return
	}
	technique := name
	if strings.TrimSpace(technique) == "" {
		technique = summary
	}
	for _, host := range hosts {
		logDiscarded(fmt.Sprintf("rememberFinding RecordHuntMemory host=%s task_id=%d", host, taskID), d.RecordHuntMemory(ctx, HuntMemoryEntry{
			ScopeHost: host, VulnClass: vulnclass, Technique: technique,
			Outcome: HuntWorked, Note: summary, TaskID: taskID,
		}))
	}
}

// findingSelectCols is the column list (with task_description join) every finding
// list query selects, so scanFinding stays in sync across callers.
const findingSelectCols = `f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary,
	       f.evidence, f.worker, f.asset_ids, COALESCE(f.status, 'pending'), f.created_at,
	       COALESCE(t.description, '') AS task_description, f.evidence_version, f.report_evidence_version,
 (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id),
	       COALESCE(f.description, ''), COALESCE(f.impact, ''), COALESCE(f.remediation, ''),
	       COALESCE(f.acceptance_reason, ''),
	       COALESCE(f.missing_evidence,'[]'::jsonb)::text, COALESCE(f.triage_actor,''),
	       COALESCE(to_char(f.triage_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),''),
	       COALESCE(f.duplicate_of,0),
	       COALESCE(f.verification_status,''), COALESCE(f.verification_note,'')`

// scanFindings materializes rows selected via findingSelectCols.
func scanFindings(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]*DBFinding, error) {
	var out []*DBFinding
	dec := decodeDiscarder{op: "scanFindings asset_ids/missing_evidence"}
	for rows.Next() {
		f := &DBFinding{}
		var aidsJSON, missingJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.CreatedAt, &f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
			&f.Description, &f.Impact, &f.Remediation, &f.AcceptanceReason,
			&missingJSON, &f.TriageActor, &f.TriageAt,
			&f.DuplicateOf, &f.Verification, &f.VerificationNote); err != nil {
			return nil, err
		}
		dec.note(json.Unmarshal([]byte(aidsJSON), &f.AssetIDs))
		dec.note(json.Unmarshal([]byte(missingJSON), &f.MissingEvidence))
		out = append(out, f)
	}
	dec.flush()
	return out, rows.Err()
}

// ListFindings returns all findings (newest first), joined with task description.
// Kept for the dashboard's summary; the paginated findings page uses ListFindingsPage.
func (d *DB) ListFindings(limit int) ([]*DBFinding, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := d.Query(`
		SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		ORDER BY f.created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// FindingFilter narrows a paginated findings query. Empty-string fields mean "no
// filter on that column". Sort is "severity" (severity desc, then newest),
// "confirmed_first" (triage-confirmed above everything else, then severity,
// then newest) or anything else (newest first).
type FindingFilter struct {
	Severity  string // high | medium | low
	Status    string // pending | false_positive | ignored | resolved
	VulnClass string
	TaskID    string // task id as a string; empty/invalid = no task filter
	Query     string // fuzzy search keyword across name/type/summary/evidence/report body
	Sort      string // "severity" | "confirmed_first" | "time"
	// AssetScope is an asset-tree node key (a:<id> / c:<id> / r:<domain> / __none__);
	// selecting a node selects its whole subtree. Empty = no asset filter.
	AssetScope string
	// ExcludeDuplicates hides triage-duplicates from the default reported-findings
	// view. An explicit Status filter wins (asking for duplicates still shows them).
	ExcludeDuplicates bool

	// The next three are derived from AssetScope by applyAssetScope; callers need not set them.
	assetIDs  []int64 // every asset id in the subtree
	assetNone bool    // only findings with no linked asset
	assetMiss bool    // selected node does not exist under the current filter -> result is always empty
}

// FindingStatusByNode returns the triage status of every finding of one task, keyed by
// its exploration node id. The report path uses it to leave out what an operator already
// rejected, which the node payload alone cannot express.
func (d *DB) FindingStatusByNode(taskID int64) (map[int64]string, error) {
	out := map[int64]string{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT node_id, COALESCE(status, 'pending') FROM findings
		WHERE task_id = $1 AND node_id IS NOT NULL`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var status string
		if err := rows.Scan(&id, &status); err != nil {
			return nil, err
		}
		out[id] = status
	}
	return out, rows.Err()
}

// FindingUnassignedTask is the task filter sentinel for findings whose task is
// absent. That includes rows created without a task and rows retained after their
// originating task was deleted (the findings FK is ON DELETE SET NULL).
const FindingUnassignedTask = "__unassigned__"

// where builds the WHERE clause (shared by the page and count queries) plus its
// positional args. All values are parameterized; Query also escapes ILIKE
// wildcards so user input is always matched literally.
func (f FindingFilter) where() (string, []any) {
	var conds []string
	var args []any
	add := func(col, val string) {
		if val == "" {
			return
		}
		args = append(args, val)
		conds = append(conds, fmt.Sprintf("f.%s = $%d", col, len(args)))
	}
	add("severity", f.Severity)
	add("status", f.Status)
	if f.ExcludeDuplicates && f.Status == "" {
		conds = append(conds, "COALESCE(f.status,'') <> 'duplicate'")
	}
	add("vulnclass", f.VulnClass)
	// task_id is a bigint column compared as an integer (the text add above cannot be used);
	// empty/invalid values are ignored.
	if f.TaskID == FindingUnassignedTask {
		conds = append(conds, "(f.task_id IS NULL OR t.id IS NULL)")
	} else if tid, err := strconv.ParseInt(f.TaskID, 10, 64); err == nil && tid > 0 {
		args = append(args, tid)
		conds = append(conds, fmt.Sprintf("f.task_id = $%d", len(args)))
	}
	// Asset filter: asset_ids is a jsonb array, so @> ANY(...) can use idx_findings_asset_ids.
	switch {
	case f.assetMiss:
		conds = append(conds, "FALSE")
	case f.assetNone:
		// "No linked asset" = asset_ids is empty, or none of its ids exist in the assets
		// table (the assets were deleted). Both land in the asset tree's unlinked bucket,
		// so they must be accepted here too, or the bucket count would exceed the number
		// of rows you get after clicking it.
		conds = append(conds, `(
			jsonb_array_length(COALESCE(f.asset_ids, '[]'::jsonb)) = 0
			OR NOT EXISTS (
				SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v)
				JOIN assets a ON a.id = e.v::bigint
			)
		)`)
	case len(f.assetIDs) > 0:
		args = append(args, assetIDContainments(f.assetIDs))
		conds = append(conds, fmt.Sprintf("f.asset_ids @> ANY($%d::jsonb[])", len(args)))
	}
	if query := strings.TrimSpace(f.Query); query != "" {
		escaped := escapeLikePattern(query)
		args = append(args, "%"+escaped+"%")
		placeholder := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf(`(
			COALESCE(f.name, '') ILIKE %s ESCAPE '\' OR
			f.vulnclass ILIKE %s ESCAPE '\' OR
			f.summary ILIKE %s ESCAPE '\' OR
			f.evidence ILIKE %s ESCAPE '\' OR
			COALESCE(f.report, '') ILIKE %s ESCAPE '\'
		)`, placeholder, placeholder, placeholder, placeholder, placeholder))
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// ListFindingsPage returns one page of findings matching the filter, plus the
// total count of matching rows (for the frontend pager). page is 1-based.
func (d *DB) ListFindingsPage(f FindingFilter, page, pageSize int) ([]*DBFinding, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, err
	}
	where, args := f.where()

	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// Avoid overflowing (page-1)*pageSize for an arbitrarily large page number.
	// Once the requested page is beyond the exact count, no data query is needed.
	if total == 0 || page > (total-1)/pageSize+1 {
		return []*DBFinding{}, total, nil
	}

	order := "f.created_at DESC, f.id DESC"
	if f.Sort == "severity" {
		// critical > high > medium > low > everything else, then newest first.
		order = `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC, f.id DESC`
	}
	if f.Sort == "confirmed_first" {
		// Triaged-confirmed rows lead the ledger (the operator's accepted
		// results), then severity, then newest. Duplicates rank with the
		// unconfirmed tail: they are not deliverable results.
		order = `(CASE WHEN f.status = 'confirmed' THEN 1 ELSE 0 END) DESC, CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC, f.id DESC`
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	q := fmt.Sprintf(`
		SELECT %s
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id%s
		ORDER BY %s
		LIMIT $%d OFFSET $%d`, findingSelectCols, where, order, len(args)+1, len(args)+2)
	rows, err := d.Query(q, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanFindings(rows)
	return out, total, err
}

// FindingGroup is one task-level bucket in the global findings view. TaskID is
// nil for both findings that never had a task and findings retained after task
// deletion; those records intentionally share one "unassigned/deleted" bucket.
type FindingGroup struct {
	TaskID          *int64    `json:"task_id"`
	TaskName        string    `json:"task_name"` // optional task name; empty = unnamed
	TaskDescription string    `json:"task_description"`
	TaskStatus      string    `json:"task_status"`
	Count           int       `json:"count"`
	Critical        int       `json:"critical"`
	High            int       `json:"high"`
	Medium          int       `json:"medium"`
	Low             int       `json:"low"`
	LastFoundAt     time.Time `json:"last_found_at"`
}

// ListFindingGroups returns a page of task groups matching the same filters as
// ListFindingsPage. The group count and finding count are independent totals so
// clients can page groups without losing the exact export/selection count.
func (d *DB) ListFindingGroups(f FindingFilter, page, pageSize int) ([]FindingGroup, int, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 10
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, 0, err
	}
	where, args := f.where()
	grouped := ` FROM findings f LEFT JOIN tasks t ON f.task_id=t.id` + where +
		` GROUP BY t.id, t.name, t.description, t.status, t.paused, t.queued`

	var groupTotal, findingTotal int
	countQuery := `SELECT COUNT(*), COALESCE(SUM(finding_count),0) FROM (` +
		`SELECT COUNT(*) AS finding_count` + grouped + `) grouped_findings`
	if err := d.QueryRow(countQuery, args...).Scan(&groupTotal, &findingTotal); err != nil {
		return nil, 0, 0, err
	}
	if groupTotal == 0 || page > (groupTotal-1)/pageSize+1 {
		return []FindingGroup{}, groupTotal, findingTotal, nil
	}

	order := "MAX(f.created_at) DESC, t.id DESC NULLS LAST"
	if f.Sort == "severity" {
		order = `MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, MAX(f.created_at) DESC, t.id DESC NULLS LAST`
	}
	if f.Sort == "confirmed_first" {
		// Tasks holding triage-confirmed findings group first, then by their
		// strongest severity, then by recency.
		order = `MAX(CASE WHEN f.status = 'confirmed' THEN 1 ELSE 0 END) DESC, MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, MAX(f.created_at) DESC, t.id DESC NULLS LAST`
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	query := fmt.Sprintf(`SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(
		CASE
			WHEN t.status IN ('done','failed','timeout') THEN t.status
			WHEN t.queued THEN 'queued'
			WHEN t.paused THEN 'paused'
			ELSE t.status
		END, ''),
		COUNT(*),
		COUNT(*) FILTER (WHERE f.severity='critical'),
		COUNT(*) FILTER (WHERE f.severity='high'),
		COUNT(*) FILTER (WHERE f.severity='medium'),
		COUNT(*) FILTER (WHERE f.severity='low'),
		MAX(f.created_at)%s
		ORDER BY %s LIMIT $%d OFFSET $%d`, grouped, order, len(args)+1, len(args)+2)
	rows, err := d.Query(query, pageArgs...)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()
	groups := []FindingGroup{}
	for rows.Next() {
		var group FindingGroup
		var taskID sql.NullInt64
		if err := rows.Scan(&taskID, &group.TaskName, &group.TaskDescription, &group.TaskStatus, &group.Count,
			&group.Critical, &group.High, &group.Medium, &group.Low, &group.LastFoundAt); err != nil {
			return nil, 0, 0, err
		}
		if taskID.Valid {
			id := taskID.Int64
			group.TaskID = &id
		}
		groups = append(groups, group)
	}
	return groups, groupTotal, findingTotal, rows.Err()
}

// ErrFindingOriginUnavailable means a retained finding no longer has a live
// owning task and finding node from which a follow-up intent can be derived.
var ErrFindingOriginUnavailable = errors.New("finding origin is no longer available")

// AddFindingFollowUpIntent atomically creates a priority-10 human intent from a
// live finding node, copies that finding's asset anchors, records the
// finding --derived_from--> intent lineage edge, and persists its audit activity.
// The returned activity is the committed row and can be broadcast as-is without
// calling AppendActivity again.
func (s *ExplorationStore) AddFindingFollowUpIntent(findingID, findingNodeID int64, description string, audit Activity) (int64, Activity, error) {
	return s.addFindingFollowUpIntent(findingID, findingNodeID, description, audit, false)
}

// AddFindingEscalationIntent creates the same priority-10 follow-up intent but
// links it as a structured escalation (escalation_finding_id), so planner and
// worker escalation gates recognize it and the candidate can be marked running.
func (s *ExplorationStore) AddFindingEscalationIntent(findingID, findingNodeID int64, description string, audit Activity) (int64, Activity, error) {
	return s.addFindingFollowUpIntent(findingID, findingNodeID, description, audit, true)
}

func (s *ExplorationStore) addFindingFollowUpIntent(findingID, findingNodeID int64, description string, audit Activity, escalation bool) (int64, Activity, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, Activity{}, err
	}
	defer tx.Rollback()

	var liveNodeID, taskID int64
	err = tx.QueryRow(`SELECT n.id, t.id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id
		JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=t.exploration_id
		WHERE f.id=$1 AND f.node_id=$2 AND t.exploration_id=$3 AND n.kind='finding'
		FOR SHARE OF f, t, n`, findingID, findingNodeID, s.expID).Scan(&liveNodeID, &taskID)
	if err == sql.ErrNoRows {
		return 0, Activity{}, ErrFindingOriginUnavailable
	}
	if err != nil {
		return 0, Activity{}, err
	}

	anchors := []int64{}
	anchorRows, err := tx.Query(`SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, liveNodeID)
	if err != nil {
		return 0, Activity{}, err
	}
	for anchorRows.Next() {
		var assetID int64
		if err := anchorRows.Scan(&assetID); err != nil {
			anchorRows.Close()
			return 0, Activity{}, err
		}
		anchors = append(anchors, assetID)
	}
	if err := anchorRows.Err(); err != nil {
		anchorRows.Close()
		return 0, Activity{}, err
	}
	if err := anchorRows.Close(); err != nil {
		return 0, Activity{}, err
	}

	// Manual deepen intents are still intents: attribute them to the task's
	// single open goal (matching AddIntent's goal-budget accounting) and reserve
	// the same intent unit under the task advisory lock. Without this, the
	// operator endpoint silently bypassed max_intents and goal budgets.
	var goalID, goalMaxIntents int64
	if taskID > 0 {
		var openGoals int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open'`, s.expID).Scan(&openGoals); err != nil {
			return 0, Activity{}, err
		}
		if openGoals == 1 {
			var goalRaw []byte
			if err := tx.QueryRow(`SELECT id, payload FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open'`, s.expID).Scan(&goalID, &goalRaw); err != nil {
				return 0, Activity{}, err
			}
			gm := map[string]any{}
			if json.Unmarshal(goalRaw, &gm) == nil {
				goalMaxIntents = int64(numberFromPayload(gm, "budget_max_intents"))
			}
		}
		tb, berr := getTaskBudgetQ(context.Background(), tx, taskID)
		if berr != nil {
			return 0, Activity{}, berr
		}
		if tb != nil && tb.MaxCostUSD > 0 {
			// A manual follow-up has no experiment cost estimate, so allowing it
			// under a cost cap would silently bypass max_cost_usd. Fail closed until
			// the operator removes the cap or uses the budgeted intent path.
			return 0, Activity{}, fmt.Errorf("%w: task max_cost_usd is configured; manual follow-up has no cost estimate", ErrExperimentInvalid)
		}
	}

	payload := map[string]any{
		"summary":                description,
		"source_finding_node_id": liveNodeID,
	}
	if escalation {
		payload["escalation_finding_id"] = findingID
	} else {
		payload["source_finding_id"] = findingID
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if goalID > 0 {
		payload["goal_id"] = goalID
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, Activity{}, err
	}
	var reservationIDs []int64
	if taskID > 0 {
		reservationIDs, err = reserveForIntentTx(context.Background(), tx, taskID, nil, goalID, int(goalMaxIntents))
		if err != nil {
			if be := new(BudgetExhaustedError); errors.As(err, &be) {
				// Preserve the durable budget-exhausted signal even though this
				// transaction rolls back without a node.
				_ = tx.Rollback()
				_, _ = AppendRSIAudit(context.Background(), s.db, RSIAuditEntry{
					Actor: defaultActor("human"), Action: "budget.exhausted", ObjectKind: "task", ObjectID: fmt.Sprintf("%d", taskID), Reason: be.Error(),
					After: map[string]any{"kind": be.Kind, "scope": be.Scope, "cap": be.Cap, "used": be.Used, "requested": be.Requested, "origin": "human"},
				})
			}
			return 0, Activity{}, err
		}
	}
	var intentID int64
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
		VALUES ($1,'intent',$2,10,'open','human') RETURNING id`, s.expID, raw).Scan(&intentID); err != nil {
		return 0, Activity{}, err
	}
	if len(reservationIDs) > 0 {
		if _, err := tx.ExecContext(context.Background(), `UPDATE budget_reservations SET intent_id=$2 WHERE id = ANY($1) AND intent_id IS NULL`, reservationIDs, intentID); err != nil {
			return 0, Activity{}, err
		}
	}
	if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id)
		SELECT $1, asset_id FROM exploration_anchors WHERE node_id=$2
		ON CONFLICT DO NOTHING`, intentID, liveNodeID); err != nil {
		return 0, Activity{}, err
	}
	if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
		VALUES ($1,$2,$3,$4)`, s.expID, liveNodeID, RelDerivedFrom, intentID); err != nil {
		return 0, Activity{}, err
	}

	audit.NodeID = &intentID
	if summary := strings.TrimSpace(audit.Summary); summary != "" {
		audit.Summary = fmt.Sprintf("%s #%d", summary, intentID)
	} else {
		audit.Summary = ""
	}
	metadata := audit.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	if err := tx.QueryRow(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14)
RETURNING id, created_at`, s.expID, audit.NodeID, utf8Clean(audit.Worker), utf8Clean(audit.Kind), utf8Clean(audit.Tool), utf8Clean(audit.ToolUseID), audit.IsError,
		utf8Clean(audit.Summary), utf8Clean(audit.Detail), metadata, audit.InputTokens, audit.OutputTokens, audit.CacheReadTokens, audit.CacheWriteTokens).
		Scan(&audit.ID, &audit.CreatedAt); err != nil {
		return 0, Activity{}, err
	}
	audit.Metadata = metadata
	if err := tx.Commit(); err != nil {
		return 0, Activity{}, err
	}
	return intentID, audit, nil
}

// ListFindingsForExport returns findings for the findings page export, carrying the full
// report field and ignoring pagination. A non-empty ids exports exactly those finding ids
// (the checkbox export) and ignores filter; an empty ids exports by filter (current filter
// or everything). Results are ordered by severity descending, then by time descending,
// matching the grouping order of "export summary report".
func (d *DB) ListFindingsForExport(f FindingFilter, ids []int64) ([]*DBFinding, error) {
	const order = `ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC`
	cols := findingSelectCols + `, COALESCE(f.report, '')`

	var q string
	var args []any
	if len(ids) > 0 {
		ph := make([]string, len(ids))
		for i, id := range ids {
			ph[i] = fmt.Sprintf("$%d", i+1)
			args = append(args, id)
		}
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id
			WHERE f.id IN (` + strings.Join(ph, ",") + `)
			` + order
	} else {
		scoped, err := d.applyAssetScope(f)
		if err != nil {
			return nil, err
		}
		where, wargs := scoped.where()
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id` + where + `
			` + order
		args = wargs
	}

	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*DBFinding
	dec := decodeDiscarder{op: "ListFindingsForExport asset_ids/missing_evidence"}
	for rows.Next() {
		f := &DBFinding{}
		var aidsJSON, missingJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.CreatedAt,
			&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
			&f.Description, &f.Impact, &f.Remediation, &f.AcceptanceReason,
			&missingJSON, &f.TriageActor, &f.TriageAt,
			&f.DuplicateOf, &f.Verification, &f.VerificationNote, &f.Report); err != nil {
			return nil, err
		}
		dec.note(json.Unmarshal([]byte(aidsJSON), &f.AssetIDs))
		dec.note(json.Unmarshal([]byte(missingJSON), &f.MissingEvidence))
		out = append(out, f)
	}
	dec.flush()
	return out, rows.Err()
}

// FindingStats is the whole-table aggregate powering the findings page's stat cards
// and vuln-class filter — computed server-side so it stays exact regardless of
// pagination.
type FindingStats struct {
	Total       int                 `json:"total"`
	Pending     int                 `json:"pending"`
	Critical    int                 `json:"critical"`
	High        int                 `json:"high"`
	Medium      int                 `json:"medium"`
	Low         int                 `json:"low"`
	VulnClasses []string            `json:"vulnclasses"`
	Tasks       []FindingTaskOption `json:"tasks"` // tasks that have findings (for the "by task" dropdown)
}

// FindingTaskOption is one entry in the findings page's task filter: a task that has at
// least one finding, with its description and finding count. Description is empty when
// the task has since been deleted (finding rows persist), so the frontend falls back to
// the id.
type FindingTaskOption struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"` // optional task name; empty = unnamed
	Description string `json:"description"`
	Count       int    `json:"count"`
}

// FindingStats returns whole-table counts (by severity + pending) and the sorted
// set of distinct vuln classes.
func (d *DB) FindingStats() (*FindingStats, error) {
	st := &FindingStats{VulnClasses: []string{}, Tasks: []FindingTaskOption{}}
	err := d.QueryRow(`SELECT
		COUNT(*),
		COUNT(*) FILTER (WHERE status = 'pending'),
		COUNT(*) FILTER (WHERE severity = 'critical'),
		COUNT(*) FILTER (WHERE severity = 'high'),
		COUNT(*) FILTER (WHERE severity = 'medium'),
		COUNT(*) FILTER (WHERE severity = 'low')
		FROM findings`).Scan(&st.Total, &st.Pending, &st.Critical, &st.High, &st.Medium, &st.Low)
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT DISTINCT vulnclass FROM findings WHERE vulnclass <> '' ORDER BY vulnclass`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var vc string
		if err := rows.Scan(&vc); err != nil {
			return nil, err
		}
		st.VulnClasses = append(st.VulnClasses, vc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Task dropdown: tasks that have findings, with description (empty once the task is
	// deleted; the UI falls back to the id) and counts; the most recently touched comes first.
	trows, err := d.Query(`SELECT f.task_id, COALESCE(t.name, ''), COALESCE(t.description, ''), COUNT(*)
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.task_id IS NOT NULL
		GROUP BY f.task_id, t.name, t.description
		ORDER BY MAX(f.created_at) DESC`)
	if err != nil {
		return nil, err
	}
	defer trows.Close()
	for trows.Next() {
		var opt FindingTaskOption
		if err := trows.Scan(&opt.ID, &opt.Name, &opt.Description, &opt.Count); err != nil {
			return nil, err
		}
		st.Tasks = append(st.Tasks, opt)
	}
	if err := trows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	vulnclasses := make(map[string]bool, len(st.VulnClasses))
	for _, vulnclass := range st.VulnClasses {
		vulnclasses[vulnclass] = true
	}
	for _, aggregate := range archived {
		cold := aggregate.FindingStats
		st.Total += cold.Total
		st.Pending += cold.Pending
		st.Critical += cold.Critical
		st.High += cold.High
		st.Medium += cold.Medium
		st.Low += cold.Low
		for _, vulnclass := range cold.VulnClasses {
			if vulnclass != "" {
				vulnclasses[vulnclass] = true
			}
		}
	}
	st.VulnClasses = st.VulnClasses[:0]
	for vulnclass := range vulnclasses {
		st.VulnClasses = append(st.VulnClasses, vulnclass)
	}
	sort.Strings(st.VulnClasses)
	return st, nil
}

// GetFinding returns a single finding row (with task_description joined and the
// full Markdown report), or nil when no row has that id. Unlike the list queries
// it also selects `report` — that column is only needed on the detail page.
func (d *DB) GetFinding(id int64) (*DBFinding, error) {
	f := &DBFinding{}
	var aidsJSON, missingJSON string
	err := d.QueryRow(`SELECT `+findingSelectCols+`, COALESCE(f.report, '')
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.id = $1`, id).Scan(
		&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
		&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.CreatedAt,
		&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
		&f.Description, &f.Impact, &f.Remediation, &f.AcceptanceReason,
		&missingJSON, &f.TriageActor, &f.TriageAt,
		&f.DuplicateOf, &f.Verification, &f.VerificationNote, &f.Report)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = d.QueryRow(`SELECT COALESCE(poe_level,0) FROM findings WHERE id=$1`, id).Scan(&f.POELevel)
	logDiscarded(fmt.Sprintf("GetFinding asset_ids finding_id=%d", id), json.Unmarshal([]byte(aidsJSON), &f.AssetIDs))
	logDiscarded(fmt.Sprintf("GetFinding missing_evidence finding_id=%d", id), json.Unmarshal([]byte(missingJSON), &f.MissingEvidence))
	return f, nil
}

// DeleteFinding removes a finding entirely: the standalone findings row and its
// originating exploration node (kind='finding'), so it disappears from the findings
// list, the per-task findings tab, and the exploration graph alike. Deleting the node
// cascades its edges + node_assets and nulls any activity referencing it. Returns
// rows affected (0 = no finding with that id).
func (d *DB) DeleteFinding(id int64) (n int64, err error) {
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
			if errors.Is(err, ErrFindingNotFound) {
				return nil
			}
			return err
		}
		// Withdraw the deleted finding's lesson evidence (and its retests') and
		// retire any lesson left with no live support before the rows disappear.
		if err := retractDeletedFindingEvidenceQ(context.Background(), tx, id); err != nil {
			return err
		}
		var nodeID sql.NullInt64
		if err := tx.QueryRow(`DELETE FROM findings WHERE id=$1 RETURNING node_id`, id).Scan(&nodeID); err != nil {
			return err
		}
		if nodeID.Valid {
			if _, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND kind='finding'`, nodeID.Int64); err != nil {
				return err
			}
		}
		n = 1
		return nil
	})
	return
}

// DeleteFindingsByTask removes all findings rows of a task. The originating
// exploration finding nodes are cascade-deleted separately when the task's
// exploration subgraph is dropped. Returns rows deleted.
func (d *DB) DeleteFindingsByTask(taskID int64) (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := retractDeletedTaskEvidenceQ(context.Background(), tx, taskID); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// SetFindingStatus updates one finding's triage state. Returns rows affected.
//
// Low-level setter: changes only the status, records no push event. Production code must
// go through SetFindingStatusWithNotify — calling this directly makes the "status changed"
// push fail silently. Kept so tests that do not care about notifications (parameter
// validation, retest flows) can drive status on their own.
func (d *DB) SetFindingStatus(id int64, status string) (int64, error) {
	if !ValidFindingStatus(status) {
		return 0, fmt.Errorf("invalid finding status %q", status)
	}
	// DB-5: the read-check-write runs in one transaction with the UPDATE gated
	// on the status we read (WHERE status = expected) and the audit event in
	// the SAME transaction — a concurrent writer can neither slip a transition
	// past the gate nor leave a status change with no event row.
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var current, verification, report string
	var taskID sql.NullInt64
	err = tx.QueryRow(`SELECT status, COALESCE(verification_status,''), COALESCE(report,''), task_id FROM findings WHERE id=$1 FOR UPDATE`, id).
		Scan(&current, &verification, &report, &taskID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if current == status {
		return 0, nil
	}
	if err := validateFindingTransition(status, verification, report); err != nil {
		return 0, err
	}
	res, err := tx.Exec(`UPDATE findings SET status=$1 WHERE id=$2 AND status=$3`, status, id, current)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, ErrFindingTransitionConflict
	}
	// T101: status is part of the cold-review packet; clear any prior binding in
	// the same transaction (event + audit included).
	if _, err := invalidateColdBindingTx(context.Background(), tx, id, "finding status changed", "system"); err != nil {
		return 0, err
	}
	// Loop-B lesson extraction is part of the disposition: it must commit or
	// roll back with the status change, never leaving a confirmed finding with
	// stale lessons.
	if err := syncLessonsForFindingTx(context.Background(), tx, id); err != nil {
		return 0, err
	}
	if err := appendFindingEventTx(context.Background(), tx, FindingEvent{
		FindingID: id, Kind: "status_change", Actor: "system",
		FromStatus: current, ToStatus: status,
	}); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	// T082: associate the disposition outcome with lessons injected on this task
	// after commit (best-effort; the status decision is already durable).
	if taskID.Valid && taskID.Int64 > 0 {
		if outcome := findingStatusLessonOutcome(status); outcome != "" {
			ref := id
			_, _ = d.RecordTaskFindingLessonOutcome(context.Background(), taskID.Int64, id, outcome, "finding_status", &ref, false, "system")
		}
	}
	return n, nil
}

// ErrFindingTransitionConflict is returned when a gated status transition
// loses a concurrent race: the row's status moved between the read and the
// conditional UPDATE (DB-5). Callers should re-read and retry themselves.
var ErrFindingTransitionConflict = errors.New("finding status changed concurrently; retry the transition")

// ErrDuplicateCycle is returned when a duplicate_of link would create a cycle
// (A duplicate-of B duplicate-of A …) or point a finding at itself (DB-5).
var ErrDuplicateCycle = errors.New("duplicate_of would create a cycle or self-reference")

// duplicateChainReaches walks the duplicate_of chain starting at startID
// (following each row's own duplicate_of) and reports whether it reaches
// targetID within maxHops. Runs inside tx. A missing row ends the walk.
func duplicateChainReaches(ctx context.Context, tx *sql.Tx, startID, targetID int64) (bool, error) {
	const maxHops = 32
	cur := startID
	for hops := 0; hops < maxHops && cur > 0; hops++ {
		if cur == targetID {
			return true, nil
		}
		var next sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT duplicate_of FROM findings WHERE id=$1`, cur).Scan(&next); err != nil {
			if err == sql.ErrNoRows {
				return false, nil
			}
			return false, err
		}
		if !next.Valid {
			return false, nil
		}
		cur = next.Int64
	}
	return cur == targetID, nil
}

// FindFindingCandidates returns global findings of the same vulnerability class,
// newest first, excluding the finding being triaged. The triager compares
// endpoint/root cause itself; this only narrows the candidate set.
func (d *DB) FindFindingCandidates(vulnClass string, excludeID int64, limit int) ([]*DBFinding, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	spellings := ClassSpellingsForDedupe(vulnClass)
	if len(spellings) == 0 {
		spellings = []string{NormalizeIntentClass(vulnClass)}
	}
	rows, err := d.Query(`SELECT `+findingSelectCols+`, COALESCE(f.report, '')
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE LOWER(REPLACE(TRIM(f.vulnclass), ' ', '-')) = ANY($1) AND f.id<>$2
		ORDER BY f.id DESC LIMIT $3`, spellings, excludeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*DBFinding, 0)
	dec := decodeDiscarder{op: "FindFindingCandidates asset_ids/missing_evidence"}
	for rows.Next() {
		f := &DBFinding{}
		var aidsJSON, missingJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.CreatedAt,
			&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
			&f.Description, &f.Impact, &f.Remediation, &f.AcceptanceReason,
			&missingJSON, &f.TriageActor, &f.TriageAt,
			&f.DuplicateOf, &f.Verification, &f.VerificationNote, &f.Report); err != nil {
			return nil, err
		}
		dec.note(json.Unmarshal([]byte(aidsJSON), &f.AssetIDs))
		dec.note(json.Unmarshal([]byte(missingJSON), &f.MissingEvidence))
		out = append(out, f)
	}
	dec.flush()
	return out, rows.Err()
}

// SetFindingAcceptanceReason records a reason supplied by an operator (web UI) for a status
// it set, and attributes the verdict to that actor. Triage verdicts themselves go through
// SetFindingTriageWithEvidence; this exists so an operator quarantine/false-positive is
// auditable with a reason instead of only a status change.
func (d *DB) SetFindingAcceptanceReason(id int64, reason string) error {
	_, err := d.Exec(`UPDATE findings SET acceptance_reason=$1, triage_actor='api', triage_at=now() WHERE id=$2`, reason, id)
	return err
}

// SetFindingTriage writes a triager verdict. Reason is kept in acceptance_reason
// so the operator can see why the triager chose the state.
func (d *DB) SetFindingTriage(id int64, status, reason string) (int64, error) {
	return d.SetFindingTriageWithDuplicate(id, status, reason, 0)
}

// SetFindingTriageWithDuplicate is SetFindingTriage plus the structured canonical id
// for a duplicate verdict. The triage tool already validates that canonical id, but
// the link used to survive only as prose in acceptance_reason, so the UI could not
// group duplicates or hide them behind their canonical finding.
func (d *DB) SetFindingTriageWithDuplicate(id int64, status, reason string, duplicateOf int64) (int64, error) {
	return d.SetFindingTriageWithEvidence(id, status, reason, nil, "", duplicateOf)
}

// SetFindingTriageWithEvidence is the structured verdict write: the missing-evidence checklist
// and the actor are stored as data instead of being glued onto the reason prose, and triage_at
// records when the verdict was set. The transition validation and duplicate link handling are
// identical to SetFindingTriageWithDuplicate, which now delegates here.
func (d *DB) SetFindingTriageWithEvidence(id int64, status, reason string, missing []string, actor string, duplicateOf int64) (int64, error) {
	return d.setFindingTriageWithEvidence(context.Background(), id, status, reason, missing, actor, duplicateOf, "", nil)
}

// coldAcceptanceExpectation is the packet the server's cold-review gate
// validated before asking for triage acceptance. The status transition must be
// atomic with the cold-acceptance binding, and the binding must still describe
// that exact packet when the row lock is acquired.
type coldAcceptanceExpectation struct {
	evidenceVersion int64
	packetHash      string
	reason          string
}

// SetFindingTriageWithEvidenceForColdAcceptance is the accepted-triage path:
// under one finding row lock it rechecks the expected evidence version/DB
// packet hash, requires all three cold roles to have passed for that packet,
// performs the status transition and writes the acceptance binding in the same
// transaction. If evidence changes between the slow cold review and acceptance,
// nothing is committed.
func (d *DB) SetFindingTriageWithEvidenceForColdAcceptance(ctx context.Context, id int64, status, reason string, missing []string, actor string, duplicateOf int64, expectedEvidenceVersion int64, expectedPacketHash, bindingReason string) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return d.setFindingTriageWithEvidence(ctx, id, status, reason, missing, actor, duplicateOf, "",
		&coldAcceptanceExpectation{evidenceVersion: expectedEvidenceVersion, packetHash: expectedPacketHash, reason: bindingReason})
}

func (d *DB) setFindingTriageWithEvidence(ctx context.Context, id int64, status, reason string, missing []string, actor string, duplicateOf int64, riskTier string, coldExpect *coldAcceptanceExpectation) (int64, error) {
	if !ValidFindingStatus(status) {
		return 0, fmt.Errorf("invalid finding status %q", status)
	}
	riskTier = strings.ToUpper(strings.TrimSpace(riskTier))
	if riskTier != "" && !ValidRiskTier(riskTier) {
		return 0, fmt.Errorf("%w: tier must be R0..R4 or empty", ErrRiskTierInvalid)
	}
	if status == FindingDuplicate && duplicateOf <= 0 {
		return 0, errors.New("duplicate requires duplicate_of (canonical finding id)")
	}
	if duplicateOf == id && duplicateOf != 0 {
		return 0, ErrDuplicateCycle
	}
	missingJSON := "[]"
	if len(missing) > 0 {
		if encoded, mErr := json.Marshal(missing); mErr == nil {
			missingJSON = string(encoded)
		}
	}
	if actor == "" {
		actor = "triager"
	}
	if coldExpect != nil && status != FindingConfirmed {
		return 0, fmt.Errorf("cold acceptance binding is only valid for a confirmed transition, got %q", status)
	}
	// DB-5: gated transition + event in one transaction (see SetFindingStatus).
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var current, verification, report string
	var taskID sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT status, COALESCE(verification_status,''), COALESCE(report,''), task_id FROM findings WHERE id=$1 FOR UPDATE`, id).
		Scan(&current, &verification, &report, &taskID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if err := validateFindingTransition(status, verification, report); err != nil {
		return 0, err
	}
	var reviewedFinding *DBFinding
	if coldExpect != nil {
		// loadColdPacketFindingTx locks the same row and gives us the complete
		// current packet after we hold the lock. Comparing the caller-supplied
		// hash/version closes the window between the cold gate and this commit.
		f, ferr := loadColdPacketFindingTx(ctx, tx, id)
		if ferr != nil {
			return 0, ferr
		}
		if f.EvidenceVersion != coldExpect.evidenceVersion || coldPacketHash(f) != coldExpect.packetHash {
			return 0, fmt.Errorf("%w: evidence/report packet changed during cold review; acceptance must be retried", ErrFindingTransitionConflict)
		}
		if cerr := coldReviewsCoverPacketTx(ctx, tx, f, coldPacketHash(f)); cerr != nil {
			return 0, cerr
		}
		reviewedFinding = f
	}
	if duplicateOf > 0 {
		reaches, cerr := duplicateChainReaches(ctx, tx, duplicateOf, id)
		if cerr != nil {
			return 0, cerr
		}
		if reaches {
			return 0, ErrDuplicateCycle
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE findings SET status=$1, acceptance_reason=$2,
duplicate_of=NULLIF($3,0), missing_evidence=$5::jsonb, triage_actor=$6, triage_at=now() WHERE id=$4 AND status=$7`,
		status, reason, duplicateOf, id, missingJSON, actor, current)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, ErrFindingTransitionConflict
	}
	// T101: triage status change clears any prior cold-acceptance binding.
	if _, err := invalidateColdBindingTx(ctx, tx, id, "finding triage status changed", actor); err != nil {
		return 0, err
	}
	if coldExpect != nil && reviewedFinding != nil {
		// The review proved the pre-acceptance packet (status pending). The
		// binding itself describes the post-acceptance row, because status is
		// part of coldPacketHash and a status change invalidates a prior
		// binding. Write that new binding in this same transaction.
		reviewedFinding.Status = status
		afterHash := coldPacketHash(reviewedFinding)
		if err := writeColdAcceptanceBindingTx(ctx, tx, reviewedFinding, afterHash, actor, coldExpect.reason); err != nil {
			return 0, err
		}
	}
	ev := FindingEvent{
		FindingID: id, Kind: "triage", Actor: "triager",
		FromStatus: current, ToStatus: status, Note: reason,
	}
	if duplicateOf > 0 {
		ev.Field = "duplicate_of"
		ev.NewValue = strconv.FormatInt(duplicateOf, 10)
	}
	if err := appendFindingEventTx(ctx, tx, ev); err != nil {
		return 0, err
	}
	// Loop-B lesson extraction shares the triage transaction: the verdict and
	// any lesson it creates/retracts must land together or roll back together.
	if err := syncLessonsForFindingTx(ctx, tx, id); err != nil {
		return 0, err
	}
	// A duplicate verdict and the material/provenance carried into the
	// canonical finding are one decision. Merge inside this transaction; a
	// dropped receipt or failed canonical write must not leave a committed
	// "duplicate" verdict with no evidence transfer.
	if duplicateOf > 0 && status == FindingDuplicate {
		if err := mergeDuplicateIntoCanonicalTx(ctx, tx, id, duplicateOf); err != nil {
			return 0, err
		}
	}
	// EVAL-09: the optional advisory risk-tier classification shares the
	// triage verdict transaction. If the tier write/audit fails, the whole
	// verdict rolls back and the tool reports one failed commit; no triage can
	// be saved without the tier that was requested with it.
	if riskTier != "" {
		if _, _, rerr := applyFindingRiskTierTx(ctx, tx, id, riskTier, triageRiskTierReason(reason), actor); rerr != nil {
			return 0, rerr
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if current != status {
		d.emitFindingTriageStatusNotification(id, current, status)
	}
	// T082: triage verdicts associate with injected lessons on this task after
	// commit (best-effort; the verdict is already durable).
	if taskID.Valid && taskID.Int64 > 0 {
		if outcome := findingStatusLessonOutcome(status); outcome != "" {
			ref := id
			_, _ = d.RecordTaskFindingLessonOutcome(context.Background(), taskID.Int64, id, outcome, "finding_triage", &ref, false, actor)
		}
	}
	if duplicateOf > 0 && status == FindingDuplicate {
		if err := d.attachDuplicateCase(context.Background(), id, duplicateOf); err != nil {
			log.Printf("[findings] attach duplicate case finding=%d canonical=%d failed: %v", id, duplicateOf, err)
		}
	}
	return n, nil
}

// ReopenFindingForEvidence resets a finding that was waiting for more proof or
// a higher-impact chain (needs_evidence / needs_review / primitive) back to
// pending once new evidence or a confirmed escalation is attached, so the
// triager runs again on the new packet. The transition is guarded by the status
// read under the row lock: pending, in_progress, confirmed, duplicate,
// quarantined and every other state are left untouched, which keeps a
// repetitive binding from re-arming triage in a loop. It returns the status the
// finding had before the reset and whether this call performed it.
func (d *DB) ReopenFindingForEvidence(ctx context.Context, findingID int64) (from string, reopened bool, err error) {
	if findingID <= 0 {
		return "", false, nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback() //nolint:errcheck
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(status,'pending') FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&from)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if from != FindingNeedsEvidence && from != FindingNeedsReview && from != FindingPrimitive {
		return from, false, nil
	}
	res, err := tx.ExecContext(ctx, `UPDATE findings SET status=$2, acceptance_reason='', missing_evidence='[]'::jsonb,
triage_actor='system', triage_at=now() WHERE id=$1 AND status=$3`, findingID, FindingPending, from)
	if err != nil {
		return from, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return from, false, err
	}
	if n != 1 {
		return from, false, ErrFindingTransitionConflict
	}
	if err := appendFindingEventTx(ctx, tx, FindingEvent{
		FindingID: findingID, Kind: "status_change", Actor: "system",
		FromStatus: from, ToStatus: FindingPending,
		Note: "new evidence attached; re-queued for triage",
	}); err != nil {
		return from, false, err
	}
	if err := tx.Commit(); err != nil {
		return from, false, err
	}
	return from, true, nil
}

func buildFindingStatusChangeSnapshot(id, taskID int64, vulnClass, name, severity, summary string, assetIDs []int64, fromStatus, toStatus string) (notify.Snapshot, bool) {
	if strings.TrimSpace(fromStatus) == strings.TrimSpace(toStatus) || strings.TrimSpace(toStatus) == "" {
		return notify.Snapshot{}, false
	}
	return notify.Snapshot{
		Kind:       notify.EventFindingStatusChanged,
		FindingID:  id,
		TaskID:     taskID,
		VulnClass:  vulnClass,
		Name:       name,
		Severity:   severity,
		Summary:    summary,
		AssetIDs:   assetIDs,
		FromStatus: fromStatus,
		ToStatus:   toStatus,
	}, true
}

func (d *DB) emitFindingTriageStatusNotification(id int64, fromStatus, toStatus string) {
	if d == nil || fromStatus == toStatus {
		return
	}
	var vulnClass, name, severity, summary string
	var taskID sql.NullInt64
	var rawAssets []byte
	if err := d.QueryRow(`SELECT vulnclass, COALESCE(name,''), severity, summary, task_id, COALESCE(asset_ids,'[]'::jsonb) FROM findings WHERE id=$1`, id).
		Scan(&vulnClass, &name, &severity, &summary, &taskID, &rawAssets); err != nil {
		return
	}
	var assets []int64
	logDiscarded(fmt.Sprintf("emitFindingTriageStatusNotification asset_ids finding_id=%d", id), json.Unmarshal(rawAssets, &assets))
	if snap, ok := buildFindingStatusChangeSnapshot(id, taskID.Int64, vulnClass, name, severity, summary, assets, fromStatus, toStatus); ok {
		if _, err := d.AddNotificationEvent(context.Background(), notify.EventFindingStatusChanged, id, snap); err != nil {
			logDiscarded(fmt.Sprintf("finding status-change notification finding_id=%d", id), err)
		}
	}
}

// mergeDuplicateIntoCanonicalTx carries the stronger material of a duplicate into the
// finding that is kept, so consolidating removes the weak report instead of the good
// one. Only empty canonical fields are filled; severity and verification are raised
// when the duplicate is stronger. Receipts and traffic bindings backing a
// promoted verification status are copied in the same transaction (without
// which a canonical row could claim verified with no replayable proof).
func mergeDuplicateIntoCanonicalTx(ctx context.Context, tx *sql.Tx, dupID, canonicalID int64) error {
	var c, dup struct {
		desc, impact, remediation, report, summary, evidence string
		severity, verification, verificationNote             string
		poe                                                  int
	}
	load := func(id int64, v *struct {
		desc, impact, remediation, report, summary, evidence string
		severity, verification, verificationNote             string
		poe                                                  int
	}) bool {
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(description,''), COALESCE(impact,''), COALESCE(remediation,''),
COALESCE(report,''), COALESCE(summary,''), COALESCE(evidence,''), severity,
COALESCE(verification_status,''), COALESCE(verification_note,''), COALESCE(poe_level,0)
FROM findings WHERE id=$1 FOR UPDATE`, id).Scan(&v.desc, &v.impact, &v.remediation, &v.report, &v.summary,
			&v.evidence, &v.severity, &v.verification, &v.verificationNote, &v.poe)
		return err == nil
	}
	if !load(dupID, &dup) || !load(canonicalID, &c) {
		return nil
	}
	before := c
	rank := func(s string) int {
		switch s {
		case "critical":
			return 4
		case "high":
			return 3
		case "medium":
			return 2
		case "low":
			return 1
		}
		return 0
	}
	fill := func(cur *string, better string) {
		if strings.TrimSpace(*cur) == "" && strings.TrimSpace(better) != "" {
			*cur = better
		}
	}
	fill(&c.desc, dup.desc)
	fill(&c.impact, dup.impact)
	fill(&c.remediation, dup.remediation)
	fill(&c.report, dup.report)
	fill(&c.summary, dup.summary)
	fill(&c.evidence, dup.evidence)
	if rank(dup.severity) > rank(c.severity) {
		c.severity = dup.severity
	}
	if dup.verification == VerificationVerified && c.verification != VerificationVerified {
		c.verification = dup.verification
		c.verificationNote = dup.verificationNote
		c.poe = dup.poe
	} else if dup.poe > c.poe {
		c.poe = dup.poe
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET description=$2, impact=$3, remediation=$4, report=$5,
summary=$6, evidence=$7, severity=$8, verification_status=$9, verification_note=$10, poe_level=$11
WHERE id=$1`, canonicalID, c.desc, c.impact, c.remediation, c.report, c.summary, c.evidence,
		c.severity, c.verification, c.verificationNote, c.poe); err != nil {
		return err
	}
	// The canonical row is a projection; record every merged field change so a
	// duplicate merge cannot silently raise severity/verification or replace the
	// report without an audit trail.
	for _, f := range []struct{ field, old, new string }{
		{"description", before.desc, c.desc},
		{"impact", before.impact, c.impact},
		{"remediation", before.remediation, c.remediation},
		{"report", before.report, c.report},
		{"summary", before.summary, c.summary},
		{"evidence", before.evidence, c.evidence},
		{"severity", before.severity, c.severity},
		{"verification_status", before.verification, c.verification},
		{"verification_note", before.verificationNote, c.verificationNote},
		{"poe_level", fmt.Sprintf("%d", before.poe), fmt.Sprintf("%d", c.poe)},
	} {
		if f.old != f.new {
			if err := appendFindingEventTx(ctx, tx, FindingEvent{
				FindingID: canonicalID, Kind: "duplicate_merge", Actor: "system",
				Field: f.field, OldValue: f.old, NewValue: f.new,
				Note: fmt.Sprintf("duplicate finding %d merged into canonical", dupID),
			}); err != nil {
				return err
			}
		}
	}
	if err := appendFindingEventTx(ctx, tx, FindingEvent{
		FindingID: canonicalID, Kind: "duplicate_merge", Actor: "system",
		Field: "merged_from", NewValue: fmt.Sprintf("%d", dupID),
		Note: "duplicate finding merged into canonical",
	}); err != nil {
		return err
	}
	// Preserve proof attribution when consolidating duplicates: copy any bound traffic
	// snapshots from the duplicate onto the canonical finding so an inherited verified
	// status never sits on a canonical row with zero proof traffic bindings.
	res, err := tx.ExecContext(ctx, `
INSERT INTO finding_traffic_bindings(finding_id, snapshot_id, role, note, position)
SELECT $2, b.snapshot_id, b.role, b.note,
       COALESCE((SELECT MAX(position)+1 FROM finding_traffic_bindings WHERE finding_id=$2), 0) +
       ROW_NUMBER() OVER (ORDER BY b.position, b.id) - 1
FROM finding_traffic_bindings b
WHERE b.finding_id = $1
ON CONFLICT (finding_id, snapshot_id) DO NOTHING`, dupID, canonicalID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	// Copy receipts before (or as part of) copying verified status. A
	// receipt-only finding's canonical must be able to replay the proof that
	// justified its verification status. Skip an identical receipt already on
	// the canonical, making the merge idempotent without inventing a unique
	// fingerprint the receipt table does not define.
	if _, err := tx.ExecContext(ctx, `
INSERT INTO finding_receipts(finding_id, artifact_url, artifact_sha256, command, expected,
	output_digest, output_excerpt, control_ok, created_by, created_at)
SELECT $2, r.artifact_url, r.artifact_sha256, r.command, r.expected,
	r.output_digest, r.output_excerpt, r.control_ok, r.created_by, r.created_at
FROM finding_receipts r
WHERE r.finding_id=$1
  AND NOT EXISTS (
    SELECT 1 FROM finding_receipts c
    WHERE c.finding_id=$2 AND c.artifact_sha256=r.artifact_sha256
      AND c.command=r.command AND c.output_digest=r.output_digest
  )
ORDER BY r.id`, dupID, canonicalID); err != nil {
		return err
	}
	// T101: merged report/evidence/severity invalidates a prior cold acceptance.
	// A copied traffic binding also bumps evidence_version through the standard
	// invalidation/regrade path; without one, invalidate directly so a report or
	// status change cannot leave a stale "valid" cold binding.
	if n > 0 {
		return bumpEvidenceVersionTx(tx, canonicalID)
	}
	had, err := invalidateColdBindingTx(ctx, tx, canonicalID, "duplicate finding merged into canonical", "system")
	if err != nil {
		return err
	}
	if had {
		return regradeColdFindingTx(ctx, tx, canonicalID, FindingNeedsReview, "duplicate finding merged into canonical")
	}
	return nil
}

// SetFindingReportByNodeID sets the Markdown report on the standalone finding row
// whose node_id matches — report_finding returns that node id, so an agent tool
// can address the finding it just created. Returns rows affected (0 when no row).
func (d *DB) SetFindingReportByNodeID(nodeID int64, report string) (int64, error) {
	return d.SetFindingReportVersionByNodeID(context.Background(), nodeID, report, nil)
}

// setFindingCol updates one text column on the standalone finding row AND mirrors
// the new value into the originating exploration node's payload under jsonKey, so the
// per-task findings tab (which reads the node payload, not this table) stays in sync.
// Returns rows affected (0 when no finding has that id); the node sync is best-effort.
// col and jsonKey MUST be trusted constants (they are interpolated into SQL) — never
// pass user input.
func (d *DB) setFindingCol(id int64, col, jsonKey, val string) (int64, error) {
	// DB-5: update + node-payload sync + audit event in one transaction; an
	// event failure now rolls the field change back instead of leaving an
	// unaudited mutation behind (the old code swallowed it with `_ =`).
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var oldValue string
	if err := tx.QueryRow(`SELECT COALESCE(`+col+`,'') FROM findings WHERE id=$1 FOR UPDATE`, id).Scan(&oldValue); err == sql.ErrNoRows {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	var nodeID *int64
	err = tx.QueryRow(`UPDATE findings SET `+col+`=$1 WHERE id=$2 RETURNING node_id`, val, id).Scan(&nodeID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if nodeID != nil {
		// Node-payload sync stays best-effort (the findings row is the
		// projection of record); the audit event below is not.
		if _, err := tx.Exec(`UPDATE exploration_nodes
			SET payload = jsonb_set(payload, '{`+jsonKey+`}', to_jsonb($1::text))
			WHERE id = $2`, val, *nodeID); err != nil {
			logDiscarded(fmt.Sprintf("finding field node-payload sync finding_id=%d node_id=%d field=%s", id, *nodeID, col), err)
		}
	}
	if oldValue != val {
		if err := appendFindingEventTx(context.Background(), tx, FindingEvent{
			FindingID: id, Kind: "field_change", Actor: "system", Field: col,
			OldValue: oldValue, NewValue: val,
		}); err != nil {
			return 0, err
		}
		// T101: packet-affecting field edits clear a prior cold acceptance binding.
		if _, err := invalidateColdBindingTx(context.Background(), tx, id, "finding "+col+" changed", "system"); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return 1, nil
}

// SetFindingSeverity updates one finding's severity (+ node payload sync). Returns
// rows affected (0 when no finding has that id).
//
// DB-5: validates against the canonical severity set before touching the DB
// ("" clears to the legacy empty severity). Previously any string was stored.
func (d *DB) SetFindingSeverity(id int64, severity string) (int64, error) {
	if severity != "" && !ValidSeverity(severity) {
		return 0, fmt.Errorf("invalid finding severity %q", severity)
	}
	return d.setFindingCol(id, "severity", "severity", severity)
}

// SetFindingName updates one finding's vulnerability name (+ node payload sync). Empty name is
// allowed — the frontend falls back to the vuln class for display.
func (d *DB) SetFindingName(id int64, name string) (int64, error) {
	return d.setFindingCol(id, "name", "name", name)
}

// SetFindingVulnClass updates one finding's vulnerability class (+ node payload sync).
func (d *DB) SetFindingVulnClass(id int64, vulnclass string) (int64, error) {
	return d.setFindingCol(id, "vulnclass", "vulnclass", NormalizeIntentClass(vulnclass))
}

// FindingMeta is the standalone-row data (id, triage state, anchored assets) the
// per-task view grafts onto its exploration-node findings.
type FindingMeta struct {
	TrafficCount int

	ID int64
	// Status is the triage state; the rest explain it to the operator.
	Status           string
	AcceptanceReason string
	Verification     string
	VerificationNote string
	DuplicateOf      int64
	DuplicateName    string
	AssetIDs         []int64
}

// FindingMetaByNodeID maps a task's finding node ids to their standalone-row
// metadata (status + anchored asset ids) via the asset store, so callers holding
// only an AssetStore (e.g. the agent ToolSet) can reach it without a raw *DB.
func (a *AssetStore) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	return a.db.FindingMetaByNodeID(taskID)
}

// FindingMetaByNodeID maps a task's finding node ids to their standalone-row
// metadata, so the per-task view (which reads exploration nodes) can show and
// edit the same status — and the same anchored assets — as the global findings page.
func (d *DB) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	out := map[int64]FindingMeta{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT f.node_id, f.id, COALESCE(f.status,'pending'), f.asset_ids,
  (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id),
  COALESCE(f.acceptance_reason,''), COALESCE(f.verification_status,''), COALESCE(f.verification_note,''),
  COALESCE(f.duplicate_of,0), COALESCE(NULLIF(c.name,''), c.vulnclass, '')
FROM findings f LEFT JOIN findings c ON c.id=f.duplicate_of
WHERE f.task_id=$1 AND f.node_id IS NOT NULL`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	dec := decodeDiscarder{op: "FindingMetaByNodeID asset_ids"}
	for rows.Next() {
		var nid int64
		var m FindingMeta
		var aidsJSON string
		if err := rows.Scan(&nid, &m.ID, &m.Status, &aidsJSON, &m.TrafficCount,
			&m.AcceptanceReason, &m.Verification, &m.VerificationNote, &m.DuplicateOf, &m.DuplicateName); err != nil {
			return out, err
		}
		dec.note(json.Unmarshal([]byte(aidsJSON), &m.AssetIDs))
		out[nid] = m
	}
	dec.flush()
	return out, rows.Err()
}

// FindingStatusForNode returns the triage status of the finding attached to an exploration
// node. The proof gate uses it so a goal cannot be proven by evidence an operator already
// rejected; found=false means this node is not a finding (a plain fact, for example).
func (s *ExplorationStore) FindingStatusForNode(nodeID int64) (status string, found bool, err error) {
	if nodeID <= 0 {
		return "", false, nil
	}
	err = s.db.QueryRow(`SELECT COALESCE(status, 'pending') FROM findings WHERE node_id = $1 ORDER BY id DESC LIMIT 1`, nodeID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return status, true, nil
}
