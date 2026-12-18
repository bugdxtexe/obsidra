package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Task is a row in the task registry (1:1 with an exploration).
type Task struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"` // optional task name; empty = unnamed
	CategoryID    *int64     `json:"category_id,omitempty"`
	CategoryName  string     `json:"category_name,omitempty"`
	Pinned        bool       `json:"pinned"`
	PinnedAt      *time.Time `json:"pinned_at,omitempty"`
	Description   string     `json:"description"`
	Goal          string     `json:"goal"`
	ExplorationID int64      `json:"exploration_id"`
	Status        string     `json:"status"`
	Paused        bool       `json:"paused"`
	Queued        bool       `json:"queued"`
	QueuedAt      *time.Time `json:"queued_at,omitempty"`
	QueueMode     string     `json:"queue_mode,omitempty"`
	LLMProfileID  *int64     `json:"llm_profile_id,omitempty"`
	// Task-level ordered LLM chain. LLMProfileID remains the compatibility alias
	// for ActiveLLMProfileID while older API clients still send one profile id.
	LLMProfileIDs      []int64    `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64     `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64      `json:"-"`
	LLMFailoverState   string     `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string     `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64    `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64    `json:"company_ids,omitempty"`
	ParentRef          string     `json:"parent_ref,omitempty"` // parent task id (recorded by orchestrator spawn; empty = top level)
	CreatedAt          time.Time  `json:"created_at"`
	CompletedAt        *time.Time `json:"completed_at,omitempty"` // when the task reached a terminal state (done/failed/timeout); nil while non-terminal
	// Task-level timeout (see docs/task-timeout-and-wrap-up-design.md).
	TimeoutSeconds int `json:"timeout_seconds"` // 0 = no time limit
	// NoResultSeconds stops the task when no qualifying finding landed for this
	// long (0 = off). Floored at 60s when non-zero.
	NoResultSeconds int `json:"no_result_seconds"`
	// EgressProxies is the task's own proxy pool, comma separated; empty defers to
	// the instance-wide pool.
	EgressProxies string `json:"egress_proxies,omitempty"`
	// JumpHost is the task-mandatory egress path for private programs: an
	// http(s)/socks5 URL, or "ssh user@host" (password in JumpPasswordEnc).
	JumpHost        string     `json:"jump_host,omitempty"`
	JumpPasswordEnc string     `json:"-"`
	FirstRunAt      *time.Time `json:"first_run_at,omitempty"` // when the task actually first started running (not created_at); nil = never ran
	DeadlineAt      *time.Time `json:"deadline_at,omitempty"`  // = first_run_at + timeout_seconds; nil = no limit or never ran
	// Planner heartbeat interval in seconds: once this much time has passed since the last plan
	// ended / the task started with no trigger in between, a round is triggered.
	// Lower bound = default = 300 (5min); anything lower is raised to 300 (normalized in CreateTask).
	// See docs/planner-trigger-impl-plan.md
	PlanHeartbeatSeconds int `json:"plan_heartbeat_seconds"`
	// CoverageEnabled is the master switch for the asset-coverage feature (default true). When
	// false: test coverage is neither computed nor shown, task_scope is not accumulated
	// automatically (source=auto), add_task_scope/list_untested_assets stay hidden from agents,
	// and no coverage block is injected into the situation report (the scope field remains).
	// Company links (task_scope kind=company) are unrelated to this switch and never affected.
	// See db/task_scope.go.
	CoverageEnabled bool `json:"coverage_enabled"`
	// AccountIdentity is the test-account identity mode fixed at creation: "default" keeps
	// the disposable mail.tm provider, "researcher_alias" opts this task into the derived
	// researcher alias. Stored as text; the enum is validated at the API boundary.
	AccountIdentity string `json:"account_identity"`
	// AliasFamily selects which researcher alias family an opted-in task uses: "" is the
	// default (HackerOne) and "bugcrowd" the forward-bot relay. Fixed at creation.
	AliasFamily string `json:"researcher_alias_family"`
}

// TaskDeleteResult reports optional related-data cleanup performed in the same
// transaction as the task/exploration delete.
type TaskDeleteResult struct {
	AssetsDeleted     int64
	AssetsDetached    int64
	FindingsDeleted   int64
	LLMRecordsDeleted int64
}

// TaskDeletePreparation is produced inside the PostgreSQL deletion transaction
// after asset and anchor writers have been excluded. Prepare callbacks may use
// TrafficHosts to stage an external traffic deletion before PostgreSQL commits.
type TaskDeletePreparation struct {
	ExplorationID int64
	TrafficHosts  []string
}

// IsTerminal reports whether a task status is a terminal (finished) state.
// The single source of truth, replacing the hardcoded done/failed checks scattered around.
func IsTerminal(status string) bool {
	return status == "done" || status == "failed" || status == "timeout"
}

// CreateTask creates an exploration + task in one transaction and returns the task.
// timeoutSeconds is the task-level wall-clock budget (0 = no limit); deadline_at is
// stamped later at first real run (see engine), not here.
// MinPlanHeartbeatSeconds is the lower bound and default for the planner heartbeat: 10min.
// Anything lower (including a missing 0, negative values, or a mis-set small value) is raised
// to 10min so the planner is not hammered.
const MinPlanHeartbeatSeconds = 600

// MaxTaskSourceCount bounds the amount of live inherited context one task can
// pull into every planner/main-agent prompt. Inheritance is intentionally direct
// only; keeping the fan-in bounded also prevents a single create request from
// multiplying graph and asset-context queries without limit.
const MaxTaskSourceCount = 8

// MaxTaskCompanyCount bounds the number of company asset scopes attached to a
// task. Company scopes are prompt context, and their currently attributed
// assets are snapshotted into the task at creation time.
const MaxTaskCompanyCount = 32

const taskCompanyAssetSource = "company"

var (
	ErrTaskCompanyIDsInvalid = errors.New("invalid task company ids")
	ErrTaskCompanyNotFound   = errors.New("task company not found")
)

// NormalizeTaskCompanyIDs validates IDs and removes duplicates while retaining
// the user's first-seen order.
func NormalizeTaskCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, min(len(ids), MaxTaskCompanyCount))
	normalized := make([]int64, 0, min(len(ids), MaxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, fmt.Errorf("%w: company id must be positive", ErrTaskCompanyIDsInvalid)
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
		if len(normalized) > MaxTaskCompanyCount {
			return nil, fmt.Errorf("%w: got more than %d unique companies", ErrTaskCompanyIDsInvalid, MaxTaskCompanyCount)
		}
	}
	return normalized, nil
}

func normalizeHeartbeat(sec int) int {
	if sec < MinPlanHeartbeatSeconds {
		return MinPlanHeartbeatSeconds
	}
	return sec
}

func (d *DB) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return d.CreateTaskWithOptions(description, goal, TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

// TaskCreateOptions contains the task data that must be committed atomically
// with the task/exploration row.
type TaskCreateOptions struct {
	Name                 string // optional task name; empty = unnamed
	CategoryID           *int64
	SourceTaskIDs        []int64
	CompanyIDs           []int64
	LLMProfileIDs        []int64
	TimeoutSeconds       int
	NoResultSeconds      int
	EgressProxies        []string
	JumpHost             string
	JumpPasswordEnc      string
	PlanHeartbeatSeconds int
	// CoverageEnabled switches the asset-coverage feature; nil = on by default (true), so
	// creation paths that do not care (orchestrator spawn, older APIs) keep the old behavior.
	// Only web task creation can explicitly pass false to turn it off.
	CoverageEnabled *bool
	// AccountIdentity is the new task's test-account identity mode; empty means the
	// default (mail.tm). The caller validates it with account.NormalizeIdentity.
	AccountIdentity string
	AliasFamily     string
	// InterceptRules are task-level asset intercept rules; they are written to
	// task_intercept_rules in the same transaction that creates the task.
	InterceptRules []TaskInterceptRuleInput
}

// normalizeEgressProxies stores a task's proxy pool as comma separated, dropping
// blanks so the column is either empty or a list.
func normalizeEgressProxies(proxies []string) string {
	parts := make([]string, 0, len(proxies))
	for _, p := range proxies {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, ",")
}

// ParseEgressProxies splits a stored pool back into URLs.
func ParseEgressProxies(stored string) []string {
	if strings.TrimSpace(stored) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(stored, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// normalizeNoResultSeconds keeps the idle window either off or at least a minute:
// a sub-minute window would stop a fresh task before its first round.
func normalizeNoResultSeconds(v int) int {
	if v <= 0 {
		return 0
	}
	if v < 60 {
		return 60
	}
	return v
}

// CreateTaskWithOptions creates an exploration, task, direct source relations,
// and the ordered task LLM chain in one transaction.
func (d *DB) CreateTaskWithOptions(description, goal string, opts TaskCreateOptions) (*Task, error) {
	if len(opts.SourceTaskIDs) > MaxTaskSourceCount {
		return nil, fmt.Errorf("too many source tasks: got %d, maximum is %d", len(opts.SourceTaskIDs), MaxTaskSourceCount)
	}
	companyIDs, err := NormalizeTaskCompanyIDs(opts.CompanyIDs)
	if err != nil {
		return nil, err
	}
	opts.CompanyIDs = companyIDs
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`, description, goal).Scan(&expID); err != nil {
		return nil, err
	}
	// origin fact: the exploration graph's root, a KindFact node (state='origin')
	// holding the original task description. Goals/intents/findings descend from
	// it, and the seeded target asset is anchored to it as lineage (the asset graph
	// is global and shared, not isolated per task). Being a fact (not a special 'begin' kind) lets every
	// intent uniformly connect to a fact node, including the first ones.
	originPayload, _ := json.Marshal(map[string]any{
		"summary":     "Task start: " + description + "; goal: " + goal,
		"description": description,
		"goal":        goal,
	})
	if _, err := tx.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 0, 'origin', 'system')`, expID, string(originPayload)); err != nil {
		return nil, err
	}
	if opts.TimeoutSeconds < 0 {
		opts.TimeoutSeconds = 0
	}
	opts.PlanHeartbeatSeconds = normalizeHeartbeat(opts.PlanHeartbeatSeconds)
	coverageEnabled := opts.CoverageEnabled == nil || *opts.CoverageEnabled
	// Empty means the default mode: creation paths that predate the flag (orchestrator
	// spawn, older API clients) keep the disposable provider rather than erroring.
	accountIdentity := strings.TrimSpace(opts.AccountIdentity)
	if accountIdentity == "" {
		accountIdentity = "default"
	}
	aliasFamily := strings.TrimSpace(opts.AliasFamily)
	var categoryName string
	if opts.CategoryID != nil {
		if *opts.CategoryID <= 0 {
			return nil, fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
		}
		if err := tx.QueryRow(`SELECT name FROM task_categories WHERE id=$1`, *opts.CategoryID).Scan(&categoryName); err != nil {
			if err == sql.ErrNoRows {
				return nil, ErrTaskCategoryNotFound
			}
			return nil, err
		}
	}
	var active *int64
	if len(opts.LLMProfileIDs) > 0 {
		id := opts.LLMProfileIDs[0]
		active = &id
	}
	t := &Task{
		Name: opts.Name, CategoryID: opts.CategoryID, CategoryName: categoryName,
		Description: description, Goal: goal, ExplorationID: expID,
		LLMProfileID: active, ActiveLLMProfileID: active,
		LLMProfileIDs:  append([]int64(nil), opts.LLMProfileIDs...),
		SourceTaskIDs:  append([]int64(nil), opts.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), opts.CompanyIDs...),
		TimeoutSeconds: opts.TimeoutSeconds, NoResultSeconds: normalizeNoResultSeconds(opts.NoResultSeconds),
		EgressProxies:        normalizeEgressProxies(opts.EgressProxies),
		JumpHost:             opts.JumpHost,
		JumpPasswordEnc:      opts.JumpPasswordEnc,
		PlanHeartbeatSeconds: opts.PlanHeartbeatSeconds,
		CoverageEnabled:      coverageEnabled,
	}
	if err := tx.QueryRow(`
INSERT INTO tasks(name, category_id, description, goal, exploration_id, llm_profile_id, active_llm_profile_id, timeout_seconds, no_result_seconds, egress_proxies, jump_host, jump_password_enc, plan_heartbeat_seconds, coverage_enabled, account_identity, researcher_alias_family, active_since)
VALUES ($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,now())
RETURNING id, status, paused, created_at`, opts.Name, opts.CategoryID, description, goal, expID, active, opts.TimeoutSeconds, normalizeNoResultSeconds(opts.NoResultSeconds), normalizeEgressProxies(opts.EgressProxies), opts.JumpHost, opts.JumpPasswordEnc, opts.PlanHeartbeatSeconds, coverageEnabled, accountIdentity, aliasFamily).Scan(&t.ID, &t.Status, &t.Paused, &t.CreatedAt); err != nil {
		return nil, err
	}
	// RETURNING carries only the identity columns, so the values this INSERT wrote have to
	// be copied onto the returned task. Without this a caller saw zero values — an empty
	// account_identity and researcher_alias_family, and coverage_enabled=false — for a row
	// that was actually created with the defaults. The API create response is built from this
	// struct, which is how "creates default to no identity" reached the caller.
	t.AccountIdentity = accountIdentity
	t.AliasFamily = aliasFamily
	t.CoverageEnabled = coverageEnabled
	if err := insertTaskRelations(tx, t.ID, opts.SourceTaskIDs); err != nil {
		return nil, err
	}
	if err := insertTaskCompanies(tx, t.ID, opts.CompanyIDs); err != nil {
		return nil, err
	}
	if err := insertTaskLLMProfiles(tx, t.ID, opts.LLMProfileIDs); err != nil {
		return nil, err
	}
	if err := insertTaskInterceptRules(tx, t.ID, opts.InterceptRules); err != nil {
		return nil, err
	}
	if len(opts.LLMProfileIDs) == 0 {
		t.LLMFailoverState = "default"
	} else {
		t.LLMFailoverState = "ready"
	}
	return t, tx.Commit()
}

func insertTaskCompanies(tx *sql.Tx, taskID int64, companyIDs []int64) error {
	if len(companyIDs) == 0 {
		return nil
	}
	// Company scope edits rebuild assets.company_id. Serialize the creation-time
	// snapshot with those edits so the task sees one committed attribution state.
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	var inserted int
	err := tx.QueryRow(`
WITH requested(company_id, position) AS (
    SELECT company_id, position
    FROM unnest($2::bigint[]) WITH ORDINALITY AS requested(company_id, position)
), inserted AS (
    INSERT INTO task_scope(task_id, kind, company_id, source, reason)
    SELECT $1, 'company', companies.id, 'manual', 'Company linked at task creation'
    FROM requested
    JOIN companies ON companies.id=requested.company_id
    ORDER BY requested.position
    RETURNING company_id
)
SELECT count(*) FROM inserted`, taskID, companyIDs).Scan(&inserted)
	if err != nil {
		return err
	}
	if inserted != len(companyIDs) {
		return fmt.Errorf("%w: one or more companies do not exist", ErrTaskCompanyNotFound)
	}

	// Updating task_ids fires sync_task_asset_links, which first creates generic
	// source rows. The provenance upsert must therefore run afterwards so the
	// company name and creation-time reason remain visible to operators.
	if _, err := tx.Exec(`
UPDATE assets
SET task_ids=CASE
    WHEN $1=ANY(task_ids) THEN task_ids
    ELSE array_append(task_ids, $1)
END
WHERE company_id=ANY($2::bigint[])`, taskID, companyIDs); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, asset.id, $3, 'Company linked at task creation: ' || company.name
FROM assets asset
JOIN companies company ON company.id=asset.company_id
WHERE asset.company_id=ANY($2::bigint[])
  AND $1=ANY(asset.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source,
    source_summary=EXCLUDED.source_summary,
    source_node_id=NULL`, taskID, companyIDs, taskCompanyAssetSource); err != nil {
		return err
	}
	return nil
}

func insertTaskRelations(tx *sql.Tx, taskID int64, sourceIDs []int64) error {
	seen := map[int64]bool{}
	for _, sourceID := range sourceIDs {
		if sourceID <= 0 || sourceID == taskID || seen[sourceID] {
			return fmt.Errorf("invalid or duplicate source task id %d", sourceID)
		}
		seen[sourceID] = true
		res, err := tx.Exec(`INSERT INTO task_relations(task_id, source_task_id)
SELECT $1, id FROM tasks WHERE id=$2 AND deleted_at IS NULL`, taskID, sourceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("source task %d not found", sourceID)
		}
	}
	return nil
}

func insertTaskLLMProfiles(tx *sql.Tx, taskID int64, profileIDs []int64) error {
	seen := map[int64]bool{}
	for position, profileID := range profileIDs {
		if profileID <= 0 || seen[profileID] {
			return fmt.Errorf("invalid or duplicate LLM profile id %d", profileID)
		}
		seen[profileID] = true
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)`, taskID, profileID, position); err != nil {
			return err
		}
	}
	return nil
}

const taskCols = `id, COALESCE(name,''), category_id,
COALESCE((SELECT category.name FROM task_categories category WHERE category.id=tasks.category_id),''),
description, goal, exploration_id, status, paused, queued, queued_at, COALESCE(queue_mode,''), llm_profile_id, active_llm_profile_id, COALESCE(parent_ref,''), pinned_at, created_at, completed_at, COALESCE(timeout_seconds,0), COALESCE(no_result_seconds,0), COALESCE(egress_proxies,''), COALESCE(jump_host,''), COALESCE(jump_password_enc,''), COALESCE(plan_heartbeat_seconds,300), COALESCE(coverage_enabled,true), first_run_at, deadline_at, COALESCE(account_identity,'default'), COALESCE(researcher_alias_family,'')`

func scanTask(sc interface{ Scan(...any) error }) (*Task, error) {
	var t Task
	if err := sc.Scan(&t.ID, &t.Name, &t.CategoryID, &t.CategoryName, &t.Description, &t.Goal, &t.ExplorationID, &t.Status, &t.Paused, &t.Queued, &t.QueuedAt, &t.QueueMode, &t.LLMProfileID, &t.ActiveLLMProfileID, &t.ParentRef, &t.PinnedAt, &t.CreatedAt, &t.CompletedAt, &t.TimeoutSeconds, &t.NoResultSeconds, &t.EgressProxies, &t.JumpHost, &t.JumpPasswordEnc, &t.PlanHeartbeatSeconds, &t.CoverageEnabled, &t.FirstRunAt, &t.DeadlineAt, &t.AccountIdentity, &t.AliasFamily); err != nil {
		return nil, err
	}
	t.Pinned = t.PinnedAt != nil
	return &t, nil
}

// SetParentRef records a task's parent task id (set by the orchestrator agent's spawn_task).
func (d *DB) SetParentRef(id int64, parentRef string) error {
	_, err := d.Exec(`UPDATE tasks SET parent_ref=NULLIF($2,'') WHERE id=$1`, id, parentRef)
	return err
}

// ListTasks returns alive tasks with pinned tasks first, then newest ids.
func (d *DB) ListTasks() ([]*Task, error) {
	// id is BIGSERIAL, so tasks created at the same instant still get a stable, unique order.
	rows, err := d.Query(`SELECT ` + taskCols + ` FROM tasks WHERE deleted_at IS NULL
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := d.hydrateTasksContext(out); err != nil {
		return nil, err
	}
	return out, nil
}

// TaskPatch updates task list metadata without changing execution state.
type TaskPatch struct {
	Name            *string
	Pinned          *bool
	JumpHost        *string
	JumpPasswordEnc *string
}

// UpdateTask applies a partial task name/pin mutation and returns the updated row.
// Re-pinning an already pinned task preserves its original position.
func (d *DB) UpdateTask(id int64, patch TaskPatch) (*Task, error) {
	task, err := scanTask(d.QueryRow(`UPDATE tasks SET
	name = CASE WHEN $2::boolean THEN $3 ELSE name END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END,
	jump_host = CASE WHEN $5::boolean THEN $6 ELSE jump_host END,
	jump_password_enc = CASE WHEN $7::boolean THEN $8 ELSE jump_password_enc END
WHERE id=$1 AND deleted_at IS NULL
RETURNING `+taskCols, id, patch.Name != nil, patch.Name, patch.Pinned, patch.JumpHost != nil, patch.JumpHost, patch.JumpPasswordEnc != nil, patch.JumpPasswordEnc))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return task, nil
}

// GetTask returns one alive task (nil if not found/deleted).
func (d *DB) GetTask(id int64) (*Task, error) {
	t, err := scanTask(d.QueryRow(`SELECT `+taskCols+` FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id))
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return nil, nil
		}
		return nil, err
	}
	if err := d.hydrateTaskContext(t); err != nil {
		return nil, err
	}
	return t, nil
}

// SetPaused persists a task's paused flag.
func (d *DB) SetPaused(id int64, paused bool) error {
	if paused {
		// Close the running span into active_seconds and stop the clock. Pausing an
		// already-paused task adds nothing: active_since is NULL, so the COALESCE is 0.
		_, err := d.Exec(`UPDATE tasks
   SET active_seconds = active_seconds + COALESCE(EXTRACT(EPOCH FROM (now() - active_since)), 0),
       active_since = NULL,
       paused_at = COALESCE(paused_at, now()),
       paused = true
 WHERE id=$1`, id)
		return err
	}
	// Resume starts a fresh running span; resuming a running task keeps the current one.
	_, err := d.Exec(`UPDATE tasks
   SET active_since = COALESCE(active_since, now()),
       paused_at = NULL,
       paused = false
 WHERE id=$1`, id)
	return err
}

// Enqueue places a task at the tail of the persistent admission queue. Repeating
// the operation while it is already queued keeps its original FIFO position.
func (d *DB) Enqueue(id int64, mode string) error {
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	_, err := d.Exec(`UPDATE tasks
SET queued=true,
    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
    queue_mode=CASE
        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
        ELSE 'resume'
    END
WHERE id=$1`, id, mode)
	return err
}

// Dequeue removes the concurrency hold. clearMode is false when a user pauses a
// queued task, preserving whether its next admission must bootstrap or resume.
func (d *DB) Dequeue(id int64, clearMode bool) error {
	_, err := d.Exec(`UPDATE tasks
SET queued=false,
    queued_at=NULL,
    queue_mode=CASE WHEN $2 THEN '' ELSE queue_mode END
WHERE id=$1`, id, clearMode)
	return err
}

// SetQueued is the compatibility helper used by older callers and tests. New
// scheduling code should use Enqueue/Dequeue so FIFO metadata is explicit.
func (d *DB) SetQueued(id int64, queued bool) error {
	if queued {
		return d.Enqueue(id, "bootstrap")
	}
	return d.Dequeue(id, true)
}

// SetStatus updates a task's lifecycle status. Entering a terminal state
// (done/failed/timeout) stamps completed_at once (COALESCE keeps the first stamp
// stable); moving back to a non-terminal state clears it, so a re-run has no stale
// finish time.
// associateTaskTerminalLessonOutcome best-effort associates a terminal task
// status with injected lesson exposures (done -> improved; failed/timeout ->
// adverse). It runs after the status write commits and never blocks it.
func (d *DB) associateTaskTerminalLessonOutcome(taskID int64, status string) {
	if d == nil || taskID <= 0 {
		return
	}
	outcome := ""
	switch status {
	case "done":
		outcome = lessonOutcomeImproved
	case "failed", "timeout":
		outcome = lessonOutcomeAdverse
	}
	if outcome == "" {
		return
	}
	_, _ = d.RecordTaskLessonOutcomes(context.Background(), taskID, outcome, "task_terminal", nil, "engine", false)
}

func (d *DB) SetStatus(id int64, status string) error {
	_, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = CASE WHEN $1 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END,
       active_seconds = CASE WHEN $1 IN ('done','failed','timeout')
                             THEN active_seconds + COALESCE(EXTRACT(EPOCH FROM (now() - active_since)), 0)
                             ELSE active_seconds END,
       active_since = CASE WHEN $1 IN ('done','failed','timeout') THEN NULL ELSE COALESCE(active_since, now()) END
 WHERE id = $2`, status, id)
	if err == nil && IsTerminal(status) {
		d.associateTaskTerminalLessonOutcome(id, status)
	}
	return err
}

// SetTerminalStatusGuarded sets a terminal status only when the task is NOT already
// terminal, so a completed↔timeout race resolves to the first writer (won=true).
// Returns won=false (no error) when another terminal status already stuck — the
// caller then leaves it alone. Non-terminal transitions / re-run still use SetStatus.
func (d *DB) SetTerminalStatusGuarded(id int64, status string) (won bool, err error) {
	res, err := d.Exec(`
UPDATE tasks
   SET status = $1,
       completed_at = COALESCE(completed_at, now()),
       active_seconds = active_seconds + COALESCE(EXTRACT(EPOCH FROM (now() - active_since)), 0),
       active_since = NULL
 WHERE id = $2 AND status NOT IN ('done','failed','timeout')`, status, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		d.associateTaskTerminalLessonOutcome(id, status)
	}
	return n > 0, nil
}

// StampFirstRun records a task's first-real-run moment, moves a non-terminal
// task to status='running' (queued/created rows previously stayed 'created' in
// the DB until a terminal state, so external observers read the wrong status
// for the whole run), starts active_since, and computes its absolute deadline
// (= now + timeoutSeconds). Idempotent for the clock: only stamps when
// first_run_at is still NULL, so restarts / re-entries keep the original
// clock. A terminal task's status is never regressed. timeoutSeconds<=0 leaves
// deadline_at NULL (no limit). Returns the resulting deadline (nil = no limit /
// unchanged).
func (d *DB) StampFirstRun(id int64, timeoutSeconds int) (*time.Time, error) {
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET status = CASE WHEN status IN ('done','failed','timeout') THEN status ELSE 'running' END,
       active_since = CASE WHEN status IN ('done','failed','timeout') THEN active_since ELSE COALESCE(active_since, now()) END,
       first_run_at = COALESCE(first_run_at, now()),
       deadline_at  = CASE
           WHEN first_run_at IS NOT NULL THEN deadline_at            -- already stamped: leave it alone
           WHEN $2 > 0 THEN now() + make_interval(secs => $2)
           ELSE NULL END
 WHERE id = $1
 RETURNING deadline_at`, id, timeoutSeconds).Scan(&deadline)
	return deadline, err
}

// DeleteTask preserves the historical behavior: remove the task and its
// exploration subgraph while retaining global assets.
func (d *DB) DeleteTask(id int64) error {
	_, err := d.DeleteTaskCascade(id, false, false)
	return err
}

// DeleteTaskCascade hard-deletes a task and its exploration subgraph
// (nodes/edges/activity via ON DELETE CASCADE). Optional standalone findings and
// assets owned only by this task are deleted in the same transaction; shared
// assets are retained and only have this task id detached. deleteLLMRecords is
// optional to preserve callers of the original two-option API.
func (d *DB) DeleteTaskCascade(id int64, deleteAssets, deleteFindings bool, deleteLLMRecords ...bool) (TaskDeleteResult, error) {
	deleteRecords := len(deleteLLMRecords) > 0 && deleteLLMRecords[0]
	return d.DeleteTaskCascadePrepared(id, deleteAssets, deleteFindings, deleteRecords, nil)
}

// DeleteTaskCascadePrepared coordinates reversible external deletion with the
// PostgreSQL cascade. When prepare is non-nil, host ownership is resolved and
// prepare is invoked inside this transaction while asset and anchor writers are
// excluded. The locks remain held through commit, closing the window where a
// host could become shared after its traffic had already been staged.
//
// prepare must only stage reversible work. Any returned error or later database
// error rolls PostgreSQL back; the caller remains responsible for rolling back
// external work that its callback staged successfully.
func (d *DB) DeleteTaskCascadePrepared(
	id int64,
	deleteAssets, deleteFindings, deleteLLMRecords bool,
	prepare func(TaskDeletePreparation) error,
) (TaskDeleteResult, error) {
	var result TaskDeleteResult
	tx, err := d.Begin()
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var expID int64
	if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE`, id).Scan(&expID); err != nil {
		if err == sql.ErrNoRows {
			return result, nil // already gone
		}
		return result, err
	}

	// SHARE ROW EXCLUSIVE conflicts with every INSERT/UPDATE/DELETE on these
	// tables and with another coordinated deletion. Taking them in one fixed order
	// prevents phantoms (a distinct asset row for the same host) as well as new
	// ownership/anchor references until the deletion transaction commits.
	if deleteAssets || prepare != nil {
		if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors, recon_observations IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return result, err
		}
	}
	if prepare != nil {
		hosts, err := hostsForTaskDeletion(tx, id, expID)
		if err != nil {
			return result, err
		}
		if err := prepare(TaskDeletePreparation{
			ExplorationID: expID,
			TrafficHosts:  hosts,
		}); err != nil {
			return result, err
		}
	}
	if deleteAssets {
		// Ownership is the union of explicit task_ids and this exploration's anchors.
		// An asset is deletable only when no other live task references it through
		// either mechanism. This covers legacy anchor-only seeds without destroying
		// evidence anchored by another task.
		res, err := tx.Exec(`
WITH candidate_assets AS (
  SELECT id FROM assets WHERE $1 = ANY(task_ids)
  UNION
  SELECT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes n ON n.id=ea.node_id
  WHERE n.exploration_id=$2
  UNION
  SELECT observation.promoted_asset_id
  FROM recon_observations observation
  WHERE observation.task_id=$1 AND observation.promoted_asset_id IS NOT NULL
),
deletable AS (
  SELECT a.id
  FROM assets a
  JOIN candidate_assets c ON c.id=a.id
  WHERE NOT EXISTS (
    SELECT 1 FROM tasks t
    WHERE t.id<>$1 AND t.deleted_at IS NULL AND t.id=ANY(a.task_ids)
  ) AND NOT EXISTS (
    SELECT 1
    FROM exploration_anchors ea
    JOIN exploration_nodes n ON n.id=ea.node_id
    JOIN tasks t ON t.exploration_id=n.exploration_id
    WHERE ea.asset_id=a.id AND t.id<>$1 AND t.deleted_at IS NULL
  ) AND NOT EXISTS (
    SELECT 1 FROM recon_observations observation
    WHERE observation.promoted_asset_id=a.id AND observation.task_id IS DISTINCT FROM $1
  )
)
DELETE FROM assets a USING deletable d WHERE a.id=d.id`, id, expID)
		if err != nil {
			return result, err
		}
		if n, rerr := res.RowsAffected(); rerr != nil {
			logDiscarded(fmt.Sprintf("DeleteTask assets deleted count task_id=%d", id), rerr)
		} else {
			result.AssetsDeleted = n
		}

		res, err = tx.Exec(`UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE $1 = ANY(task_ids)`, id)
		if err != nil {
			return result, err
		}
		if n, rerr := res.RowsAffected(); rerr != nil {
			logDiscarded(fmt.Sprintf("DeleteTask assets detached count task_id=%d", id), rerr)
		} else {
			result.AssetsDetached = n
		}
	}
	if deleteFindings {
		if err := retractDeletedTaskEvidenceQ(context.Background(), tx, id); err != nil {
			return result, err
		}
		res, err := tx.Exec(`DELETE FROM findings WHERE task_id = $1`, id)
		if err != nil {
			return result, err
		}
		if n, rerr := res.RowsAffected(); rerr != nil {
			logDiscarded(fmt.Sprintf("DeleteTask findings deleted count task_id=%d", id), rerr)
		} else {
			result.FindingsDeleted = n
		}
	}
	if deleteLLMRecords {
		res, err := tx.Exec(`DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(id, 10))
		if err != nil {
			return result, err
		}
		if n, rerr := res.RowsAffected(); rerr != nil {
			logDiscarded(fmt.Sprintf("DeleteTask llm records deleted count task_id=%d", id), rerr)
		} else {
			result.LLMRecordsDeleted = n
		}
	}
	// llm_usage (the token metering ledger) is intentionally NOT deleted with the
	// task — it is kept as historical accounting even after the task is gone.
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1`, id); err != nil {
		return result, err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return result, err
	}
	return result, tx.Commit()
}

// PausedAtByExploration reports, for every currently-paused task, when it was paused
// (unix seconds), keyed by exploration id — the id the task list already carries. One
// query for a whole list keeps the duration display cheap; tasks that are not paused
// are absent.
func (d *DB) PausedAtByExploration() (map[int64]int64, error) {
	rows, err := d.Query(`SELECT exploration_id, EXTRACT(EPOCH FROM paused_at)::bigint FROM tasks WHERE paused_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var expID, at int64
		if err := rows.Scan(&expID, &at); err != nil {
			return nil, err
		}
		out[expID] = at
	}
	return out, rows.Err()
}

// TaskPausedAt is the one-task form, keyed by exploration id (0 when not paused).
func (d *DB) TaskPausedAt(explorationID int64) (int64, error) {
	var at int64
	err := d.QueryRow(`SELECT COALESCE(EXTRACT(EPOCH FROM paused_at)::bigint, 0) FROM tasks WHERE exploration_id=$1`, explorationID).Scan(&at)
	return at, err
}

// ActiveSecondsByExploration reports each task's accumulated active (running) time and
// the start of its current span, keyed by exploration id. Duration display uses this
// instead of created→now so paused time stops counting.
func (d *DB) ActiveSecondsByExploration() (map[int64]ActiveTime, error) {
	rows, err := d.Query(`SELECT exploration_id,
       COALESCE(active_seconds,0),
       COALESCE(EXTRACT(EPOCH FROM active_since)::bigint, 0)
FROM tasks`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]ActiveTime{}
	for rows.Next() {
		var expID, since int64
		var secs float64
		if err := rows.Scan(&expID, &secs, &since); err != nil {
			return nil, err
		}
		out[expID] = ActiveTime{Seconds: secs, Since: since}
	}
	return out, rows.Err()
}

// TaskActiveTime is the one-task form of ActiveSecondsByExploration, used by the
// task-detail endpoint so its elapsed clock sees the same paused/active state as
// the task list.
func (d *DB) TaskActiveTime(explorationID int64) (ActiveTime, error) {
	var secs float64
	var since int64
	err := d.QueryRow(`SELECT COALESCE(active_seconds,0),
       COALESCE(EXTRACT(EPOCH FROM active_since)::bigint, 0)
FROM tasks WHERE exploration_id=$1`, explorationID).Scan(&secs, &since)
	return ActiveTime{Seconds: secs, Since: since}, err
}

// ActiveTime is accumulated running seconds plus the start of the current span (0 when
// the task is not currently running).
type ActiveTime struct {
	Seconds float64 `json:"seconds"`
	Since   int64   `json:"since_unix"`
}

// SetTaskGoal persists the resolved goal text on the task row, so list/detail readers
// never see an empty goal for a task whose goals were generated from the description.
func (d *DB) SetTaskGoal(id int64, goal string) error {
	_, err := d.Exec(`UPDATE tasks SET goal=$1, updated_at=now() WHERE id=$2`, goal, id)
	return err
}

// TaskAccountIdentity reports the test-account identity mode the task was created with. It
// is the source of truth the account tool enforces: read per run identity rather than per
// model request, so an agent cannot opt itself into the researcher alias.
func (d *DB) TaskAccountIdentity(id int64) (string, error) {
	var identity string
	if err := d.QueryRow(`SELECT COALESCE(account_identity,'default') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&identity); err != nil {
		return "", err
	}
	return identity, nil
}

// TaskAliasFamily reports which researcher alias family the task was created with. Empty
// means the default (HackerOne), which is what every task created before families carries.
func (d *DB) TaskAliasFamily(id int64) (string, error) {
	var family string
	if err := d.QueryRow(`SELECT COALESCE(researcher_alias_family,'') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&family); err != nil {
		return "", err
	}
	return family, nil
}

// UpdateTaskTimeout changes a task's wall-clock budget and recomputes its absolute
// deadline in one atomic write. Semantics:
//   - extendSeconds > 0: deadline moves to GREATEST(deadline_at, now()) + extend; the
//     budget grows by the same amount so the two stay consistent for display.
//   - absoluteSeconds > 0: the budget is replaced; deadline = first_run_at + budget
//     (when the task already ran) or left unset (when it never ran).
//   - absoluteSeconds == 0 with extendSeconds == 0: the limit is removed (deadline NULL).
//
// Returns the new budget and deadline (nil = no limit).
func (d *DB) UpdateTaskTimeout(id int64, extendSeconds, absoluteSeconds int) (int, *time.Time, error) {
	var timeout int
	var deadline *time.Time
	err := d.QueryRow(`
UPDATE tasks
   SET timeout_seconds = CASE
           WHEN $2 > 0 THEN COALESCE(timeout_seconds, 0) + $2
           ELSE $3 END,
       deadline_at = CASE
           WHEN $2 > 0 AND first_run_at IS NOT NULL
               THEN GREATEST(COALESCE(deadline_at, now()), now()) + make_interval(secs => $2)
           WHEN $2 <= 0 AND $3 > 0 AND first_run_at IS NOT NULL
               THEN first_run_at + make_interval(secs => $3)
           WHEN $2 <= 0 AND $3 = 0
               THEN NULL
           ELSE deadline_at END,
       updated_at = now()
 WHERE id = $1
 RETURNING COALESCE(timeout_seconds,0), deadline_at`, id, extendSeconds, absoluteSeconds).Scan(&timeout, &deadline)
	return timeout, deadline, err
}
