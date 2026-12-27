package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrIntentStateConflict marks a failed compare-and-set transition. Callers use
// it to distinguish an expected control race (HTTP 409) from a storage failure.
var ErrIntentStateConflict = errors.New("intent state changed concurrently")

// ErrIntentClaimLost marks a heartbeat or a result write rejected by the claim
// fence: the caller's unclaim token is no longer the intent's current one (its
// claim expired and another worker took the intent over, or it was already
// settled). Nothing was written; the caller must stop working on that intent.
var ErrIntentClaimLost = errors.New("intent claim lost")

// newUnclaimToken returns a fresh random claim token (128 bits, hex).
func newUnclaimToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// utf8Clean makes a string safe for a PostgreSQL text column. It (1) replaces
// invalid UTF-8 byte sequences with U+FFFD and (2) strips NUL (0x00) bytes.
// Tool output (nmap/curl/... stdout) can carry raw/truncated bytes that PostgreSQL's
// UTF8 encoding rejects ("invalid byte sequence for encoding UTF8"); without this
// the INSERT fails and the activity record is silently lost. NUL is *valid* UTF-8
// (U+0000) so ToValidUTF8 leaves it in place, yet PostgreSQL text still rejects it
// (SQLSTATE 22021) — so it must be removed separately. JSONB columns need the
// separate jsonbClean below: json.Marshal encodes a NUL as the escape backslash-u-0000,
// which the text-type json accepts but jsonb rejects (SQLSTATE 22P05).
func utf8Clean(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return strings.ToValidUTF8(s, "�")
}

// jsonbClean makes marshaled JSON safe for a PostgreSQL jsonb column. json.Marshal
// faithfully encodes a NUL byte (U+0000) as the 6-byte escape sequence \u0000; the
// json type stores it, but jsonb rejects it with "unsupported Unicode escape
// sequence" (SQLSTATE 22P05). Captured HTTP/tool bytes can carry NULs, so drop the
// escape — this also covers NULs nested inside json.RawMessage fields, which are
// copied verbatim into the output. Only a *real* escape is stripped: a \u0000 is
// genuine when preceded by an even number of backslashes, so an escaped-backslash
// run such as \\u0000 (the literal text u0000) is left intact.
func jsonbClean(b []byte) []byte {
	if !bytes.Contains(b, []byte("\\u0000")) {
		return b
	}
	out := make([]byte, 0, len(b))
	bs := 0 // consecutive backslashes already emitted before position i
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' && bs%2 == 0 && i+5 < len(b) &&
			b[i+1] == 'u' && b[i+2] == '0' && b[i+3] == '0' && b[i+4] == '0' && b[i+5] == '0' {
			i += 5 // skip the whole \u0000
			bs = 0
			continue
		}
		if b[i] == '\\' {
			bs++
		} else {
			bs = 0
		}
		out = append(out, b[i])
	}
	return out
}

// Node is a typed reasoning node (= old task_nodes). kind ∈ goal|intent|finding|hint.
type Node struct {
	FindingID     int64           `json:"finding_id,omitempty"` // populated by finding-aware reads; never inferred from ID
	FindingNodeID int64           `json:"finding_node_id,omitempty"`
	TrafficCount  int             `json:"traffic_count,omitempty"`
	ID            int64           `json:"id"`
	Kind          string          `json:"kind"`
	Payload       json.RawMessage `json:"payload"`
	Priority      int             `json:"priority"`
	State         string          `json:"state"`
	Origin        string          `json:"origin,omitempty"`
	Owner         string          `json:"owner,omitempty"`
	BlockedReason string          `json:"blocked_reason,omitempty"`
	DeleteReason  string          `json:"delete_reason,omitempty"` // only non-empty for a soft-deleted intent (state='deleted')
	Anchors       []int64         `json:"anchors,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	ClaimedAt     *time.Time      `json:"claimed_at,omitempty"` // when a running intent was claimed (run start); nil while open
	SourceTaskID  int64           `json:"source_task_id,omitempty"`
	Inherited     bool            `json:"inherited,omitempty"`
}

// Activity is one worker execution step (= old task_activity).
type Activity struct {
	ID        int64           `json:"id"`
	NodeID    *int64          `json:"node_id,omitempty"`
	Worker    string          `json:"worker,omitempty"`
	Kind      string          `json:"kind,omitempty"`
	Tool      string          `json:"tool,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	IsError   bool            `json:"is_error"`
	Summary   string          `json:"summary,omitempty"`
	Detail    string          `json:"-"` // full blob; lazy-loaded, omitted from list payloads
	Metadata  json.RawMessage `json:"metadata,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	// Token usage — set only on the terminal kind='result' record; nil elsewhere.
	InputTokens      *int  `json:"input_tokens,omitempty"`
	OutputTokens     *int  `json:"output_tokens,omitempty"`
	CacheReadTokens  *int  `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int  `json:"cache_write_tokens,omitempty"`
	SourceTaskID     int64 `json:"source_task_id,omitempty"`
	Inherited        bool  `json:"inherited,omitempty"`
	// MainSeg is the main-agent conversation segment (nil for non-mainagent rows;
	// nil/0 == the original session). Lets the UI route a mainagent row to its segment.
	MainSeg *int `json:"main_seg,omitempty"`
}

// TokenUsage is a per-worker token aggregate (TokenStatsByWorker).
type TokenUsage struct {
	Worker           string `json:"worker"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// SessionTokenUsage is the authoritative completed-run total for one task UI
// session. Worker sessions are keyed by intent rather than the reusable work#N
// executor name, so retries and reassignment remain attached to the same row.
type SessionTokenUsage struct {
	Session          string `json:"session"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// DailyTokenBucket is one day's global token aggregate across all tasks.
type DailyTokenBucket struct {
	Day             string `json:"day"` // "YYYY-MM-DD"
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

// TokenDailyAll aggregates token consumption by calendar day (UTC) for the
// past `days` days across all explorations. Only kind='result' rows carry token
// counts (the terminal per-run summary), so there is no double-counting.
func (d *DB) TokenDailyAll(days int) ([]DailyTokenBucket, error) {
	if days <= 0 {
		days = 30
	}
	rows, err := d.Query(`
		SELECT TO_CHAR(DATE_TRUNC('day', created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day,
		       COALESCE(SUM(input_tokens), 0),
		       COALESCE(SUM(output_tokens), 0),
		       COALESCE(SUM(cache_read_tokens), 0)
		FROM activity
		WHERE kind = 'result'
		  AND created_at >= NOW() - ($1 * INTERVAL '1 day')
		GROUP BY day
		ORDER BY day`, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DailyTokenBucket
	for rows.Next() {
		var b DailyTokenBucket
		if err := rows.Scan(&b.Day, &b.InputTokens, &b.OutputTokens, &b.CacheReadTokens); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// ExplorationStore is a handle onto one exploration's reasoning graph + activity.
type ExplorationStore struct {
	db    *DB
	expID int64
}

// CreateExploration creates a new exploration root and returns its id.
func (d *DB) CreateExploration(description, goal string) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO explorations(description, goal) VALUES ($1, $2) RETURNING id`, description, goal).Scan(&id)
	return id, err
}

// Exploration returns a handle bound to an exploration id.
func (d *DB) Exploration(id int64) *ExplorationStore { return &ExplorationStore{db: d, expID: id} }

func (s *ExplorationStore) ID() int64 { return s.expID }

// DB returns the underlying database handle for this ExplorationStore.
func (s *ExplorationStore) DB() *DB {
	if s == nil {
		return nil
	}
	return s.db
}

// Root returns the exploration's description and goal.
func (s *ExplorationStore) Root() (description, goal string, err error) {
	var d sql.NullString
	err = s.db.QueryRow(`SELECT description, goal FROM explorations WHERE id=$1`, s.expID).Scan(&d, &goal)
	return d.String, goal, err
}

// addNodeTx writes one typed reasoning node (and its anchors) inside the
// caller's transaction. Intent EV/VOI scoring and experiment validation live
// here so AddNode and AddIntent share exactly the same node-write semantics.
func (s *ExplorationStore) addNodeTx(tx *sql.Tx, kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error) {
	// Expected value is computed for intents only: facts/findings carry no direction to
	// value, and a score column on them would invite ordering by the wrong thing.
	evScore := 0.0
	voiScore := 0.0
	if kind == KindIntent {
		if payload == nil {
			payload = map[string]any{}
		}
		// Validate experiment metadata when present; legacy payloads without it
		// are accepted and flagged legacy_unstructured (planner-path strictness is
		// enforced at the agent tool boundary).
		if _, perr := PrepareIntentExperimentPayload(payload, false, false); perr != nil {
			return 0, perr
		}
		ev := IntentValueOf(IntentValueFromPayload(payload))
		evScore = ev.Score
		voiScore = ev.VOIScore
		payload["ev"] = map[string]any{
			"class": ev.Class, "payout_usd": ev.PayoutUSD, "likelihood": ev.Likelihood,
			"cost_units": ev.Cost, "score": ev.Score, "voi_score": ev.VOIScore,
			"distinguishing_power": ev.DistinguishingPower, "total_score": ev.TotalScore, "basis": ev.Basis,
		}
	}
	raw, _ := json.Marshal(payload)
	var id int64
	if err := tx.QueryRow(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin, ev_score, voi_score, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $2='hint' THEN now()+($9::bigint * interval '1 second') ELSE NULL END) RETURNING id`,
		s.expID, kind, string(raw), priority, state, origin, evScore, voiScore, int64(DefaultHintTTL/time.Second)).Scan(&id); err != nil {
		return 0, err
	}
	// Anchors are provenance edges, not content: an asset id can be stale (deleted
	// or merged after the intent captured it), and a missing one must never abort the
	// node write and lose the conclusion. Insert only ids that still exist.
	for _, a := range anchors {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id, asset_id)
SELECT $1, id FROM assets WHERE id=$2
ON CONFLICT DO NOTHING`, id, a); err != nil {
			return 0, err
		}
	}
	return id, nil
}

// AddNode writes a typed reasoning node with optional anchors to asset ids.
func (s *ExplorationStore) AddNode(kind string, payload map[string]any, priority int, state, origin string, anchors []int64) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	id, err := s.addNodeTx(tx, kind, payload, priority, state, origin, anchors)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// AddIntent is a convenience: an open intent.
func (s *ExplorationStore) AddIntent(payload map[string]any, priority int, anchors []int64, origin string) (int64, error) {
	if origin == "" {
		origin = "planner"
	}
	if surface, verdict, closed := s.closedSurfaceForAnchors(anchors); closed {
		return 0, fmt.Errorf("surface %s is already closed as %s; no new intents until the access state changes or new evidence appears", surface, verdict)
	}
	if payload == nil {
		payload = map[string]any{}
	}
	// Optional experiment metadata drives budget caps and VOI scoring. Validation
	// happens before any budget reservation or node write (no side effects on
	// refusal).
	exp, _, perr := ParseExperimentPayload(payload)
	if perr != nil {
		return 0, perr
	}
	if exp != nil {
		if verr := ValidateExperiment(exp, true, false); verr != nil {
			return 0, verr
		}
	}
	// Budget enforcement: reserve intent + experiment cost estimate under one
	// task advisory lock before creating the node. No-budget tasks are unlimited
	// and create no reservation rows.
	var taskID, goalMaxIntents, goalID int64
	if s.db != nil {
		// F9 (slice-4 review): task lookup errors fail closed; only "no task row"
		// (taskless exploration) means unlimited.
		terr := s.db.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, s.expID).Scan(&taskID)
		if terr != nil && !errors.Is(terr, sql.ErrNoRows) {
			return 0, fmt.Errorf("budget task lookup failed: %w", terr)
		}
		if taskID > 0 {
			goalID = payloadInt64(payload, "goal_id")
			if goalID > 0 {
				// Explicit goal_id must belong to this exploration as a goal (F3).
				var goalRaw []byte
				gerr := s.db.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, goalID, s.expID).Scan(&goalRaw)
				if errors.Is(gerr, sql.ErrNoRows) {
					return 0, fmt.Errorf("%w: goal_id %d is not a goal of this task", ErrExperimentInvalid, goalID)
				}
				if gerr != nil {
					return 0, fmt.Errorf("goal budget lookup failed: %w", gerr)
				}
				gm := map[string]any{}
				if json.Unmarshal(goalRaw, &gm) == nil {
					goalMaxIntents = int64(numberFromPayload(gm, "budget_max_intents"))
				}
			} else {
				// When no explicit goal_id is supplied, attribute to the task's single
				// open goal so its budget_max_intents stays a tighter cap. Multiple open
				// goals are ambiguous; fail closed for goal-capped budgets by not guessing.
				var openGoals int
				if gerr := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open'`, s.expID).Scan(&openGoals); gerr != nil {
					return 0, fmt.Errorf("goal attribution lookup failed: %w", gerr)
				}
				if openGoals == 1 {
					if gerr := s.db.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open'`, s.expID).Scan(&goalID); gerr != nil {
						return 0, fmt.Errorf("goal attribution lookup failed: %w", gerr)
					}
					var goalRaw []byte
					if gerr := s.db.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, goalID, s.expID).Scan(&goalRaw); gerr != nil {
						return 0, fmt.Errorf("goal budget lookup failed: %w", gerr)
					}
					gm := map[string]any{}
					if json.Unmarshal(goalRaw, &gm) == nil {
						goalMaxIntents = int64(numberFromPayload(gm, "budget_max_intents"))
					}
					// N3: persist the single-open-goal attribution so goal-cap accounting
					// (including unbacked/reopened intents) stays durable across batches.
					payload["goal_id"] = goalID
				}
			}
			// F2: a configured cost cap requires an explicit cost estimate so the
			// reservation bounds the spend before side effects.
			tb, berr := s.db.GetTaskBudget(context.Background(), taskID)
			if berr != nil {
				return 0, berr
			}
			costCapped := (tb != nil && tb.MaxCostUSD > 0) || (exp != nil && exp.Budget.MaxCostUSD > 0)
			if costCapped && (exp == nil || exp.CostEstimateUSD <= 0) {
				return 0, fmt.Errorf("%w: cost_estimate_usd is required when a cost cap is configured", ErrExperimentInvalid)
			}
		}
	}
	// Reservation, node insert, and reservation attach are one transaction:
	// no reservation can outlive a failed node write and no open intent can be
	// created without its attached reservations.
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var reservationIDs []int64
	if taskID > 0 {
		ids, rerr := reserveForIntentTx(ctx, tx, taskID, exp, goalID, int(goalMaxIntents))
		if rerr != nil {
			_ = tx.Rollback()
			// T116: service alert rules from a durable audit row; best-effort, the
			// refusal itself is unchanged and no node/reservation is written.
			if be := new(BudgetExhaustedError); errors.As(rerr, &be) {
				_, _ = AppendRSIAudit(ctx, s.db, RSIAuditEntry{
					Actor: defaultActor(origin), Action: "budget.exhausted", ObjectKind: "task", ObjectID: fmt.Sprintf("%d", taskID), Reason: be.Error(),
					After: map[string]any{"kind": be.Kind, "scope": be.Scope, "cap": be.Cap, "used": be.Used, "requested": be.Requested, "origin": origin},
				})
			}
			return 0, rerr
		}
		reservationIDs = ids
	}
	id, err := s.addNodeTx(tx, "intent", payload, priority, "open", origin, anchors)
	if err != nil {
		return 0, err
	}
	if len(reservationIDs) > 0 {
		if _, aerr := tx.ExecContext(ctx, `UPDATE budget_reservations SET intent_id=$2 WHERE id = ANY($1) AND intent_id IS NULL`, reservationIDs, id); aerr != nil {
			return 0, fmt.Errorf("attach intent budget reservations: %w", aerr)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.recordIntentSurfaceSpend(anchors)
	return id, nil
}

// closedSurfaceForAnchors reports a closed surface (out_of_budget/blocked) when EVERY
// surface the intent anchors on is closed. An intent touching at least one open surface
// is still allowed: the planner may be moving work between trees. verified surfaces are
// not closed to new intents (a retest/other class may be legitimate).
func (s *ExplorationStore) closedSurfaceForAnchors(anchors []int64) (surface, verdict string, closed bool) {
	if s == nil || s.db == nil || s.expID <= 0 || len(anchors) == 0 {
		return "", "", false
	}
	var taskID int64
	if err := s.db.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, s.expID).Scan(&taskID); err != nil || taskID <= 0 {
		return "", "", false
	}
	rows, err := s.db.Query(`SELECT COALESCE(url,'') FROM assets WHERE id = ANY($1)`, anchors)
	if err != nil {
		return "", "", false
	}
	defer rows.Close()
	seen := map[string]bool{}
	var surfaces []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return "", "", false
		}
		sf := SurfaceForURL(raw)
		if sf == "" || seen[sf] {
			continue
		}
		seen[sf] = true
		surfaces = append(surfaces, sf)
	}
	if len(surfaces) == 0 {
		return "", "", false
	}
	var closedSurface, closedVerdict string
	for _, sf := range surfaces {
		var v string
		if err := s.db.QueryRow(`SELECT verdict FROM surface_verdict WHERE task_id=$1 AND surface=$2`, taskID, sf).Scan(&v); err != nil {
			return "", "", false // an open surface: not all closed
		}
		if v != VerdictOutOfBudget && v != VerdictBlocked {
			return "", "", false
		}
		if closedSurface == "" {
			closedSurface, closedVerdict = sf, v
		}
	}
	return closedSurface, closedVerdict, closedSurface != ""
}

// recordIntentSurfaceSpend attributes one intent to each surface its anchors touch and
// lets the budget close the surface once the threshold is reached. Best-effort: budget
// accounting must never fail a planner round.
func (s *ExplorationStore) recordIntentSurfaceSpend(anchors []int64) {
	if s == nil || s.db == nil || s.expID <= 0 || len(anchors) == 0 {
		return
	}
	var taskID int64
	if err := s.db.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1`, s.expID).Scan(&taskID); err != nil || taskID <= 0 {
		return
	}
	rows, err := s.db.Query(`SELECT COALESCE(url,'') FROM assets WHERE id = ANY($1)`, anchors)
	if err != nil {
		return
	}
	defer rows.Close()
	seen := map[string]bool{}
	as := s.db.Assets()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return
		}
		surface := SurfaceForURL(raw)
		if surface == "" || seen[surface] {
			continue
		}
		seen[surface] = true
		if _, _, err := as.RecordSurfaceIntentSpend(taskID, surface); err != nil {
			logDiscarded(fmt.Sprintf("recordIntentSurfaceSpend task_id=%d surface=%s", taskID, surface), err)
		}
	}
}

// AddGoal writes a goal node (state open).
func (s *ExplorationStore) AddGoal(payload map[string]any, origin string) (int64, error) {
	return s.AddNode("goal", payload, 0, "open", origin, nil)
}

// OriginFactID returns this exploration's root fact id — the KindFact node with
// state='origin' seeded at task creation (the task root). Every intent traces
// back to it. Returns 0 (no error) when none exists (legacy explorations created
// under the old 'begin' root, or none yet).
func (s *ExplorationStore) OriginFactID() (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, s.expID).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

// Anchor records a node→asset reference edge (many-to-many): it captures which
// global assets an exploration node touched, as lineage/provenance. The asset
// graph itself is global and shared — anchoring no longer gates visibility (any
// task may read any asset via search); it only preserves the reasoning trail.
// Idempotent.
func (s *ExplorationStore) Anchor(nodeID, assetID int64) error {
	if nodeID <= 0 || assetID <= 0 {
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO exploration_anchors(node_id, asset_id)
SELECT $1, id FROM assets WHERE id=$2
ON CONFLICT DO NOTHING`, nodeID, assetID)
	return err
}

// Link adds a typed exploration edge (idempotent).
func (s *ExplorationStore) Link(from int64, rel string, to int64) error {
	_, err := s.db.Exec(`
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, from, rel, to)
	return err
}

// SetNodeState updates any node's state (never deletes). content_version bumps
// so a folded member's state flip invalidates its digest's cached body (§5.3).
func (s *ExplorationStore) SetNodeState(id int64, state string) error {
	var kind string
	_ = s.db.QueryRow(`SELECT kind FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, id, s.expID).Scan(&kind)
	_, err := s.db.Exec(`UPDATE exploration_nodes SET state=$1, blocked_reason=NULL, content_version=content_version+1 WHERE id=$2 AND exploration_id=$3`, state, id, s.expID)
	if err == nil && kind == KindIntent {
		switch state {
		case "done", "blocked", "exhausted", "stopped", "deleted":
			s.settleExperimentForIntentState(id, state)
		}
	}
	return err
}

// UpdateGoalPayload rewrites a goal node's payload text (and optional vulnclass);
// scoped to kind='goal' so it can never mutate an intent/fact by id. Returns an
// error if no such goal exists in this exploration.
func (s *ExplorationStore) UpdateGoalPayload(id int64, text, vulnclass string) error {
	payload := map[string]any{"text": text}
	if vulnclass != "" {
		payload["vulnclass"] = vulnclass
	}
	raw, _ := json.Marshal(payload)
	// Merge instead of replacing: an edit of the human-facing text must not
	// erase the structured proof contract (success_criteria, target,
	// min_severity, goal_mode, coverage_min_pct, budget_max_intents).
	res, err := s.db.Exec(`UPDATE exploration_nodes SET payload = payload || $1::jsonb WHERE id=$2 AND exploration_id=$3 AND kind='goal'`, string(raw), id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("target does not exist")
	}
	return nil
}

// DeleteGoal hard-deletes a goal node; scoped to kind='goal' so it can never drop
// an intent/fact by id. The edges (spawns) and anchors reference it with ON DELETE
// CASCADE, so they go with it; activity.node_id is ON DELETE SET NULL. Returns an
// error if no such goal exists in this exploration.
func (s *ExplorationStore) DeleteGoal(id int64) error {
	res, err := s.db.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='goal'`, id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("target does not exist")
	}
	return nil
}

// heartbeatExpiredResetLease is how long a running intent may go without a
// heartbeat before ResetRunningIntents treats its worker as dead. It mirrors
// the worker claim lease (3 missed 20s heartbeats, intentClaimLease in
// server/engine.go); the constant is duplicated here because db cannot
// import server.
const heartbeatExpiredResetLease = 60 * time.Second

// ResetRunningIntents returns heartbeat-expired 'running' intents to 'open'
// so they are re-claimed. Called on startup. Unlike a blanket reset, a
// second process starting alongside a live one must not steal intents whose
// workers are still heartbeating: only intents with no heartbeat, or none
// within heartbeatExpiredResetLease, are reopened (DB-3). A crashed run's
// intents cross that lease quickly and ReclaimStaleIntents applies the same
// rule during the run, so startup delay is bounded by the lease, not forever.
func (s *ExplorationStore) ResetRunningIntents() (int64, error) {
	return s.ResetExpiredRunningIntents(heartbeatExpiredResetLease)
}

// ResetExpiredRunningIntents is ResetRunningIntents with an explicit lease:
// running intents whose heartbeat is older than lease (or absent) return to
// 'open' with owner, claimed_at and heartbeat_at cleared. A non-positive
// lease is refused rather than treated as "reset everything".
func (s *ExplorationStore) ResetExpiredRunningIntents(lease time.Duration) (int64, error) {
	if lease <= 0 {
		return 0, fmt.Errorf("reset lease must be positive, got %v", lease)
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='open', completed_at=NULL, blocked_reason=NULL, owner=NULL, claimed_at=NULL, heartbeat_at=NULL, updated_at=now()
WHERE exploration_id=$1 AND kind='intent' AND state='running'
  AND (heartbeat_at IS NULL OR heartbeat_at < now() - $2::interval)`, s.expID, lease.String())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// StopOpenIntents moves every unclaimed open intent of this exploration to
// 'stopped' with reason. Used when the task completes (all goals proven):
// leftover queued directions must not remain open on a terminal task.
func (s *ExplorationStore) StopOpenIntents(reason string) (int64, error) {
	// Capture ids first so terminal settlement (outcome + reservations) runs for
	// every stopped intent (F1 slice-4 review).
	rows, qerr := s.db.Query(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID)
	var ids []int64
	if qerr == nil {
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='stopped', blocked_reason=$2, content_version=content_version+1, completed_at=now(), updated_at=now()
WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID, reason)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	for _, id := range ids {
		s.settleExperimentForIntentState(id, "stopped")
	}
	return n, nil
}

// ReopenIntent flips ONE not-successfully-finished intent (blocked/exhausted/stopped)
// back to 'open' so a worker re-claims it (graph writes it already produced stay).
// The worker resumes from its prior LLM transcript instead of restarting from scratch.
// done/open/running are left untouched. Returns whether a row changed. Used by "re-run".
func (s *ExplorationStore) ReopenIntent(id int64) (bool, error) {
	n, err := s.reopenIntentsWhere(context.Background(), `id=$2 AND state IN ('blocked','exhausted','stopped')`, id)
	return n > 0, err
}

// ReopenBlockedIntents flips EVERY 'blocked' intent in this exploration back to 'open'
// (batch rerun after e.g. an LLM/network outage that blocked many at once). Returns the
// number reopened. Workers resume from their transcripts; kept graph writes remain.
func (s *ExplorationStore) ReopenBlockedIntents() (int64, error) {
	return s.reopenIntentsWhere(context.Background(), `state='blocked'`)
}

// SetIntentState updates an intent node's state unconditionally. Retained
// for callers that legitimately hold no lease (operator control paths).
// Worker completions must use CompareAndSetIntentStateOwned so a stale
// worker cannot clobber an intent that was reclaimed and re-claimed (DB-3).
func (s *ExplorationStore) SetIntentState(id int64, state string) error {
	// terminal states stamp completed_at; reopening (back to open/running) clears it.
	terminal := state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
	_, err := s.db.Exec(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $4 THEN now() ELSE NULL END
WHERE id=$2 AND exploration_id=$3 AND kind='intent'`, state, id, s.expID, terminal)
	if err == nil && terminal {
		s.settleExperimentForIntentState(id, state)
	}
	return err
}

// stateCASChanged reports whether a CAS update changed exactly one row.
func stateCASChanged(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CompareAndSetIntentStateOwned transitions one intent only when its current
// state still matches expected AND its lease owner is still owner. This is
// the completion boundary for a claiming worker: once the lease is reclaimed
// and the intent re-claimed by another owner, the stale worker's settlement
// matches no row and changes nothing (DB-3). An empty owner is refused
// instead of matching unclaimed rows.
func (s *ExplorationStore) CompareAndSetIntentStateOwned(id int64, owner, expected, state string) (bool, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return false, fmt.Errorf("intent owner is required for an owned transition")
	}
	terminal := state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
	return stateCASChanged(s.db.Exec(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $6 THEN now() ELSE NULL END, unclaim_token=NULL
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4 AND owner=$5`, state, id, s.expID, expected, owner, terminal))
}

// CompareAndSetIntentStateClaimed is CompareAndSetIntentStateOwned fenced by
// the per-claim unclaim token instead of the owner name. The owner-name CAS
// cannot fence out a same-named worker loop after a reclaim (the re-claim
// rotates the token, not the name); the token can. A settled transition
// releases the claim (unclaim_token=NULL), so a replayed settle matches no
// row. An empty token never matches: current tokens are 32 hex chars, and
// NULL (unclaimed/settled) never equals ”.
func (s *ExplorationStore) CompareAndSetIntentStateClaimed(id int64, token, expected, state string) (bool, error) {
	terminal := state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
	return stateCASChanged(s.db.Exec(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $6 THEN now() ELSE NULL END, unclaim_token=NULL
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4 AND unclaim_token=$5`, state, id, s.expID, expected, token, terminal))
}

// SettleIntentClaim is the fenced write of a worker's intent result: it moves
// the running intent to state and releases the claim, but only while token is
// still the intent's current unclaim token. A worker whose claim was taken
// over gets ErrIntentClaimLost and nothing is written. ErrIntentStateConflict
// means the claim is still the caller's but the intent left 'running'
// concurrently. (ARTEX db/exploration.go SettleIntentClaim; Obsidra keeps its
// expected-state CAS as the state half of the fence.)
func (s *ExplorationStore) SettleIntentClaim(id int64, token, state string) error {
	changed, err := s.CompareAndSetIntentStateClaimed(id, token, "running", state)
	if err != nil {
		return err
	}
	if changed {
		switch state {
		case "done", "blocked", "exhausted", "stopped":
			s.settleExperimentForIntentState(id, state)
		}
		return nil
	}
	return s.settleIntentClaimResult(id, token)
}

// SettleIntentClaimBlocked is the fenced counterpart of SetIntentBlockedReason:
// it settles the running intent as blocked with reason under the same token
// check as SettleIntentClaim.
func (s *ExplorationStore) SettleIntentClaimBlocked(id int64, token, reason string) error {
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='blocked', blocked_reason=NULLIF($1,''), completed_at=now(), unclaim_token=NULL
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='running' AND unclaim_token=$4`, reason, id, s.expID, token)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		s.settleExperimentForIntentState(id, "blocked")
		return nil
	}
	return s.settleIntentClaimResult(id, token)
}

// settleIntentClaimResult turns a fenced settle that matched no row into the
// explicit rejection: claim lost unless the token is still the current one.
func (s *ExplorationStore) settleIntentClaimResult(id int64, token string) error {
	var current sql.NullString
	err := s.db.QueryRow(`SELECT unclaim_token FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, id, s.expID).Scan(&current)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if current.Valid && current.String == token {
		return fmt.Errorf("%w: intent %d is no longer in the running state", ErrIntentStateConflict, id)
	}
	return fmt.Errorf("%w: result write for intent %d rejected", ErrIntentClaimLost, id)
}

// CompareAndSetNodeStateOwned is the owner+state CAS for SetNodeState
// completions on leased nodes, mirroring SetNodeState's update (including
// content_version, without intent completed_at stamping; intent completions
// should use CompareAndSetIntentStateOwned). Nodes without an owner (goals,
// facts) never match a non-empty owner, so this fences intent nodes; goal
// transitions keep using SetNodeState or a state-only CAS.
func (s *ExplorationStore) CompareAndSetNodeStateOwned(id int64, owner, expected, state string) (bool, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return false, fmt.Errorf("node owner is required for an owned transition")
	}
	return stateCASChanged(s.db.Exec(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1
WHERE id=$2 AND exploration_id=$3 AND state=$4 AND owner=$5`, state, id, s.expID, expected, owner))
}

// CompareAndSetIntentState transitions one local intent only when its current
// state still matches expected. It is the state boundary used by pause/resume and
// worker settlement, so a stale API read cannot overwrite a concurrent finish.
func (s *ExplorationStore) CompareAndSetIntentState(id int64, expected, state string) (bool, error) {
	terminal := state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state=$1, blocked_reason=NULL, content_version=content_version+1, completed_at = CASE WHEN $5 THEN now() ELSE NULL END
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4`, state, id, s.expID, expected, terminal)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	changed := err == nil && n == 1
	if changed && terminal {
		s.settleExperimentForIntentState(id, state)
	}
	return changed, err
}

// IntentCleanup summarizes the blackboard records removed when a user cancels
// one worker intent. Global assets and traffic are deliberately not part of this
// operation; exploration anchors disappear only because their owning nodes do.
type IntentCleanup struct {
	Intents    int64 `json:"intents"`
	Facts      int64 `json:"facts"`
	Findings   int64 `json:"findings"`
	Activities int64 `json:"activities"`
}

// SoftDeleteIntent soft-deletes a pending/running/paused intent: sets state='deleted' and records the
// reason the user entered in delete_reason, keeping the intent node and all its output/lineage (no
// separate fact is hung on the graph as the old implementation did). Returns the intent's summary
// from before the deletion for the planner to announce. Side conversations are cleaned up along with
// the deleted state. The caller must first stop any running worker so its later writes do not land.
func (s *ExplorationStore) SoftDeleteIntent(id int64, reason string) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	var state string
	var rawPayload []byte
	if err := tx.QueryRow(`SELECT state, payload FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(&state, &rawPayload); err != nil {
		if err == sql.ErrNoRows {
			return "", fmt.Errorf("intent not found")
		}
		return "", err
	}
	if state != "running" && state != "paused" && state != "open" {
		return "", fmt.Errorf("%w: intent state %s cannot be deleted", ErrIntentStateConflict, state)
	}
	if _, err := tx.Exec(`UPDATE exploration_nodes
		SET state='deleted', delete_reason=$3, blocked_reason=NULL,
		    content_version=content_version+1, completed_at=now()
		WHERE id=$1 AND exploration_id=$2`, id, s.expID, reason); err != nil {
		return "", err
	}
	// The main intent's audit trail is kept, but side-question conversations are cleaned up atomically
	// with the deleted state (the deferred snapshot would reject it).
	if _, err := tx.Exec(`DELETE FROM side_question_sessions WHERE intent_id=$1`, id); err != nil {
		return "", err
	}
	var summary string
	var p map[string]any
	if json.Unmarshal(rawPayload, &p) == nil {
		if sm, ok := p["summary"].(string); ok {
			summary = sm
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	s.settleExperimentForIntentState(id, "deleted")
	return summary, nil
}

// CancelIntent physically deletes one intent plus every exclusive descendant that only it supports —
// nodes reachable downward from the intent via yields/derived_from whose parents (the sources of every
// edge pointing at them) all fall inside the deletion set. Goals and origin facts are never deleted;
// shared nodes still referenced by intents/digests outside the deletion set are kept too, so other
// branches do not break and no links dangle. Each deleted intent first gets a token rollup (keeping
// the irreversible metering) and has its activity and side conversations cleaned up; a deleted
// finding has its findings row removed first (node_id FK is ON DELETE SET NULL, or an orphan remains).
// Edges are cleaned up by CASCADE with the nodes, and the whole cleanup stays in one transaction. The
// caller must first stop any running worker to prevent later writes.
func (s *ExplorationStore) CancelIntent(id int64) (IntentCleanup, error) {
	var out IntentCleanup
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	// Lock the intent row to confirm it exists (idempotent: already deleted means not found). The state
	// is not checked — a real delete holds for any state, and a running worker is stopped by the caller.
	if err := tx.QueryRow(`SELECT 1 FROM exploration_nodes
		WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`, id, s.expID).Scan(new(int)); err != nil {
		if err == sql.ErrNoRows {
			return out, fmt.Errorf("intent not found")
		}
		return out, err
	}

	// Exclusive cascade, computed in SQL by frontier expansion (DB-16).
	// The old implementation loaded EVERY node and edge of the exploration
	// into memory and iterated to a fixed point in Go — O(N·E) per cancel on
	// large graphs, inside the delete transaction. Now each round asks the
	// database for the next frontier only: downward neighbours (yields /
	// derived_from) of the current frontier that are not protected (goal /
	// origin fact) and whose EVERY parent edge (any rel — a digest-covered
	// member thus has a digest parent and is kept) already lies in the
	// deletion set. A candidate whose parent is itself a candidate this
	// round is deferred and picked up by the next round, which is exactly
	// the old fixed point, one depth level per query.
	delSet := map[int64]bool{id: true}
	delArr := []int64{id}
	frontier := []int64{id}
	for len(frontier) > 0 {
		rows, err := tx.Query(`
SELECT DISTINCT e.dst_id
FROM exploration_edges e
JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = $1
WHERE e.exploration_id = $1
  AND e.rel IN ($4, $5)
  AND e.src_id = ANY($2::bigint[])
  AND NOT (e.dst_id = ANY($3::bigint[]))
  AND NOT (n.kind = $6 OR (n.kind = $7 AND n.state = $8))
  AND NOT EXISTS (
    SELECT 1 FROM exploration_edges p
    WHERE p.exploration_id = $1 AND p.dst_id = e.dst_id
      AND NOT (p.src_id = ANY($3::bigint[]))
  )`, s.expID, frontier, delArr, RelYields, RelDerivedFrom, KindGoal, KindFact, StateOrigin)
		if err != nil {
			return out, err
		}
		var next []int64
		for rows.Next() {
			var nid int64
			if err := rows.Scan(&nid); err != nil {
				rows.Close()
				return out, err
			}
			next = append(next, nid)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return out, err
		}
		rows.Close()
		if len(next) == 0 {
			break
		}
		for _, nid := range next {
			if !delSet[nid] {
				delSet[nid] = true
				delArr = append(delArr, nid)
			}
		}
		frontier = next
	}

	// Bucket by type (only the deletion set's kinds are loaded now).
	kind := map[int64]string{}
	krows, err := tx.Query(`SELECT id, kind FROM exploration_nodes WHERE exploration_id=$1 AND id = ANY($2::bigint[])`, s.expID, delArr)
	if err != nil {
		return out, err
	}
	for krows.Next() {
		var nid int64
		var k string
		if err := krows.Scan(&nid, &k); err != nil {
			krows.Close()
			return out, err
		}
		kind[nid] = k
	}
	krows.Close()
	if err := krows.Err(); err != nil {
		return out, err
	}
	var ids, intentIDs, findingIDs []int64
	for _, nid := range delArr {
		ids = append(ids, nid)
		switch kind[nid] {
		case KindIntent:
			intentIDs = append(intentIDs, nid)
			out.Intents++
		case KindFact:
			out.Facts++
		case KindFinding:
			findingIDs = append(findingIDs, nid)
			out.Findings++
		}
	}

	// For each deleted intent: clear activity after a token rollup (keeping the irreversible metering).
	// The rollup rows have node_id NULL and are not hit by the node_id deletion below.
	for _, iid := range intentIDs {
		tokenBuckets, err := intentTokenRollup(tx, s.expID, iid)
		if err != nil {
			return out, err
		}
		res, err := tx.Exec(`DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, s.expID, iid)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			out.Activities += n
		}
		for _, bucket := range tokenBuckets {
			metadata, _ := json.Marshal(map[string]any{
				"cancelled_intent_id": iid,
				"token_day":           bucket.Day.Format(time.DateOnly),
				"token_rollup":        true,
			})
			if _, err := tx.Exec(`INSERT INTO activity(
				exploration_id, worker, kind, summary, metadata,
				input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
				VALUES ($1,'token-ledger','result',$2,$3,$4,$5,$6,$7,$8)`,
				s.expID, fmt.Sprintf("Token metering for cancelled intent #%d", iid), metadata,
				bucket.Usage.InputTokens, bucket.Usage.OutputTokens,
				bucket.Usage.CacheReadTokens, bucket.Usage.CacheWriteTokens, bucket.Day); err != nil {
				return out, err
			}
		}
		if _, err := tx.Exec(`DELETE FROM side_question_sessions WHERE intent_id=$1`, iid); err != nil {
			return out, err
		}
	}

	// Delete the findings table rows before the finding nodes (otherwise orphans with node_id=NULL remain).
	// Withdraw their lesson evidence first so cancelled findings do not keep propping up lessons.
	for _, fid := range findingIDs {
		if err := retractDeletedFindingEvidenceQ(context.Background(), tx, fid); err != nil {
			return out, err
		}
		if _, err := tx.Exec(`DELETE FROM findings WHERE node_id=$1`, fid); err != nil {
			return out, err
		}
	}

	// F1: release every removed intent's budget reservations inside this tx before
	// DELETE (intent_id FK would otherwise SET NULL and orphan them; a separate
	// connection would deadlock on the FK row locks held by this tx).
	if len(delArr) > 0 {
		if _, rerr := tx.Exec(`UPDATE budget_reservations SET state='released', settled_at=now(), reason='intent canceled'
WHERE intent_id = ANY($1::bigint[]) AND state='reserved'`, delArr); rerr != nil {
			return out, rerr
		}
	}

	// Delete the nodes (edges are cleaned up by CASCADE). Delete one by one and verify the row count
	// against concurrent changes.
	var removed int64
	for _, nid := range ids {
		res, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, nid, s.expID)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			removed += n
		}
	}
	if removed != int64(len(ids)) {
		return out, fmt.Errorf("intent cleanup changed concurrently")
	}
	return out, tx.Commit()
}

type tokenUsageBucket struct {
	Day   time.Time
	Usage TokenUsage
}

// intentTokenRollup returns exactly-once usage grouped by its original UTC day.
// Each result terminates one run. A result carrying usage is authoritative; an
// older error/cancel result without usage falls back to the latest cumulative
// usage frame since the previous result. A trailing frame represents a run that
// was interrupted before its terminal result could be persisted.
func intentTokenRollup(tx *sql.Tx, explorationID, intentID int64) ([]tokenUsageBucket, error) {
	rows, err := tx.Query(`SELECT kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
		FROM activity
		WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('usage','result')
		ORDER BY id`, explorationID, intentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byDay := make(map[time.Time]TokenUsage)
	add := func(at time.Time, usage TokenUsage) {
		if usage.InputTokens == 0 && usage.OutputTokens == 0 &&
			usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
			return
		}
		utc := at.UTC()
		day := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
		total := byDay[day]
		total.add(usage)
		byDay[day] = total
	}

	var pending TokenUsage
	var pendingAt time.Time
	hasPending := false
	for rows.Next() {
		var kind string
		var input, output, read, write sql.NullInt64
		var createdAt time.Time
		if err := rows.Scan(&kind, &input, &output, &read, &write, &createdAt); err != nil {
			return nil, err
		}
		current := TokenUsage{
			InputTokens:      int(input.Int64),
			OutputTokens:     int(output.Int64),
			CacheReadTokens:  int(read.Int64),
			CacheWriteTokens: int(write.Int64),
		}
		hasCurrent := input.Valid || output.Valid || read.Valid || write.Valid
		if kind == "usage" {
			if hasCurrent {
				pending, pendingAt, hasPending = current, createdAt, true
			}
			continue
		}

		if hasCurrent {
			// Preserve a partially populated legacy terminal row by filling only its
			// missing dimensions from the latest cumulative usage frame.
			if hasPending {
				if !input.Valid {
					current.InputTokens = pending.InputTokens
				}
				if !output.Valid {
					current.OutputTokens = pending.OutputTokens
				}
				if !read.Valid {
					current.CacheReadTokens = pending.CacheReadTokens
				}
				if !write.Valid {
					current.CacheWriteTokens = pending.CacheWriteTokens
				}
			}
			add(createdAt, current)
		} else if hasPending {
			add(createdAt, pending)
		}
		pending, pendingAt, hasPending = TokenUsage{}, time.Time{}, false
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if hasPending {
		add(pendingAt, pending)
	}

	buckets := make([]tokenUsageBucket, 0, len(byDay))
	for day, usage := range byDay {
		buckets = append(buckets, tokenUsageBucket{Day: day, Usage: usage})
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Day.Before(buckets[j].Day) })
	return buckets, nil
}

func (u *TokenUsage) add(other TokenUsage) {
	u.InputTokens += other.InputTokens
	u.OutputTokens += other.OutputTokens
	u.CacheReadTokens += other.CacheReadTokens
	u.CacheWriteTokens += other.CacheWriteTokens
}

const nodeCols = `id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(owner,''), COALESCE(blocked_reason,''), COALESCE(delete_reason,''), created_at, claimed_at`

func scanNode(sc interface{ Scan(...any) error }) (*Node, error) {
	var n Node
	var payload []byte
	var claimed sql.NullTime
	if err := sc.Scan(&n.ID, &n.Kind, &payload, &n.Priority, &n.State, &n.Origin, &n.Owner, &n.BlockedReason, &n.DeleteReason, &n.CreatedAt, &claimed); err != nil {
		return nil, err
	}
	if claimed.Valid {
		t := claimed.Time
		n.ClaimedAt = &t
	}
	n.Payload = json.RawMessage(payload)
	return &n, nil
}

func scanNodes(rows *sql.Rows) ([]*Node, error) {
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListByKind lists nodes of a kind (newest first).
func (s *ExplorationStore) ListByKind(kind string, limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 500
	}
	// Hints are transient strategic notes: expired ones are marked consumed by
	// the hint GC and must never reach planner/worker prompts again.
	query := `SELECT ` + nodeCols + ` FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2`
	if kind == KindHint {
		query += ` AND state='active' AND (expires_at IS NULL OR expires_at > now())`
	}
	query += ` ORDER BY id DESC LIMIT $3`
	rows, err := s.db.Query(query, s.expID, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// ListByKindPage returns one newest-first page of nodes of a kind for reverse
// pagination: up to `limit` nodes with id < `before` (before<=0 = the newest page).
// hasMore reports whether still-older nodes exist, so a client (e.g. the worker
// session list) can page past the old fixed cap instead of losing older intents.
func (s *ExplorationStore) ListByKindPage(kind string, before int64, limit int) ([]*Node, bool, error) {
	if limit <= 0 {
		limit = 300
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)
ORDER BY id DESC LIMIT $4`, s.expID, kind, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil {
		return nil, false, err
	}
	hasMore := len(nodes) > limit
	if hasMore {
		nodes = nodes[:limit]
	}
	return nodes, hasMore, nil
}

// listByKindPageFiltered is ListByKindPage with an optional summary keyword
// filter (payload->>'summary' ILIKE %q%). Fetches one extra row so the caller can
// probe hasMore. Empty q = no filter. Newest-first by id.
func (s *ExplorationStore) listByKindPageFiltered(kind string, before int64, limit int, q string) ([]*Node, error) {
	where := `exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3)`
	args := []any{s.expID, kind, before}
	if q != "" {
		args = append(args, "%"+q+"%")
		where += fmt.Sprintf(` AND payload->>'summary' ILIKE $%d`, len(args))
	}
	args = append(args, limit+1)
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE `+where+` ORDER BY id DESC LIMIT $`+fmt.Sprintf("%d", len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// countByKindFiltered counts nodes of a kind under the same summary filter, for a
// page's total. Empty q = count all of that kind.
func (s *ExplorationStore) countByKindFiltered(kind, q string) (int, error) {
	where := `exploration_id=$1 AND kind=$2`
	args := []any{s.expID, kind}
	if q != "" {
		args = append(args, "%"+q+"%")
		where += fmt.Sprintf(` AND payload->>'summary' ILIKE $%d`, len(args))
	}
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE `+where, args...).Scan(&n)
	return n, err
}

// CountByKind returns the total number of nodes of one kind in this exploration
// (not capped by a listing window). Graph overview totals must not be inferred
// from len(ListByKind(...)) once a graph exceeds the list limit.
func (s *ExplorationStore) CountByKind(kind string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2`, s.expID, kind).Scan(&n)
	return n, err
}

// CountFinishedIntents counts this exploration's intents in a terminal explored
// state (done/blocked/exhausted) — graph_overview's done_intents_total, so the planner
// knows recent_done_intents (capped at a recent window) is a truncated view and
// stays cautious about "already tried" dedup. Excludes 'stopped' (killed/deleted),
// matching exactly what recent_done_intents surfaces.
func (s *ExplorationStore) CountFinishedIntents() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','blocked','exhausted')`, s.expID).Scan(&n)
	return n, err
}

// CountOpenIntents counts this exploration's open intents — graph_overview's
// frontier_open, so the planner knows open_intents (capped at the top-N by
// priority) is a truncated view and there may be more claimable work.
func (s *ExplorationStore) CountOpenIntents() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID).Scan(&n)
	return n, err
}

// CountRunningIntents counts intents currently leased/running in this exploration so
// completion gates never terminate a task while sibling workers are still executing.
func (s *ExplorationStore) CountRunningIntents() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='running'`, s.expID).Scan(&n)
	return n, err
}

// GetNode returns one node of this exploration by id (nil, nil if not found).
func (s *ExplorationStore) GetNode(id int64) (*Node, error) {
	n, err := scanNode(s.db.QueryRow(`SELECT `+nodeCols+` FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, id, s.expID))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return n, err
}

// Nodes lists all nodes (for graph viz).
func (s *ExplorationStore) Nodes(limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 2000
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// NodeFilter narrows a NodesPage query. Empty fields include every value.
type NodeFilter struct {
	Kinds  []string // exploration_nodes.kind
	States []string // exploration_nodes.state
	Query  string   // case-insensitive substring over payload text / origin
	Asc    bool     // true = oldest first (replay); default newest first (broadcast)
}

// NodesPage returns one 1-based page of this exploration's nodes plus the total
// matching count. The broadcast board reads the graph as a time series, so it pages in SQL
// rather than pulling the whole graph like Nodes does. Ordering is by id, which
// is BIGSERIAL and therefore creation order — stable when several nodes share a
// created_at second.
func (s *ExplorationStore) NodesPage(f NodeFilter, page, size int) ([]*Node, int, error) {
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 20
	}
	if size > 200 {
		size = 200
	}
	offset := (page - 1) * size

	conds := []string{"exploration_id=$1"}
	args := []any{s.expID}
	addIn := func(column string, values []string) {
		if len(values) == 0 {
			return
		}
		marks := make([]string, 0, len(values))
		for _, v := range values {
			args = append(args, v)
			marks = append(marks, "$"+fmt.Sprint(len(args)))
		}
		conds = append(conds, column+" IN ("+strings.Join(marks, ",")+")")
	}
	addIn("kind", f.Kinds)
	addIn("state", f.States)
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, "%"+q+"%")
		mark := "$" + fmt.Sprint(len(args))
		ors := []string{"payload::text ILIKE " + mark, "COALESCE(origin,'') ILIKE " + mark}
		// Pure digits (or the UI form with a # prefix, e.g. "#41") are matched exactly as a node id, so a
		// node can be located directly.
		if idStr := strings.TrimPrefix(q, "#"); idStr != "" {
			if id, err := strconv.ParseInt(idStr, 10, 64); err == nil {
				args = append(args, id)
				ors = append(ors, "id = $"+fmt.Sprint(len(args)))
			}
		}
		conds = append(conds, "("+strings.Join(ors, " OR ")+")")
	}
	where := " WHERE " + strings.Join(conds, " AND ")

	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM exploration_nodes`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := "DESC"
	if f.Asc {
		order = "ASC"
	}
	args = append(args, size, offset)
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes`+where+
		` ORDER BY id `+order+
		` LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	nodes, err := scanNodes(rows)
	if err != nil {
		return nil, 0, err
	}
	return nodes, total, nil
}

// NodesByIDs loads the given nodes of this exploration in id order. Used to
// resolve the neighbours of a broadcast board page without fetching the whole graph.
func (s *ExplorationStore) NodesByIDs(ids []int64) ([]*Node, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(ids)+1)
	args = append(args, s.expID)
	marks := make([]string, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
		marks = append(marks, "$"+fmt.Sprint(len(args)))
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND id IN (`+strings.Join(marks, ",")+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// EdgesTouching returns every edge with one end among ids — the broadcast board uses it to
// spell out where a node came from and what it produced.
func (s *ExplorationStore) EdgesTouching(ids []int64) ([]Edge, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(ids)+1)
	args = append(args, s.expID)
	marks := make([]string, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
		marks = append(marks, "$"+fmt.Sprint(len(args)))
	}
	list := strings.Join(marks, ",")
	rows, err := s.db.Query(`SELECT src_id, rel, dst_id FROM exploration_edges
WHERE exploration_id=$1 AND (src_id IN (`+list+`) OR dst_id IN (`+list+`))`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		var e Edge
		if err := rows.Scan(&e.From, &e.Rel, &e.To); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Edge is one row from exploration_edges.
type Edge struct {
	From int64
	Rel  string
	To   int64
}

// edgesPageQuery is the AG-10 cursor page: edges strictly after the
// src_id cursor, in (src_id, rel, dst_id) order, capped at limit.
const edgesPageQuery = `SELECT src_id, rel, dst_id FROM exploration_edges
WHERE exploration_id=$1 AND src_id > $2
ORDER BY src_id, rel, dst_id LIMIT $3`

// edgeAfterCursor mirrors the edgesPageQuery predicate in Go: an edge is on
// a later page iff its src_id is strictly greater than the cursor. It is
// applied defensively while scanning (the SQL already filters), and pins
// the cursor semantics for tests/callers reasoning about page boundaries.
func edgeAfterCursor(e Edge, afterSrcID int64) bool {
	return e.From > afterSrcID
}

// EdgesPage returns one cursor page of exploration edges (AG-10), ordered
// by (src_id, rel, dst_id). afterSrcID is an exclusive src_id cursor: only
// edges with src_id > afterSrcID are returned, so pass 0 for the first page
// and then the last returned edge's From as the next cursor. limit <= 0
// means the same 5000 default as Edges. The cursor is src-granular —
// exploration_edges has no row id to key a finer cursor on — so a page must
// not end in the middle of one src_id group or the remainder of that
// group's edges is skipped; pick a limit above the largest per-src edge
// count. Edges (above) is unchanged for compat.
func (s *ExplorationStore) EdgesPage(afterSrcID int64, limit int) ([]Edge, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := s.db.Query(edgesPageQuery, s.expID, afterSrcID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		var e Edge
		if err := rows.Scan(&e.From, &e.Rel, &e.To); err != nil {
			return nil, err
		}
		if !edgeAfterCursor(e, afterSrcID) {
			continue
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EdgeCursor is the AG-10 tuple cursor for EdgesPageAfter: the full
// (src_id, rel, dst_id) key of the last edge of the previous page. The
// zero cursor EdgeCursor{} means "from the start" (first page): real
// edge src_ids are >= 1 (they reference exploration_nodes ids), so
// comparing tuples against the zero tuple admits every edge — no
// special-casing of the zero cursor is needed.
type EdgeCursor struct {
	SrcID int64
	Rel   string
	DstID int64
}

// edgesPageAfterQuery is the AG-10 tuple-cursor page: edges strictly
// after the (src_id, rel, dst_id) cursor tuple, in tuple order, capped
// at limit. The exploration_edges PK (exploration_id, src_id, rel,
// dst_id) supports it directly: with exploration_id pinned by equality
// the remaining PK columns give both the row-comparison filter and the
// ORDER BY in index order.
const edgesPageAfterQuery = `SELECT src_id, rel, dst_id FROM exploration_edges
WHERE exploration_id=$1 AND (src_id, rel, dst_id) > ($2, $3, $4)
ORDER BY src_id, rel, dst_id LIMIT $5`

// edgeAfterTupleCursor mirrors the edgesPageAfterQuery predicate in Go
// (lexicographic tuple comparison), applied defensively while scanning
// — the SQL already filters — and pins the cursor semantics for
// tests/callers reasoning about page boundaries.
func edgeAfterTupleCursor(e Edge, c EdgeCursor) bool {
	if e.From != c.SrcID {
		return e.From > c.SrcID
	}
	if e.Rel != c.Rel {
		return e.Rel > c.Rel
	}
	return e.To > c.DstID
}

// nextEdgeCursor is the cursor to continue from after page: the last
// edge's tuple, or the input cursor unchanged when the page is empty
// (past the end), so a caller loop terminates on an empty page with its
// cursor intact.
func nextEdgeCursor(after EdgeCursor, page []Edge) EdgeCursor {
	if len(page) == 0 {
		return after
	}
	last := page[len(page)-1]
	return EdgeCursor{SrcID: last.From, Rel: last.Rel, DstID: last.To}
}

// EdgesPageAfter returns one tuple-cursor page of exploration edges
// (AG-10), ordered by (src_id, rel, dst_id), plus the cursor for the
// next page. unlike EdgesPage's src-granular cursor, a page may end in
// the middle of one src_id group: the next page resumes exactly after
// the last returned edge's tuple, so no edge is skipped or repeated at
// any limit. Pass EdgeCursor{} for the first page; then pass the
// returned cursor until a page comes back empty (its cursor is then
// the input cursor, unchanged). limit <= 0 means the same 5000 default
// as Edges. EdgesPage and Edges are unchanged for compat.
func (s *ExplorationStore) EdgesPageAfter(after EdgeCursor, limit int) ([]Edge, EdgeCursor, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := s.db.Query(edgesPageAfterQuery, s.expID, after.SrcID, after.Rel, after.DstID, limit)
	if err != nil {
		return nil, after, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		var e Edge
		if err := rows.Scan(&e.From, &e.Rel, &e.To); err != nil {
			return nil, after, err
		}
		if !edgeAfterTupleCursor(e, after) {
			continue
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, after, err
	}
	return out, nextEdgeCursor(after, out), nil
}

// Edges lists exploration edges (for graph viz).
func (s *ExplorationStore) Edges(limit int) ([]Edge, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := s.db.Query(`SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1 LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		var e Edge
		if err := rows.Scan(&e.From, &e.Rel, &e.To); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// FactsYielded returns the ids of fact nodes an intent produced (intent --yields-->
// fact), oldest first. Used to spell out the round's incremental facts to the planner
// alongside the finished worker's output. Best-effort: returns nil for an intent with
// no facts (or a missing one).
func (s *ExplorationStore) FactsYielded(intentID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT n.id
		FROM exploration_edges e
		JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
		WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel=$3 AND n.kind=$4
		ORDER BY n.id`, s.expID, intentID, RelYields, KindFact)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// FindingLineage returns the sub-DAG that leads FROM the exploration root TO the
// given node: the node itself plus all its ancestors (nodes reverse-reachable by
// following edges backward), and every edge whose both endpoints are in that set.
// Used to render "how this finding was reached" — origin -> ... -> finding. Returns
// empty (not error) for a nonexistent node.
func (s *ExplorationStore) FindingLineage(nodeID int64) ([]*Node, []Edge, error) {
	// anc = the node + everything that can reach it via edges (walk src<-dst).
	nodeRows, err := s.db.Query(`
WITH RECURSIVE anc(id) AS (
    SELECT $2::bigint
  UNION
    SELECT e.src_id
    FROM exploration_edges e
    JOIN anc ON e.dst_id = anc.id
    WHERE e.exploration_id = $1
)
SELECT `+nodeCols+`
FROM exploration_nodes
WHERE exploration_id = $1 AND id IN (SELECT id FROM anc)
ORDER BY id`, s.expID, nodeID)
	if err != nil {
		return nil, nil, err
	}
	nodes, err := scanNodes(nodeRows)
	if err != nil {
		return nil, nil, err
	}
	if len(nodes) == 0 {
		return nil, nil, nil
	}
	// edges among the ancestor set only (the lineage's internal relations).
	edgeRows, err := s.db.Query(`
WITH RECURSIVE anc(id) AS (
    SELECT $2::bigint
  UNION
    SELECT e.src_id
    FROM exploration_edges e
    JOIN anc ON e.dst_id = anc.id
    WHERE e.exploration_id = $1
)
SELECT src_id, rel, dst_id
FROM exploration_edges
WHERE exploration_id = $1
  AND src_id IN (SELECT id FROM anc)
  AND dst_id IN (SELECT id FROM anc)`, s.expID, nodeID)
	if err != nil {
		return nil, nil, err
	}
	defer edgeRows.Close()
	var edges []Edge
	for edgeRows.Next() {
		var e Edge
		if err := edgeRows.Scan(&e.From, &e.Rel, &e.To); err != nil {
			return nil, nil, err
		}
		edges = append(edges, e)
	}
	return nodes, edges, edgeRows.Err()
}

// FindingIntents maps each finding id to the intent that produced it (the
// intent --yields--> finding edge; report_finding links it). Findings with no
// producing intent are absent. Precise (JOIN, no edge-scan limit).
func (s *ExplorationStore) FindingIntents() (map[int64]int64, error) {
	rows, err := s.db.Query(`SELECT e.dst_id, e.src_id
FROM exploration_edges e
JOIN exploration_nodes n ON n.id = e.dst_id AND n.exploration_id = e.exploration_id
WHERE e.exploration_id=$1 AND e.rel=$2 AND n.kind='finding'`, s.expID, RelYields)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var findingID, intentID int64
		if err := rows.Scan(&findingID, &intentID); err != nil {
			return nil, err
		}
		out[findingID] = intentID
	}
	return out, rows.Err()
}

// FindingIntentsTerminal is the inherited-history variant: it returns finding
// lineage only when the producing intent has reached an immutable terminal
// state. This keeps a source task's live worker topology private.
func (s *ExplorationStore) FindingIntentsTerminal() (map[int64]int64, error) {
	rows, err := s.db.Query(`SELECT e.dst_id, e.src_id
	FROM exploration_edges e
	JOIN exploration_nodes finding ON finding.id=e.dst_id AND finding.exploration_id=e.exploration_id
	JOIN exploration_nodes intent ON intent.id=e.src_id AND intent.exploration_id=e.exploration_id
	WHERE e.exploration_id=$1 AND e.rel=$2 AND finding.kind='finding'
	  AND intent.kind='intent' AND intent.state IN ('done','blocked','exhausted','stopped')`, s.expID, RelYields)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var findingID, intentID int64
		if err := rows.Scan(&findingID, &intentID); err != nil {
			return nil, err
		}
		out[findingID] = intentID
	}
	return out, rows.Err()
}

// Frontier returns open intents in claim order: operator directives (human
// follow-up intents) first, then dreamer blindspot gap-fillers, then the
// expected-value frontier (ev_score DESC, priority DESC, id ASC). Directives
// carry no EV estimate; ordering them by ev_score let their 0 score starve
// them behind every scored planner intent (observed live: 10 blindspots, 0
// yields), which is the opposite of what "what did I miss" work is for.
func (s *ExplorationStore) Frontier(limit int) ([]*Node, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='open'
ORDER BY CASE
           WHEN origin='human' THEN 0
           WHEN payload->>'dreamer_kind'='blindspot' THEN 1
           ELSE 2
         END, (ev_score + voi_score) DESC, ev_score DESC, priority DESC, id ASC LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// HasActiveIntent reports whether this exploration has any intent still in play
// (state open OR running). Used to decide whether to kick the FIRST planner round:
// a seeded task's intent may already have been claimed (open→running) by a worker
// before the check, so counting only 'open' (Frontier) races with worker claim and
// wrongly kicks a redundant first round. Counting open+running is race-proof.
func (s *ExplorationStore) HasActiveIntent() (bool, error) {
	var exists bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running'))`, s.expID).Scan(&exists)
	return exists, err
}

// HasOpenGoal reports whether this exploration still has any goal in state 'open'.
// false => every goal is met/abandoned (or the task has no goals) => the goalless (manual dispatch)
// branch is entered: the planner stops and whether the task ends is decided by whether the frontier
// drains. Both met and abandoned count as "settled".
func (s *ExplorationStore) HasOpenGoal() (bool, error) {
	var exists bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes
WHERE exploration_id=$1 AND kind='goal' AND state='open')`, s.expID).Scan(&exists)
	return exists, err
}

// ClaimIntent atomically moves an open intent to running and starts its lease. Returns
// true if claimed. Retained for callers that hold no token; the engine claims
// through ClaimIntentToken so its heartbeat and settlement stay fenced.
func (s *ExplorationStore) ClaimIntent(id int64, owner string) (bool, error) {
	token, err := s.ClaimIntentToken(id, owner)
	return token != "", err
}

// ClaimIntentToken is ClaimIntent returning the claim's unclaim token ("" when
// the intent was not claimable). Every claim gets a fresh random token and
// starts its lease (claimed_at/heartbeat_at) in the same statement; the
// claimer must present the token to HeartbeatIntentClaim and to the
// SettleIntentClaim* writes. Rotating the token on every claim is what fences
// the previous claimer out even when the new claimer reuses its name.
func (s *ExplorationStore) ClaimIntentToken(id int64, owner string) (string, error) {
	token, err := newUnclaimToken()
	if err != nil {
		return "", err
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='running', owner=$1, unclaim_token=$4, claimed_at=now(), heartbeat_at=now()
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='open'`, owner, id, s.expID, token)
	if err != nil {
		return "", err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return "", nil
	}
	return token, nil
}

// ClaimPausedIntentToken is the paused->running counterpart of
// ClaimIntentToken (the human-message path, which never goes through
// 'open'). It applies the same column updates as claimPausedIntentForChatSQL
// did and starts a claim with a fresh token under owner. Returns "" when the
// intent is no longer paused.
func (s *ExplorationStore) ClaimPausedIntentToken(id int64, owner string) (string, error) {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return "", fmt.Errorf("intent owner is required to claim a paused intent")
	}
	token, err := newUnclaimToken()
	if err != nil {
		return "", err
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='running', owner=$1, unclaim_token=$4, claimed_at=now(), heartbeat_at=now(), blocked_reason=NULL, content_version=content_version+1, completed_at=NULL
WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state='paused'`, owner, id, s.expID, token)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", nil
	}
	return token, nil
}

// HeartbeatIntent refreshes the lease of a running intent this owner holds. Returns false
// when the claim is no longer ours (reclaimed, finished or stolen): the caller must then
// stop rather than keep writing under a claim it does not hold. Retained for
// owner-named callers; the engine heartbeats by token (HeartbeatIntentClaim)
// so a same-named re-claim cannot be kept alive by a stale worker.
func (s *ExplorationStore) HeartbeatIntent(id int64, owner string) (bool, error) {
	res, err := s.db.Exec(`UPDATE exploration_nodes SET heartbeat_at=now()
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='running' AND owner=$3`,
		id, s.expID, owner)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// HeartbeatIntentClaim renews the lease of the claim identified by token. It
// touches the row only while token is the running intent's current unclaim
// token; otherwise it returns ErrIntentClaimLost and writes nothing.
func (s *ExplorationStore) HeartbeatIntentClaim(id int64, token string) error {
	res, err := s.db.Exec(`UPDATE exploration_nodes SET heartbeat_at=now()
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='running' AND unclaim_token=$3`, id, s.expID, token)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("%w: heartbeat for intent %d rejected", ErrIntentClaimLost, id)
	}
	return nil
}

// ReclaimStaleIntents returns running intents whose lease expired to the frontier and
// reports their ids. This is what makes a crashed run recoverable: the dead process stops
// heartbeating, and the work becomes claimable again instead of blocking the task forever.
// A lease of zero or less is refused rather than treated as "reclaim everything".
func (s *ExplorationStore) ReclaimStaleIntents(lease time.Duration) ([]int64, error) {
	if lease <= 0 {
		return nil, fmt.Errorf("reclaim lease must be positive, got %v", lease)
	}
	rows, err := s.db.Query(`
UPDATE exploration_nodes
SET state='open', owner=NULL, claimed_at=NULL, heartbeat_at=NULL, unclaim_token=NULL, updated_at=now()
WHERE exploration_id=$1 AND kind='intent' AND state='running'
  AND (heartbeat_at IS NULL OR heartbeat_at < now() - $2::interval)
RETURNING id`, s.expID, lease.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Stats returns node counts grouped by kind (for dashboard).
func (s *ExplorationStore) Stats() (map[string]int, error) {
	rows, err := s.db.Query(`SELECT kind, count(*) FROM exploration_nodes WHERE exploration_id=$1 GROUP BY kind`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var c int
		if err := rows.Scan(&k, &c); err != nil {
			return nil, err
		}
		out[k] = c
	}
	return out, rows.Err()
}

// --- activity (poll by global id cursor) ---

// AppendActivity records one worker step and returns its id.
func (s *ExplorationStore) AppendActivity(a Activity) (int64, error) {
	metadata := a.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	var id int64
	err := s.db.QueryRow(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14,$15)
RETURNING id`, s.expID, a.NodeID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError, utf8Clean(a.Summary), utf8Clean(a.Detail),
		metadata, a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens, a.MainSeg).Scan(&id)
	if err == nil && a.Kind == "tool_result" && a.IsError && strings.TrimSpace(a.ToolUseID) != "" {
		if _, err := s.db.Exec(`UPDATE activity SET is_error = true WHERE exploration_id = $1 AND kind = 'tool_use' AND tool_use_id = $2`,
			s.expID, utf8Clean(a.ToolUseID)); err != nil {
			logDiscarded(fmt.Sprintf("AppendActivity backfill is_error exploration_id=%d tool_use_id=%s", s.expID, a.ToolUseID), err)
		}
	}
	return id, err
}

// ExplorationDiag probes, at the moment of an activity FK violation (23503), why the
// parent row is unreachable. It reports whether the exploration row still exists, how
// many task rows reference it (a live task should keep exactly 1 — and RESTRICT on
// tasks.exploration_id means the exploration CANNOT be deleted while that row lives),
// and the current MAX(explorations.id). Together these tell apart the failure modes:
//   - expExists=false, taskRefs=0 → the whole row set is gone (DB reset / wrong DB).
//   - expExists=false, taskRefs=1 → impossible under RESTRICT; would mean a broken FK.
//   - expExists=true              → the write's expID is NOT this exploration (stale/
//     wrong id in the in-memory store); compare against Store.ID().
func (d *DB) ExplorationDiag(expID int64) (expExists bool, taskRefs int, maxExpID int64, err error) {
	err = d.QueryRow(`SELECT
		EXISTS(SELECT 1 FROM explorations WHERE id=$1),
		(SELECT COUNT(*) FROM tasks WHERE exploration_id=$1),
		COALESCE((SELECT MAX(id) FROM explorations),0)`, expID).Scan(&expExists, &taskRefs, &maxExpID)
	return
}

// TokenTotal sums token usage across ALL workers for this exploration (whole-task
// total). Same source as TokenStatsByWorker (kind='result' rows), just ungrouped.
func (s *ExplorationStore) TokenTotal() (TokenUsage, error) {
	var u TokenUsage
	err := s.db.QueryRow(`SELECT
		COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
	FROM activity WHERE exploration_id=$1 AND kind='result'`, s.expID).
		Scan(&u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens)
	return u, err
}

// TokenTotalsAll returns the whole-task token total for every exploration in one
// query (exploration_id → total), so the task list can show per-task consumption
// without a query per row.
func (d *DB) TokenTotalsAll() (map[int64]TokenUsage, error) {
	rows, err := d.Query(`SELECT exploration_id,
		COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
	FROM activity WHERE kind='result' GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TokenUsage{}
	for rows.Next() {
		var eid int64
		var u TokenUsage
		if err := rows.Scan(&eid, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens); err != nil {
			return nil, err
		}
		out[eid] = u
	}
	return out, rows.Err()
}

// LastActivityAll returns the unix time of the most recent activity per
// exploration (exploration_id → max created_at epoch), one query for all tasks.
// Persisted (unlike Engine.LastActivity's in-memory map), so it survives restarts
// and gives finished tasks a stable "ran until" time for computing run duration.
func (d *DB) LastActivityAll() (map[int64]int64, error) {
	rows, err := d.Query(`SELECT exploration_id, EXTRACT(EPOCH FROM MAX(created_at))::bigint FROM activity GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var eid, ts int64
		if err := rows.Scan(&eid, &ts); err != nil {
			return nil, err
		}
		out[eid] = ts
	}
	return out, rows.Err()
}

// GoalCounts is the goal summary for one exploration.
type GoalCounts struct{ Total, Met int }

// FindingSeverityCounts breaks a task's findings down by severity for the task
// list (records outside the severity whitelist, or empty, count in no bucket).
// Only status='confirmed' rows count: the badge is verified evidence, not a
// tally of every registered claim. Untriaged (pending, in_progress) or
// dismissed (false_positive, duplicate, quarantined, ...) findings stay out;
// see DeliverableFindingStatus for the deliverable allowlist used elsewhere.
type FindingSeverityCounts struct{ Critical, High, Medium, Low int }

// TaskListMetrics contains the aggregates rendered in task lists.
type TaskListMetrics struct {
	Tokens         TokenUsage
	LastActivity   int64
	Goals          GoalCounts
	RunningIntents int                   // kind='intent' rows with state='running', i.e. workers currently running
	Findings       FindingSeverityCounts // finding count for this task in the findings table (bucketed by severity)
}

// TaskListMetricsAll returns list aggregates for every live task in one query.
// The lateral lookups use the per-exploration indexes instead of grouping the
// complete activity history on every poll.
func (d *DB) TaskListMetricsAll() (map[int64]TaskListMetrics, error) {
	rows, err := d.Query(`
		SELECT task.exploration_id,
		       COALESCE(token_metrics.input_tokens,0),
		       COALESCE(token_metrics.output_tokens,0),
		       COALESCE(token_metrics.cache_read_tokens,0),
		       COALESCE(token_metrics.cache_write_tokens,0),
		       COALESCE(latest_activity.created_at,0),
		       COALESCE(goal_metrics.total,0),
		       COALESCE(goal_metrics.met,0),
		       COALESCE(intent_metrics.running,0),
		       COALESCE(finding_metrics.critical,0),
		       COALESCE(finding_metrics.high,0),
		       COALESCE(finding_metrics.medium,0),
		       COALESCE(finding_metrics.low,0)
		FROM tasks task
		LEFT JOIN LATERAL (
			SELECT SUM(input_tokens) AS input_tokens,
			       SUM(output_tokens) AS output_tokens,
			       SUM(cache_read_tokens) AS cache_read_tokens,
			       SUM(cache_write_tokens) AS cache_write_tokens
			FROM activity
			WHERE exploration_id=task.exploration_id AND kind='result'
		) token_metrics ON true
		LEFT JOIN LATERAL (
			SELECT EXTRACT(EPOCH FROM created_at)::bigint AS created_at
			FROM activity
			WHERE exploration_id=task.exploration_id
			ORDER BY created_at DESC
			LIMIT 1
		) latest_activity ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS total,
			       COUNT(*) FILTER (WHERE state='met') AS met
			FROM exploration_nodes
			WHERE exploration_id=task.exploration_id AND kind='goal'
		) goal_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS running
			FROM exploration_nodes
			WHERE exploration_id=task.exploration_id AND kind='intent' AND state='running'
		) intent_metrics ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) FILTER (WHERE severity='critical') AS critical,
			       COUNT(*) FILTER (WHERE severity='high')     AS high,
			       COUNT(*) FILTER (WHERE severity='medium')   AS medium,
			       COUNT(*) FILTER (WHERE severity='low')      AS low
			FROM findings
			WHERE task_id=task.id AND status='confirmed'
		) finding_metrics ON true
		WHERE task.deleted_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TaskListMetrics{}
	for rows.Next() {
		var explorationID int64
		var metrics TaskListMetrics
		if err := rows.Scan(
			&explorationID,
			&metrics.Tokens.InputTokens,
			&metrics.Tokens.OutputTokens,
			&metrics.Tokens.CacheReadTokens,
			&metrics.Tokens.CacheWriteTokens,
			&metrics.LastActivity,
			&metrics.Goals.Total,
			&metrics.Goals.Met,
			&metrics.RunningIntents,
			&metrics.Findings.Critical,
			&metrics.Findings.High,
			&metrics.Findings.Medium,
			&metrics.Findings.Low,
		); err != nil {
			return nil, err
		}
		out[explorationID] = metrics
	}
	return out, rows.Err()
}

// GoalCountsAll returns goal totals (total / met) per exploration id, one query
// for all tasks — used by listTasks so the task list shows progress for every task.
func (d *DB) GoalCountsAll() (map[int64]GoalCounts, error) {
	rows, err := d.Query(`
		SELECT exploration_id,
		       COUNT(*) AS total,
		       COUNT(*) FILTER (WHERE state = 'met') AS met
		FROM exploration_nodes
		WHERE kind = 'goal'
		GROUP BY exploration_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]GoalCounts{}
	for rows.Next() {
		var eid int64
		var gc GoalCounts
		if err := rows.Scan(&eid, &gc.Total, &gc.Met); err != nil {
			return nil, err
		}
		out[eid] = gc
	}
	return out, rows.Err()
}

// TokenStatsByWorker sums token usage per worker for this exploration (from the
// kind='result' records that carry usage). Used by the per-agent token display.
func (s *ExplorationStore) TokenStatsByWorker() ([]TokenUsage, error) {
	rows, err := s.db.Query(`SELECT COALESCE(worker,''),
		COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
		COALESCE(SUM(cache_read_tokens),0), COALESCE(SUM(cache_write_tokens),0)
	FROM activity WHERE exploration_id=$1 AND kind='result'
	GROUP BY worker ORDER BY worker`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TokenUsage{}
	for rows.Next() {
		var u TokenUsage
		if err := rows.Scan(&u.Worker, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// TokenStatsBySession aggregates every persisted completed run, independent of
// activity-history pagination. Main/planner use fixed keys; Worker executions use
// their intent node id, even when a different work#N process handled a retry.
func (s *ExplorationStore) TokenStatsBySession() ([]SessionTokenUsage, error) {
	rows, err := s.db.Query(`SELECT
		CASE
			WHEN COALESCE(a.worker,'')='mainagent' THEN 'main:' || COALESCE(a.main_seg,0)::text
			WHEN COALESCE(a.worker,'')='planner' THEN 'plan'
			WHEN n.id IS NOT NULL THEN 'intent:' || n.id::text
			ELSE ''
		END AS session_key,
		COALESCE(SUM(a.input_tokens),0), COALESCE(SUM(a.output_tokens),0),
		COALESCE(SUM(a.cache_read_tokens),0), COALESCE(SUM(a.cache_write_tokens),0)
	FROM activity a
	LEFT JOIN exploration_nodes n
	  ON n.id=a.node_id AND n.exploration_id=a.exploration_id AND n.kind='intent'
	WHERE a.exploration_id=$1 AND a.kind='result'
	  AND (COALESCE(a.worker,'') IN ('mainagent','planner') OR n.id IS NOT NULL)
	GROUP BY session_key
	ORDER BY session_key`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SessionTokenUsage{}
	for rows.Next() {
		var u SessionTokenUsage
		if err := rows.Scan(&u.Session, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ActivityList returns steps after sinceID (exclusive), optionally filtered by node.
// Returns items and the new cursor (max id seen).
func (s *ExplorationStore) ActivityList(nodeID *int64, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 300
	}
	var rows *sql.Rows
	var err error
	const cols = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg`
	if nodeID != nil {
		rows, err = s.db.Query(`SELECT `+cols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND id>$3 ORDER BY id LIMIT $4`, s.expID, *nodeID, sinceID, limit)
	} else {
		rows, err = s.db.Query(`SELECT `+cols+`
FROM activity WHERE exploration_id=$1 AND id>$2 ORDER BY id LIMIT $3`, s.expID, sinceID, limit)
	}
	if err != nil {
		return nil, sinceID, err
	}
	defer rows.Close()
	out := []Activity{}
	cursor := sinceID
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.Metadata, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens, &a.MainSeg); err != nil {
			return nil, sinceID, err
		}
		if a.ID > cursor {
			cursor = a.ID
		}
		out = append(out, a)
	}
	return out, cursor, rows.Err()
}

// ActivityListForTerminalIntent is the inherited, incremental-read boundary.
// The intent state check and activity read happen in one statement so a source
// intent reopened between API-level checks cannot expose its new in-flight trace.
// Model reasoning and accounting rows are never inherited.
func (s *ExplorationStore) ActivityListForTerminalIntent(nodeID, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 300
	}
	rows, err := s.db.Query(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
		COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
		a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND a.id>$3
	  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	ORDER BY a.id LIMIT $4`, s.expID, nodeID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	defer rows.Close()
	out := []Activity{}
	cursor := sinceID
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, sinceID, err
		}
		if a.ID > cursor {
			cursor = a.ID
		}
		out = append(out, a)
	}
	return out, cursor, rows.Err()
}

// ActivitySessionFilter selects one UI "session" within a task's activity stream.
// Exactly one field is meaningful:
//   - Main == true  → the main-agent session (worker="mainagent") for one segment
//     (MainSeg; nil/0 = the original segment, which also matches legacy NULL rows).
//   - Worker != ""  → filter by worker name (Plan = "planner").
//     the Goal Agent's round-0 breakdown also lands with worker="planner", so the Plan conversation
//     covers Goal+Planner completely.
//   - NodeID != nil → a Worker session, filtered by node_id (= intent id).
//
// A zero value (all empty) matches the whole task (no session filter).
type ActivitySessionFilter struct {
	Worker  string
	NodeID  *int64
	Main    bool // main-agent session
	MainSeg *int // segment for the main session (nil == current, resolved by caller; 0 == original)
}

func (f ActivitySessionFilter) cond(argStart int) (string, []any) {
	switch {
	case f.NodeID != nil:
		return fmt.Sprintf(" AND node_id=$%d", argStart), []any{*f.NodeID}
	case f.Main:
		seg := 0
		if f.MainSeg != nil {
			seg = *f.MainSeg
		}
		if seg == 0 { // original segment also owns legacy rows with NULL main_seg
			return " AND worker='mainagent' AND COALESCE(main_seg,0)=0", nil
		}
		return fmt.Sprintf(" AND worker='mainagent' AND main_seg=$%d", argStart), []any{seg}
	case f.Worker != "":
		return fmt.Sprintf(" AND worker=$%d", argStart), []any{f.Worker}
	default:
		return "", nil
	}
}

// ActivityPage returns one page for reverse (newest-first) pagination of a session:
// up to `limit` steps ending before id `before` (exclusive; before<=0 = the latest
// page), returned in ASCENDING id order for direct display. hasMore reports whether
// still-older steps exist before the returned window (so the client can stop loading
// on scroll-up). Summary-only columns — detail is lazy-loaded via ActivityDetail.
func (s *ExplorationStore) ActivityPage(f ActivitySessionFilter, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	const cols = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), metadata, created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg`
	args := []any{s.expID}
	cond, cargs := f.cond(len(args) + 1)
	args = append(args, cargs...)
	beforeArg := len(args) + 1
	args = append(args, before)
	limitArg := len(args) + 1
	args = append(args, limit+1) // one extra row to detect older history
	q := fmt.Sprintf(`SELECT `+cols+`
FROM activity WHERE exploration_id=$1%s AND ($%d <= 0 OR id < $%d)
ORDER BY id DESC LIMIT $%d`, cond, beforeArg, beforeArg, limitArg)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	desc := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.Metadata, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens, &a.MainSeg); err != nil {
			return nil, false, err
		}
		desc = append(desc, a)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(desc) > limit
	if hasMore {
		desc = desc[:limit]
	}
	// reverse the newest-first window into ascending id order for display.
	out := make([]Activity, len(desc))
	for i, a := range desc {
		out[len(desc)-1-i] = a
	}
	return out, hasMore, nil
}

// ActivityPageForTerminalIntent is the inherited session-history boundary. It
// combines ownership, terminal-state and row-kind checks in one query, closing
// the race where a previously completed source intent is reopened before paging.
func (s *ExplorationStore) ActivityPageForTerminalIntent(nodeID, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''),
		COALESCE(a.tool,''), COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.summary,''),
		a.created_at, a.input_tokens, a.output_tokens, a.cache_read_tokens, a.cache_write_tokens
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2
	  AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND ($3 <= 0 OR a.id < $3)
	ORDER BY a.id DESC LIMIT $4`, s.expID, nodeID, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	desc := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
			&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens); err != nil {
			return nil, false, err
		}
		desc = append(desc, a)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(desc) > limit
	if hasMore {
		desc = desc[:limit]
	}
	out := make([]Activity, len(desc))
	for i, a := range desc {
		out[len(desc)-1-i] = a
	}
	return out, hasMore, nil
}

// ActivityMaxID returns the task's current maximum activity id (0 when empty). It is
// the task-level snapshot cursor handed to the SSE stream so history (id<=cursor) and
// the live tail (id>cursor) meet with no gap — deliberately task-level, not per
// session, since one SSE covers the whole task.
func (s *ExplorationStore) ActivityMaxID() (int64, error) {
	var max sql.NullInt64
	err := s.db.QueryRow(`SELECT MAX(id) FROM activity WHERE exploration_id=$1`, s.expID).Scan(&max)
	if err != nil {
		return 0, err
	}
	return max.Int64, nil
}

// MainSession is one resettable main-agent conversation segment of a task. Segment 0
// is the original session (implicit, never stored); further segments are created by
// "new conversation" to start the main agent on a clean transcript while the task's graph,
// assets and goal stay shared.
type MainSession struct {
	Seq       int       `json:"seq"`
	CreatedAt time.Time `json:"created_at"`
}

// CurrentMainSeg returns the highest main-session segment (0 when none created yet).
func (s *ExplorationStore) CurrentMainSeg() (int, error) {
	var seg int
	err := s.db.QueryRow(`SELECT COALESCE(MAX(seq),0) FROM main_sessions WHERE exploration_id=$1`, s.expID).Scan(&seg)
	return seg, err
}

// ListMainSessions returns every main-session segment newest-first, always including
// the implicit original segment 0. Segment 0 carries no stored timestamp.
func (s *ExplorationStore) ListMainSessions() ([]MainSession, error) {
	rows, err := s.db.Query(`SELECT seq, created_at FROM main_sessions WHERE exploration_id=$1 ORDER BY seq DESC`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MainSession{}
	for rows.Next() {
		var m MainSession
		if err := rows.Scan(&m.Seq, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out = append(out, MainSession{Seq: 0}) // implicit original session (oldest)
	return out, nil
}

// NewMainSession creates the next main-session segment (seq = current+1) and returns
// it. It touches only main_sessions — the task's exploration graph/assets/goal are
// untouched, so the new session starts with a clean transcript over the same task.
func (s *ExplorationStore) NewMainSession() (MainSession, error) {
	var m MainSession
	err := s.db.QueryRow(`
INSERT INTO main_sessions(exploration_id, seq)
VALUES ($1, COALESCE((SELECT MAX(seq) FROM main_sessions WHERE exploration_id=$1),0)+1)
RETURNING seq, created_at`, s.expID).Scan(&m.Seq, &m.CreatedAt)
	return m, err
}

// ActivityDetail lazily returns the full detail blob for one step.
func (s *ExplorationStore) ActivityDetail(id int64) (string, error) {
	var d sql.NullString
	err := s.db.QueryRow(`SELECT detail FROM activity WHERE id=$1 AND exploration_id=$2`, id, s.expID).Scan(&d)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return d.String, err
}

// --- fact provenance / self-echo guard (ARTEX port) ---

// ResponseStatus returns the captured HTTP status. A zero column falls back to
// the status line in respHead, which is how older captures stored it.
func ResponseStatus(status int, respHead string) int {
	if status != 0 {
		return status
	}
	line, _, _ := strings.Cut(respHead, "\n")
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return n
}

// CallbackPath reports whether rawURL names an explicit callback, beacon or
// telemetry endpoint. An ordinary resource path is not one of those.
func CallbackPath(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(strings.ToLower(u.Path), "/") {
		switch part {
		case "callback", "callbacks", "beacon", "telemetry":
			return true
		}
	}
	return false
}

// CallbackReceipt reports whether this response only acknowledges delivery on
// a callback endpoint. 201, 202 and 204 there are not evidence of execution.
func CallbackReceipt(rawURL string, status int) bool {
	switch status {
	case 201, 202, 204:
		return CallbackPath(rawURL)
	default:
		return false
	}
}

// authoritativeToolResultFilter matches only authoritative tool_result rows,
// excluding non-authoritative external callback receipts recorded as activity.
const authoritativeToolResultFilter = `kind='tool_result'
  AND COALESCE(worker,'') <> 'dnslog'
  AND COALESCE(metadata->>'source','') <> 'target_response'
  AND COALESCE(metadata->>'oob_callback','') <> 'true'
  AND COALESCE(metadata->>'kind','') NOT IN ('oob_callback','dnslog_oob_callback')`

// evidenceMaxToolResults bounds the tool_result rows one evidence lookup
// examines, newest first.
const evidenceMaxToolResults = 20

// evidenceMaxToolInputs bounds the earlier tool_use rows one evidence lookup
// reads to check that the quoted lines were not the agent's own input. A
// lookup with more candidate rows refuses every result.
const evidenceMaxToolInputs = 500

// evidenceWholeLineRunes is the length below which a quoted evidence line must
// equal a whole output line; agent.factEvidenceMinRunes uses the same value.
const evidenceWholeLineRunes = 12

// EvidenceLinesIn reports whether output holds every quoted line. A line is
// compared without its leading and trailing whitespace, and a blank line is
// skipped. A line of evidenceWholeLineRunes runes or more may be any part of
// the output; a shorter line ("ok", "}") must equal a whole output line, also
// trimmed, so a short fragment cannot be found inside a longer word.
func EvidenceLinesIn(output string, quoted []string) bool {
	var whole map[string]bool
	for _, q := range quoted {
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if len([]rune(q)) >= evidenceWholeLineRunes {
			if !strings.Contains(output, q) {
				return false
			}
			continue
		}
		if whole == nil {
			whole = map[string]bool{}
			for line := range strings.SplitSeq(output, "\n") {
				whole[strings.TrimSpace(line)] = true
			}
		}
		if !whole[q] {
			return false
		}
	}
	return true
}

// ActivityContainingEvidence returns the newest activity recorded for nodeID
// whose summary or full detail contains one of the given evidence lines. ok is
// false when no recorded activity carries any of them. The match is literal
// and case-sensitive: evidence has to quote the recorded output, not
// paraphrase it.
func (s *ExplorationStore) ActivityContainingEvidence(nodeID int64, lines []string) (id int64, createdAt time.Time, ok bool, err error) {
	if nodeID <= 0 || len(lines) == 0 {
		return 0, time.Time{}, false, nil
	}
	err = s.db.QueryRow(`SELECT id, created_at FROM activity a
WHERE exploration_id=$1 AND node_id=$2
  AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS line
              WHERE strpos(COALESCE(a.detail,''), line) > 0
                 OR strpos(COALESCE(a.summary,''), line) > 0)
ORDER BY id DESC LIMIT 1`, s.expID, nodeID, lines).Scan(&id, &createdAt)
	if err == sql.ErrNoRows {
		return 0, time.Time{}, false, nil
	}
	if err != nil {
		return 0, time.Time{}, false, err
	}
	return id, createdAt, true, nil
}

// ToolResultActivityContainingEvidence returns the newest tool_result activity
// recorded for nodeID in THIS exploration whose summary or detail contains one
// of the given verbatim evidence lines, provided that none of the lines it
// contains occurs in the input of a tool call of this exploration recorded
// before it (its own call, with the same tool_use_id, included). Text the
// agent wrote into a tool's input (a heredoc, echo, printf, or a file written
// by one call and read back by another) is not an observation. echoed is true
// when a result contained a line but every such result was refused that way.
// Restricting to kind='tool_result' ensures assistant prose or thinking rows
// cannot corroborate tool_output facts.
//
// The result returned must also hold every quoted line of the evidence
// (EvidenceLinesIn), so free text cannot ride along with one real output line:
// all of them in that one result, the one recorded as provenance. incomplete
// is true when no result qualified and one that was not refused as an echo
// lacked a quoted line.
func (s *ExplorationStore) ToolResultActivityContainingEvidence(nodeID int64, lines, quoted []string) (id int64, createdAt time.Time, ok, echoed, incomplete bool, err error) {
	if nodeID <= 0 || len(lines) == 0 {
		return 0, time.Time{}, false, false, false, nil
	}
	type result struct {
		id        int64
		createdAt time.Time
		matched   []string
	}
	rows, err := s.db.Query(`SELECT id, created_at,
       array_to_string(ARRAY(SELECT line FROM unnest($3::text[]) AS line
                             WHERE strpos(COALESCE(a.detail,''), line) > 0
                                OR strpos(COALESCE(a.summary,''), line) > 0), E'\n')
FROM activity a
WHERE exploration_id=$1 AND node_id=$2 AND `+authoritativeToolResultFilter+`
  AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS line
              WHERE strpos(COALESCE(a.detail,''), line) > 0
                 OR strpos(COALESCE(a.summary,''), line) > 0)
ORDER BY id DESC LIMIT $4`, s.expID, nodeID, lines, evidenceMaxToolResults)
	if err != nil {
		return 0, time.Time{}, false, false, false, err
	}
	var results []result
	for rows.Next() {
		var r result
		var matched string
		if err := rows.Scan(&r.id, &r.createdAt, &matched); err != nil {
			rows.Close()
			return 0, time.Time{}, false, false, false, err
		}
		r.matched = strings.Split(matched, "\n")
		results = append(results, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, time.Time{}, false, false, false, err
	}
	if len(results) == 0 {
		return 0, time.Time{}, false, false, false, nil
	}
	inputs, complete, err := s.toolInputsQuoting(results[0].id, lines)
	if err != nil {
		return 0, time.Time{}, false, false, false, err
	}
	if !complete {
		return 0, time.Time{}, false, true, false, nil
	}
	for _, r := range results {
		if linesInToolInputs(r.matched, inputs, r.id) {
			echoed = true
			continue
		}
		holds, err := s.ToolResultContainsQuotedLines(r.id, quoted)
		if err != nil {
			return 0, time.Time{}, false, false, false, err
		}
		if holds {
			return r.id, r.createdAt, true, false, false, nil
		}
		incomplete = true
	}
	return 0, time.Time{}, false, echoed && !incomplete, incomplete, nil
}

// ToolResultContainsQuotedLines reports whether activityID is a tool_result of
// THIS exploration whose detail, or else whose summary, holds every quoted
// line (EvidenceLinesIn).
func (s *ExplorationStore) ToolResultContainsQuotedLines(activityID int64, quoted []string) (bool, error) {
	return s.ToolResultContainsQuotedLinesContext(context.Background(), activityID, quoted)
}

// ToolResultContainsQuotedLinesContext is ToolResultContainsQuotedLines with a
// caller context.
func (s *ExplorationStore) ToolResultContainsQuotedLinesContext(ctx context.Context, activityID int64, quoted []string) (bool, error) {
	var summary, detail string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(summary,''), COALESCE(detail,'') FROM activity
WHERE exploration_id=$1 AND id=$2 AND `+authoritativeToolResultFilter, s.expID, activityID).Scan(&summary, &detail)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return EvidenceLinesIn(detail, quoted) || EvidenceLinesIn(summary, quoted), nil
}

// toolInput is the text of a recorded tool call's input.
type toolInput struct {
	id   int64
	text string
}

// toolInputsQuoting returns the tool_use rows of this exploration recorded
// before activity beforeID that may contain one of lines: the SQL filter keeps
// a row that holds the longest run of each line's characters that JSON never
// escapes, so it cannot drop a row whose decoded input holds the line. Each
// row's text is its decoded JSON strings and its input as written. complete
// is false when more than evidenceMaxToolInputs rows qualify.
func (s *ExplorationStore) toolInputsQuoting(beforeID int64, lines []string) (inputs []toolInput, complete bool, err error) {
	anchors := make([]string, len(lines))
	for i, line := range lines {
		anchors[i] = jsonSafeRun(line)
	}
	rows, err := s.db.Query(`SELECT id, COALESCE(detail,'') FROM activity a
WHERE exploration_id=$1 AND kind='tool_use' AND id < $2
  AND EXISTS (SELECT 1 FROM unnest($3::text[]) AS anchor WHERE strpos(COALESCE(a.detail,''), anchor) > 0)
ORDER BY id DESC LIMIT $4`, s.expID, beforeID, anchors, evidenceMaxToolInputs+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var in toolInput
		var detail string
		if err := rows.Scan(&in.id, &detail); err != nil {
			return nil, false, err
		}
		in.text = detail + "\n" + jsonStrings(detail)
		inputs = append(inputs, in)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(inputs) > evidenceMaxToolInputs {
		return nil, false, nil
	}
	return inputs, true, nil
}

// linesInToolInputs reports whether one of lines occurs in a tool input
// recorded before activity beforeID.
func linesInToolInputs(lines []string, inputs []toolInput, beforeID int64) bool {
	for _, in := range inputs {
		if in.id >= beforeID {
			continue
		}
		for _, line := range lines {
			if line != "" && strings.Contains(in.text, line) {
				return true
			}
		}
	}
	return false
}

// jsonSafeRun returns the longest run of s made of printable ASCII that no JSON
// encoder escapes (everything but " \ / < > &). Any JSON text whose decoded
// strings hold s holds that run verbatim.
func jsonSafeRun(s string) string {
	best, start := "", -1
	for i := 0; i <= len(s); i++ {
		safe := i < len(s) && s[i] >= 0x20 && s[i] < 0x7f && !strings.ContainsRune(`"\/<>&`, rune(s[i]))
		if safe && start < 0 {
			start = i
		}
		if !safe && start >= 0 {
			if i-start > len(best) {
				best = s[start:i]
			}
			start = -1
		}
	}
	return best
}

// jsonStrings returns every string value of a JSON document, one per line, or
// "" when detail is not JSON.
func jsonStrings(detail string) string {
	var v any
	if json.Unmarshal([]byte(detail), &v) != nil {
		return ""
	}
	var sb strings.Builder
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			sb.WriteString(t)
			sb.WriteByte('\n')
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return sb.String()
}

// ActivityMatchesProvenance checks that activityID exists in THIS task's
// exploration with the expected provenance kind: when wantOperator is true,
// the row must be a human turn (worker='user' AND kind='user'); otherwise it
// must be a recorded tool_result row.
func (s *ExplorationStore) ActivityMatchesProvenance(activityID int64, wantOperator bool) (bool, error) {
	return s.ActivityMatchesProvenanceContext(context.Background(), activityID, wantOperator)
}

// ActivityMatchesProvenanceContext is ActivityMatchesProvenance with a caller
// context.
func (s *ExplorationStore) ActivityMatchesProvenanceContext(ctx context.Context, activityID int64, wantOperator bool) (bool, error) {
	if activityID <= 0 {
		return false, nil
	}
	var ok bool
	var err error
	if wantOperator {
		err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM activity
WHERE exploration_id=$1 AND id=$2 AND worker='user' AND kind='user')`, s.expID, activityID).Scan(&ok)
	} else {
		err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM activity
WHERE exploration_id=$1 AND id=$2 AND `+authoritativeToolResultFilter+`)`, s.expID, activityID).Scan(&ok)
	}
	return ok, err
}

// OperatorActivityContainingQuote matches the full quote in a human turn on
// this intent. A worker can also emit kind=user when it asks for help.
func (s *ExplorationStore) OperatorActivityContainingQuote(nodeID int64, quote string) (id int64, err error) {
	if nodeID <= 0 || quote == "" {
		return 0, nil
	}
	err = s.db.QueryRow(`SELECT id FROM activity
WHERE exploration_id=$1 AND node_id=$2 AND worker='user' AND kind='user'
  AND (strpos(summary,$3)>0 OR strpos(detail,$3)>0)
ORDER BY id DESC LIMIT 1`, s.expID, nodeID, quote).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

// SetNodePayloadFields merges fields into one node's JSON payload, scoped to
// this exploration. It is used to attach server-verified fact provenance after
// the fact row is written (the payload merge is atomic in PostgreSQL).
func (s *ExplorationStore) SetNodePayloadFields(id int64, fields map[string]any) error {
	if id <= 0 || len(fields) == 0 {
		return nil
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE exploration_nodes SET payload = payload || $1::jsonb, content_version = content_version+1 WHERE id=$2 AND exploration_id=$3`, string(raw), id, s.expID)
	return err
}

// ToolErrorCount is one tool's error total in an exploration digest.
type ToolErrorCount struct {
	Tool     string `json:"tool"`
	Errors   int    `json:"errors"`
	Sample   string `json:"sample,omitempty"`
	SampleID int64  `json:"sample_id,omitempty"`
}

// WorkerStall is one worker slot's stall-check block total.
type WorkerStall struct {
	Worker string `json:"worker"`
	Count  int    `json:"count"`
}

// ActivityDigest aggregates failure evidence for the planner blindspot audit:
// stall-check hook blocks (workers probing without persisting facts) and the
// top erroring tools with a representative error summary each. Counts are
// per-exploration and all-time; the sample is the newest error for that tool.
// stallByWorker breaks the stall total down by worker slot (descending) so
// concentration on one slot is visible instead of an anonymous total.
func (s *ExplorationStore) ActivityDigest() (stallBlocks int, topTools []ToolErrorCount, stallByWorker []WorkerStall, err error) {
	if err := s.db.QueryRow(`SELECT count(*) FROM activity
WHERE exploration_id=$1 AND is_error AND summary LIKE '%stall check%'`, s.expID).Scan(&stallBlocks); err != nil {
		return 0, nil, nil, err
	}
	wrows, werr := s.db.Query(`SELECT COALESCE(worker,'(unknown)'), count(*) AS c FROM activity
WHERE exploration_id=$1 AND is_error AND summary LIKE '%stall check%'
GROUP BY worker ORDER BY c DESC LIMIT 5`, s.expID)
	if werr != nil {
		return stallBlocks, nil, nil, werr
	}
	for wrows.Next() {
		var ws WorkerStall
		if err := wrows.Scan(&ws.Worker, &ws.Count); err != nil {
			wrows.Close()
			return stallBlocks, nil, nil, err
		}
		stallByWorker = append(stallByWorker, ws)
	}
	wrows.Close()
	if err := wrows.Err(); err != nil {
		return stallBlocks, nil, nil, err
	}
	rows, err := s.db.Query(`SELECT tool, count(*) AS errs FROM activity
WHERE exploration_id=$1 AND kind='tool_result' AND is_error AND tool <> ''
GROUP BY tool ORDER BY errs DESC LIMIT 5`, s.expID)
	if err != nil {
		return stallBlocks, nil, stallByWorker, err
	}
	defer rows.Close()
	for rows.Next() {
		var tc ToolErrorCount
		if err := rows.Scan(&tc.Tool, &tc.Errors); err != nil {
			return stallBlocks, nil, stallByWorker, err
		}
		topTools = append(topTools, tc)
	}
	if err := rows.Err(); err != nil {
		return stallBlocks, nil, stallByWorker, err
	}
	for i := range topTools {
		var sample sql.NullString
		var sampleID int64
		err := s.db.QueryRow(`SELECT id, summary FROM activity
WHERE exploration_id=$1 AND kind='tool_result' AND is_error AND tool=$2 ORDER BY id DESC LIMIT 1`,
			s.expID, topTools[i].Tool).Scan(&sampleID, &sample)
		if err == nil {
			topTools[i].SampleID = sampleID
			topTools[i].Sample = sample.String
		}
	}
	return stallBlocks, topTools, stallByWorker, nil
}

// StuckFinding is one high/critical finding parked in quarantined/needs_evidence.
type StuckFinding struct {
	FindingID int64  `json:"finding_id"`
	NodeID    int64  `json:"node_id"`
	Status    string `json:"status"`
	Severity  string `json:"severity"`
	AgeDays   int    `json:"age_days"`
}

// FindingHealth is the per-exploration triage-health digest for the planner
// blindspot audit: status counts, the oldest unresolved (quarantined /
// needs-evidence) age, and the oldest high/critical stuck findings. The
// promotion gate keeps confirmed findings clean; this surfaces the pile the
// gate leaves behind, which nothing else aggregates for the planner.
type FindingHealth struct {
	Counts               map[string]int `json:"counts"`
	OldestUnresolvedDays int            `json:"oldest_unresolved_days,omitempty"`
	StuckHigh            []StuckFinding `json:"stuck_high,omitempty"`
}

// FindingHealthDigest computes FindingHealth for this exploration.
func (s *ExplorationStore) FindingHealthDigest() (FindingHealth, error) {
	h := FindingHealth{Counts: map[string]int{}}
	rows, err := s.db.Query(`SELECT f.status, count(*) FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id
WHERE n.exploration_id = $1 GROUP BY f.status`, s.expID)
	if err != nil {
		return h, err
	}
	for rows.Next() {
		var st string
		var c int
		if err := rows.Scan(&st, &c); err != nil {
			rows.Close()
			return h, err
		}
		h.Counts[st] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return h, err
	}
	var oldest sql.NullTime
	if err := s.db.QueryRow(`SELECT min(f.created_at) FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id
WHERE n.exploration_id = $1 AND f.status IN ('quarantined', 'needs_evidence')`, s.expID).Scan(&oldest); err != nil {
		return h, err
	}
	if oldest.Valid {
		h.OldestUnresolvedDays = int(time.Since(oldest.Time).Hours() / 24)
	}
	srows, err := s.db.Query(`SELECT f.id, f.node_id, f.status, f.severity, f.created_at FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id
WHERE n.exploration_id = $1 AND f.status IN ('quarantined', 'needs_evidence') AND f.severity IN ('high', 'critical')
ORDER BY f.created_at ASC LIMIT 5`, s.expID)
	if err != nil {
		return h, err
	}
	defer srows.Close()
	for srows.Next() {
		var sf StuckFinding
		var created time.Time
		if err := srows.Scan(&sf.FindingID, &sf.NodeID, &sf.Status, &sf.Severity, &created); err != nil {
			return h, err
		}
		sf.AgeDays = int(time.Since(created).Hours() / 24)
		h.StuckHigh = append(h.StuckHigh, sf)
	}
	return h, srows.Err()
}

// MissedReviewState backs the scheduler's auto-review due check: the last
// reviewer activity time, the exploration's first activity time, and how
// many graph nodes were created since that review (or since the start when
// never reviewed). One small query set per running task per sweep minute.
func (s *ExplorationStore) MissedReviewState() (lastReview time.Time, hasReview bool, firstActivity, lastNodeAt time.Time, nodesSince int, err error) {
	var last sql.NullTime
	var first sql.NullTime
	var lastNode sql.NullTime
	if err := s.db.QueryRow(`SELECT max(created_at) FROM activity
WHERE exploration_id=$1 AND worker='reviewer' AND summary LIKE 'Missed-opportunities review%'
  AND COALESCE(metadata, '{}'::jsonb) ? 'trigger'`, s.expID).Scan(&last); err != nil {
		return time.Time{}, false, time.Time{}, time.Time{}, 0, err
	}
	if err := s.db.QueryRow(`SELECT min(created_at) FROM activity WHERE exploration_id=$1`, s.expID).Scan(&first); err != nil {
		return time.Time{}, false, time.Time{}, time.Time{}, 0, err
	}
	if err := s.db.QueryRow(`SELECT max(created_at) FROM exploration_nodes WHERE exploration_id=$1`, s.expID).Scan(&lastNode); err != nil {
		return time.Time{}, false, time.Time{}, time.Time{}, 0, err
	}
	if last.Valid {
		hasReview = true
		lastReview = last.Time
	}
	if first.Valid {
		firstActivity = first.Time
	}
	if lastNode.Valid {
		lastNodeAt = lastNode.Time
	}
	since := lastReview
	if err := s.db.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND created_at > $2`, s.expID, since).Scan(&nodesSince); err != nil {
		return lastReview, hasReview, firstActivity, lastNodeAt, 0, err
	}
	return lastReview, hasReview, firstActivity, lastNodeAt, nodesSince, nil
}

// scanTrace reads the summary-only column set shared by the worker-trace tools
// (ActivityTrace / ActivityTraceSearch). Detail is never selected here — it is
// pulled separately, on demand, via ActivityByIDs.
func scanTrace(rows *sql.Rows) ([]Activity, error) {
	out := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.IsError, &a.Summary); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

const traceCols = `id, node_id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(summary,'')`

// ActivityTrace lists one work's steps (by intent/node id) for the trace tools:
// summaries only (detail is lazy — fetch via ActivityByIDs). thinking/usage rows
// are dropped so the caller sees the work's actions + observations, not the
// model's internal reasoning or token-accounting noise.
func (s *ExplorationStore) ActivityTrace(nodeID int64, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage')
ORDER BY id LIMIT $3`, s.expID, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// ActivityTraceForTerminalIntent returns one inherited work trace only while its
// source intent is still terminal at query time.
func (s *ExplorationStore) ActivityTraceForTerminalIntent(nodeID int64, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	ORDER BY a.id LIMIT $3`, s.expID, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// ActivityTraceSearch finds steps whose summary OR detail matches q
// (case-insensitive), returning summaries only. nodeID != nil scopes to one work;
// nil searches across ALL works (node_id IS NOT NULL — planner/main steps have no
// node_id, so this cleanly means "worker traces"). thinking/usage rows dropped.
func (s *ExplorationStore) ActivityTraceSearch(nodeID *int64, q string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	like := "%" + q + "%"
	var rows *sql.Rows
	var err error
	if nodeID != nil {
		rows, err = s.db.Query(`SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id=$2 AND kind NOT IN ('thinking','usage')
AND (summary ILIKE $3 OR detail ILIKE $3) ORDER BY id LIMIT $4`, s.expID, *nodeID, like, limit)
	} else {
		rows, err = s.db.Query(`SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id IS NOT NULL AND kind NOT IN ('thinking','usage')
AND (summary ILIKE $2 OR detail ILIKE $2) ORDER BY id LIMIT $3`, s.expID, like, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// ActivityTraceSearchForTerminalIntent is the scoped inherited search variant;
// terminal eligibility is evaluated by the same statement that reads the rows.
func (s *ExplorationStore) ActivityTraceSearchForTerminalIntent(nodeID int64, q string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	like := "%" + q + "%"
	rows, err := s.db.Query(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND a.node_id=$2 AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND (a.summary ILIKE $3 OR a.detail ILIKE $3)
	ORDER BY a.id LIMIT $4`, s.expID, nodeID, like, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// ActivityTraceSearchTerminalIntents searches inherited worker history without
// exposing planner/main rows or work that is still open/running in the source.
func (s *ExplorationStore) ActivityTraceSearchTerminalIntents(q string, limit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	like := "%" + q + "%"
	rows, err := s.db.Query(`SELECT a.id, a.node_id, COALESCE(a.worker,''), COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.summary,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
	WHERE a.exploration_id=$1 AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.kind NOT IN ('thinking','usage')
	  AND (a.summary ILIKE $2 OR a.detail ILIKE $2)
	ORDER BY a.id LIMIT $3`, s.expID, like, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// AssetRef is a compact exploration node (intent/fact/finding) that references an
// asset via an anchor — for the coverage graph's node drawer.
type AssetRef struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID int64  `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

// AssetRefs returns the intents / facts / findings in THIS exploration anchored to
// the given asset id (newest first) — what this task tested / concluded about it.
func (s *ExplorationStore) AssetRefs(assetID int64) ([]AssetRef, error) {
	if assetID <= 0 {
		return []AssetRef{}, nil
	}
	rows, err := s.db.Query(`
SELECT en.id, en.kind, en.state, en.payload
FROM exploration_anchors ea
JOIN exploration_nodes en ON en.id = ea.node_id
WHERE ea.asset_id = $1 AND en.exploration_id = $2 AND en.kind IN ('intent','fact','finding')
ORDER BY en.id DESC`, assetID, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetRef{}
	dec := decodeDiscarder{op: "AssetRefs payload"}
	for rows.Next() {
		var r AssetRef
		var payload []byte
		if err := rows.Scan(&r.ID, &r.Kind, &r.State, &payload); err != nil {
			return nil, err
		}
		var p map[string]any
		if len(payload) > 0 {
			dec.note(json.Unmarshal(payload, &p))
		}
		for _, k := range []string{"summary", "text"} {
			if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
				r.Summary = v
				break
			}
		}
		out = append(out, r)
	}
	dec.flush()
	return out, rows.Err()
}

// ActivityTraceSearchExcluding keyword-searches every node's steps in this
// exploration EXCEPT one node's own (excludeNodeID) — so a worker's
// search_all_worker_traces doesn't return its own in-progress trace (which is
// already in its context). excludeNodeID<=0 → no exclusion (searches all nodes).
func (s *ExplorationStore) ActivityTraceSearchExcluding(excludeNodeID int64, q string, limit int) ([]Activity, error) {
	if excludeNodeID <= 0 {
		return s.ActivityTraceSearch(nil, q, limit)
	}
	if limit <= 0 {
		limit = 100
	}
	like := "%" + q + "%"
	rows, err := s.db.Query(`SELECT `+traceCols+`
FROM activity WHERE exploration_id=$1 AND node_id IS NOT NULL AND node_id <> $2
AND kind NOT IN ('thinking','usage')
AND (summary ILIKE $3 OR detail ILIKE $3) ORDER BY id LIMIT $4`, s.expID, excludeNodeID, like, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTrace(rows)
}

// ActivityByIDs loads full detail for specific step ids (the trace drill-down),
// scoped to this exploration. thinking rows are skipped (never returned, even if
// their id is asked for). Order is ascending id, not the input order.
func (s *ExplorationStore) ActivityByIDs(ids []int64) ([]Activity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph := make([]string, len(ids))
	args := make([]any, len(ids)+1)
	args[0] = s.expID
	for i, id := range ids {
		ph[i] = fmt.Sprintf("$%d", i+2)
		args[i+1] = id
	}
	rows, err := s.db.Query(`SELECT id, node_id, COALESCE(kind,''), COALESCE(tool,''), is_error, COALESCE(detail,'')
FROM activity WHERE exploration_id=$1 AND kind<>'thinking' AND id IN (`+strings.Join(ph, ",")+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Kind, &a.Tool, &a.IsError, &a.Detail); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ActivityByIDsForTerminalIntents is the inherited-detail read boundary. It
// deliberately excludes node-less planner/main rows, non-intent activities, live
// source work, and thinking. Local callers that need legacy behavior use
// ActivityByIDs instead.
func (s *ExplorationStore) ActivityByIDsForTerminalIntents(ids []int64) ([]Activity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph := make([]string, len(ids))
	args := make([]any, len(ids)+1)
	args[0] = s.expID
	for i, id := range ids {
		ph[i] = fmt.Sprintf("$%d", i+2)
		args[i+1] = id
	}
	rows, err := s.db.Query(`SELECT a.id, a.node_id, COALESCE(a.kind,''), COALESCE(a.tool,''), a.is_error, COALESCE(a.detail,'')
	FROM activity a
	JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id
		WHERE a.exploration_id=$1 AND a.kind NOT IN ('thinking','usage') AND n.kind='intent'
	  AND n.state IN ('done','blocked','exhausted','stopped')
	  AND a.id IN (`+strings.Join(ph, ",")+`) ORDER BY a.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Activity{}
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Kind, &a.Tool, &a.IsError, &a.Detail); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AddStandaloneFinding writes a finding to the standalone findings table, which
// persists across task deletion (task_id / node_id become NULL when the task or
// exploration node is deleted). taskID and nodeID may be 0 (stored as NULL).
func (s *ExplorationStore) AddStandaloneFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	return s.db.AddFinding(taskID, nodeID, vulnclass, name, severity, summary, evidence, worker, assetIDs)
}

// EscalationCandidates exposes the task's pending escalation candidates.
func (s *ExplorationStore) EscalationCandidates(limit int) ([]*EscalationCandidate, error) {
	return s.db.EscalationCandidatesForExploration(s.expID, limit)
}

// EscalationByNode exposes escalation records keyed by finding node id.
func (s *ExplorationStore) EscalationByNode() (map[int64]*FindingEscalation, error) {
	return s.db.EscalationByNodeForExploration(s.expID)
}

// UpdateNodePayload updates a node's JSON payload and bumps content_version.
func (s *ExplorationStore) UpdateNodePayload(id int64, raw json.RawMessage) error {
	_, err := s.db.Exec(`UPDATE exploration_nodes SET payload=$1, content_version=content_version+1 WHERE id=$2 AND exploration_id=$3`, string(raw), id, s.expID)
	return err
}

// RequeueInterruptedIntents returns running intents of live, unpaused tasks to the
// frontier. It is the authoritative shutdown step: the process may exit before the
// per-intent goroutines observe context cancellation, so relying on them leaves rows
// 'running' and makes the next start treat them as stale. Paused and deleted tasks keep
// their intents (resume/tombstone semantics are theirs).
func (d *DB) RequeueInterruptedIntents(ctx context.Context) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE exploration_nodes n SET state='open', updated_at=now()
WHERE n.kind='intent' AND n.state='running'
  AND EXISTS (SELECT 1 FROM tasks t
              WHERE t.exploration_id = n.exploration_id
                AND NOT t.paused AND t.deleted_at IS NULL AND t.status = 'created')`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
