# RSI Phase 5 Foundation — Measurement Integrity + Evolution Registry Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the loop's own numbers honest (hypothesis terminal truth, Loop-B lesson trigger, skill-visibility enforcement) and stand up the shadow-only Evolution Plane foundation: a capability snapshot with calibration and a governed strategy-candidate registry. No apply path exists.

**Architecture:** Three small repairs in existing DB/agent paths (Tasks 1–3), then an additive schema v61 + one new `db/rsi_evolution.go` (validation, pending-title dedupe insert, exhaustive transition table, read-only snapshot aggregation in a read transaction) + thin HTTP handlers in `server/rsi_evolution.go` registered beside the lessons routes. The assessment `docs/rsi-blueprint-assessment.md` §4 G1/G2/G4/G10 are the acceptance targets.

**Tech Stack:** Go, PostgreSQL (idempotent `db/schema.sql` + `schemaVersion` bump per `db/migrate.go`), existing server mux, `testing` + scratch DB (`openScratchDB` in `db/scratch_test.go`), existing agent router unit-test style.

**Spec:** `docs/rsi-blueprint-assessment.md` (§2–§4, §7) and `docs/rsi-lessons.md` Loop-C contract (blueprint §§7, 13, 15 Phase 5). Read both before starting.

## Global Constraints

- Shadow-only: Tasks 4–8 add storage/read/record surfaces. **No prompt, skill, planner/worker behavior, guard, scope, or approval code may consume the registry or snapshots.** No apply/rollback automation.
- Every task leaves the tree green: `go build ./...`, its own tests, and previously green tests in the touched packages.
- DB changes: append DDL to `db/schema.sql` (idempotent `IF NOT EXISTS`), bump `schemaVersion` 60 → 61 in `db/migrate.go:30` with a comment in the existing style.
- Status vocabulary is closed: candidate `proposed | benchmarked | shadow | promoted | rejected | rolled_back`; hypothesis `proposed | queued | testing | confirmed | refuted | blocked`.
- Existing behavior contracts that must not change: `propose_hypothesis` still rejects terminal states; blocked causes still close as `blocked` and still do not mark coordinates tested; lessons admission/retirement thresholds unchanged; skills remain opt-in per agent (`agent_skill_visibility`).
- Do not touch `docs/superpowers/plans/2026-12-16-rsi-evolution-registry-slice1.md` history — this file replaces it.
- DB tests skip cleanly without Postgres via `openScratchDB`/`testDSN`; do not make CI require a live DB for non-DB tests. To run DB tests locally, export `OBSIDRA_PG_DSN` from `.env` against `127.0.0.1:15432`.

## Review Focus

- Reopen then close again: a reopened hypothesis must not carry a stale `terminal_cause` (live DB has 15 such rows); calibration/outcome metrics must count only rows that are terminal *now*.
- `finding_filed` vs explicit state: `CloseHypothesis` called with empty state and cause `finding_filed` must land `confirmed`; explicit mismatching state must be rejected, not silently coerced.
- Loop-B trigger must fire once per real transition, roll back with the status change on extraction error, and do nothing on idempotent same-status writes or retests that never completed.
- Disabled skill visibility: empty visible set means *no* auto-routed skills; a failed/unavailable agent record (nil map) keeps the legacy unrestricted route rather than silently starving every worker.
- Empty calibration window / zero closed hypotheses: snapshot JSON must be valid with `brier: null` and empty bins, never `NaN`/`Infinity`/division-by-zero.
- Duplicate pending candidate title race: concurrent/second insert resolves to the existing row with `inserted=false`, not a unique-violation error. Two rejected candidates with the same title are allowed.
- Snapshot window boundaries: half-open `[from, to)`; confidence exactly `0.2/0.4/0.6/0.8/1.0` lands in the documented bin; blocked hypotheses are excluded from calibration.

---

### Task 1: Hypothesis terminal truth + reopen hygiene

**Files:**
- Modify: `db/canonical_hunting.go` (`blockingTerminalCauses` area ~642–705, `ReopenHypothesis` ~705–735)
- Test: `db/hypothesis_lifecycle_test.go` (extend `TestCloseReopenHypothesisLifecycle` or add tests beside it)

**Interfaces:**
- Consumes: existing `Hypothesis`, `CloseHypothesis(ctx, id, state, closeReason, terminalCause)`, `ReopenHypothesis(ctx, id, newEvidence, reopenReason)`.
- Produces: `CloseStateForCause(cause string) string` now returns `"confirmed"` for `"finding_filed"`; unchanged for blocking causes (`blocked`) and everything else (`refuted`).
- `CloseHypothesis` accepts `state` empty (derive) or one of `confirmed|refuted|blocked`; when `terminalCause != ""`, a non-empty explicit state must equal `CloseStateForCause(terminalCause)` or the call errors without writing.
- `ReopenHypothesis` clears `terminal_cause` (`''`) while keeping `close_reason` as history.

- [ ] **Step 1: Write the failing tests**

In `db/hypothesis_lifecycle_test.go` (use the existing `openScratchDB` + `ProposeHypothesis` fixture pattern from `TestCloseReopenHypothesisLifecycle`):

```go
func TestFindingFiledHypothesisClosesConfirmed(t *testing.T) {
    // seed task + route + hypothesis exactly like TestCloseReopenHypothesisLifecycle
    // CloseStateForCause("finding_filed") == "confirmed"
    // CloseHypothesis(ctx, hypID, "", "proof accepted as finding #N", "finding_filed")
    //   → State == "confirmed" && TerminalCause == "finding_filed" && CloseReason != ""
    // reopening that confirmed row is refused (reopen accepts only refuted|blocked)
}
func TestCloseHypothesisRejectsCauseStateMismatch(t *testing.T) {
    // CloseHypothesis(ctx, hypID, "refuted", "mislabeled", "finding_filed") errors
    // row state still "proposed"
}
func TestReopenClearsTerminalCause(t *testing.T) {
    // close refuted with clean_negative → reopen → State proposed, TerminalCause == "", NewEvidence/ReopenReason set
}
```

Also assert `CloseStateForCause` on all existing blocking causes (`waf_filtered`, `auth_expired`, `rate_limited`, `tool_error`, `budget_exhausted`) still returns `"blocked"` and `clean_negative` still returns `"refuted"`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `OBSIDRA_PG_DSN=... go test ./db/ -run 'TestFindingFiledHypothesisClosesConfirmed|TestCloseHypothesisRejectsCauseStateMismatch|TestReopenClearsTerminalCause' -v -count=1`
Expected: FAIL (confirmed close rejected; mismatch accepted; reopen keeps cause).

- [ ] **Step 3: Implement**

- Add `confirmedTerminalCauses = map[string]bool{"finding_filed": true}`; `CloseStateForCause` checks it before `blockingTerminalCauses` and returns `"confirmed"`.
- In `CloseHypothesis`: trim state; if state == "" derive; accept `confirmed|refuted|blocked`; when `terminalCause != ""` and state differs from `CloseStateForCause(terminalCause)`, error `fmt.Errorf("close state %q does not match terminal cause %q", state, terminalCause)`; keep `markHypothesisCoordinatesTested` behavior unchanged (only `refuted` marks; verified by existing tests).
- In `ReopenHypothesis`: `UPDATE hypotheses SET state='proposed', terminal_cause='', new_evidence=$2, reopen_reason=$3 WHERE id=$1 AND state IN ('refuted','blocked')`.
- Do not change `validateProposeHypothesisState` or the `shouldMarkHypothesisCoordinatesTested` predicate.

- [ ] **Step 4: Run tests to verify they pass**

Run: `OBSIDRA_PG_DSN=... go test ./db/ -run 'Hypothesis|TestCloseReopen' -v -count=1 && go test ./agent/ -run 'Hypothesis' -count=1 && go build ./...`
Expected: PASS (existing `agent/hypothesis_guard_test.go` and `db/hypothesis_lifecycle_test.go` untouched expectations pass; `clean_negative` closes refuted; blocked does not mark coordinates).

- [ ] **Step 5: Commit**

```bash
git add db/canonical_hunting.go db/hypothesis_lifecycle_test.go
git commit -m "fix(hypotheses): finding_filed closes confirmed; clear cause on reopen"
```

---

### Task 2: Restore Loop-B lesson extraction trigger

**Files:**
- Modify: `db/findings.go` (`SetFindingStatus`, ~864–900), `db/notification.go` (`SetFindingStatusTx`, ~514–575), `db/finding_retests.go` (`RecordFindingRetestResult` finalize, ~218–255)
- Test: new `db/lessons_trigger_test.go`

**Interfaces:**
- Consumes: `syncLessonsForFindingTx(ctx, tx, findingID)` and `ExtractLessonsForTaskTx(ctx, tx, taskID)` (`db/lessons.go:143-160,498-516`), `AddFinding` test helper, `CreateFindingRetest`/`RecordFindingRetestResult`, `lessonSyncTxTestHook` (db test hook already declared for forced failures — find its declaration in `db/` and use it; restore nil in cleanup).
- Produces: every finding status change commits lesson extraction in the same transaction; every completed retest verdict commits extraction in the same transaction. No new public function.

Wiring points (exact):
1. `SetFindingStatus` (`db/findings.go`): inside its transaction after the guarded `UPDATE findings SET status=...` succeeds and `status != current`, call `syncLessonsForFindingTx(context.Background(), tx, id)`; on error return it (rolls back status change).
2. `SetFindingStatusTx` (`db/notification.go`): only when `changed == true`, after the guarded `UPDATE findings SET status=$2` and before recording the notification event, call `syncLessonsForFindingTx(ctx, tx, id)`; error aborts the transaction (same contract as a failed event write: status must not land without the lesson update).
3. `RecordFindingRetestResult` (`db/finding_retests.go`): after the retest row update and after the optional `SetFindingStatusTx(..., FindingFixed)` call, when `finalStatus == "completed"`, call `syncLessonsForFindingTx(context.Background(), tx, findingID)`; error aborts.
4. Do not wire deletion paths in this task; note in commit message that finding deletion extraction remains follow-up.

- [ ] **Step 1: Write the failing tests**

In `db/lessons_trigger_test.go`, using `openScratchDB(t, "_lessons_trig")`:

```go
func TestFindingStatusChangeExtractsLesson(t *testing.T) {
    // task := d.CreateTask(...); findingID, _ := d.AddFinding(task.ID, task.ExplorationID, "idor", "lesson trigger finding", "high", "cross-tenant read", "evidence", "worker", nil)
    // d.SetFindingStatusWithNotify(ctx, findingID, "confirmed") → succeeds
    // count rsi_lessons rows joined rsi_lesson_evidence source_kind='finding' source_id=findingID: exactly 1, kind='positive'
    // repeat SetFindingStatusWithNotify(ctx, findingID, "confirmed") → no error, still 1 lesson (idempotent, no duplicate)
    // d.SetFindingStatusWithNotify(ctx, findingID, "false_positive") → positive lesson evidence withdrawn; negative lesson row exists
}
func TestRetestFixedExtractsCautionAndStatus(t *testing.T) {
    // task + finding with AddFinding (status confirmed) → CreateFindingRetest → StartFindingRetest → RecordFindingRetestResult(convID, "fixed", "still exploitable?", "evidence")
    // finding status becomes 'fixed'; a caution lesson for the task exists via source_kind='retest'
}
func TestLessonTriggerRollsBackWithStatus(t *testing.T) {
    // set lessonSyncTxTestHook to return errors.New("boom"); defer clear
    // SetFindingStatusWithNotify(ctx, findingID, "confirmed") returns error; finding.status unchanged; no lesson rows
}
```

If `ExtractLessonsForTaskTx` needs a company/category scope that an unscoped task lacks, set task category or rely on the single/zero-company path (`write := len(companyIDs) <= 1` permits writing); assert what the query actually produces rather than assuming.

- [ ] **Step 2: Run tests to verify they fail**

Run: `OBSIDRA_PG_DSN=... go test ./db/ -run 'TestFindingStatusChangeExtractsLesson|TestRetestFixedExtractsCautionAndStatus|TestLessonTriggerRollsBackWithStatus' -v -count=1`
Expected: FAIL (no lessons created / no hook invocation).

- [ ] **Step 3: Implement the three call sites**

Watch for: `SetFindingStatus` returns `(int64, error)` where the first value is found rows? Match its existing return convention exactly; keep `current != status` guard before sync. `SetFindingStatusTx` is called by `SetFindingStatusWithNotify` inside `WithEvidenceTx`; the same tx must be passed (never `d.DB`). `RecordFindingRetestResult` computes `finalStatus` from the `RETURNING status,verdict`; sync only on `"completed"`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `OBSIDRA_PG_DSN=... go test ./db/ -run 'Lesson|FindingRetest|FindingStatus' -count=1 && OBSIDRA_PG_DSN=... go test ./server/ -run 'Lesson|Retest' -count=1 && go build ./...`
Expected: PASS. If any existing notification/retest test breaks, the error path is likely a rollback expectation — fix the ordering, not the test.

- [ ] **Step 5: Commit**

```bash
git add db/findings.go db/notification.go db/finding_retests.go db/lessons_trigger_test.go
git commit -m "fix(lessons): re-wire Loop-B extraction into status and retest transitions"
```

---

### Task 3: Skill visibility in worker auto-routing

**Files:**
- Modify: `agent/skill_router.go` (`SelectSkillsForIntent` / `routeWorkerSkillsBlock` ~241,323), `agent/worker.go` (fields ~61–110, setter near other setters, prompt call ~743), `server/task_llm.go` (~1003 worker construction)
- Test: new `agent/skill_router_visibility_test.go`

**Interfaces:**
- Consumes: `routeWorkerSkillsBlock(intent *db.Node) string` (make internal helper take visibility), `AgentSkillNames(agentID int64) ([]string, error)` (`db/config.go`), `GetAgentByKey("worker")`.
- Produces:
  - `func filterVisibleSkills(slugs []string, visible map[string]bool) []string` — nil map returns `slugs` unchanged; non-nil map keeps only `visible[slug]`.
  - `routeWorkerSkillsBlock(intent *db.Node, visible map[string]bool) string` — applies `filterVisibleSkills` to the resolved candidate slugs; if none remain, returns `""` (no skill digest block). Keep the rest of the function unchanged.
  - `func (w *Worker) SetVisibleSkills(names []string)` — nil slice ⇒ field stays `nil` (unrestricted); non-nil slice (including empty) ⇒ `map[string]bool` with exactly those names.
  - Server helper in `server/task_llm.go`: after `agent.NewWorker(...)` at ~1003, look up worker agent `GetAgentByKey("worker")`; if found, call `names, err := s.m.pg.AgentSkillNames(a.ID)` and on success `wk.SetVisibleSkills(names)`; on lookup/read error log `[skills] worker visibility load failed: ...` and leave nil (legacy behavior).

- [ ] **Step 1: Write the failing tests**

In `agent/skill_router_visibility_test.go` (package `agent`; reuse setter/env patterns from `agent/skill_router_test.go`):

```go
func TestFilterVisibleSkills(t *testing.T) {
    // nil visible → unchanged order
    // map{"a":true,"c":true} on ["a","b","c"] → ["a","c"]
    // empty non-nil map → nil
}
func TestRouteWorkerSkillsBlockHonoursVisibility(t *testing.T) {
    // intent payload {"summary":"idor cross-tenant id","ev":{"class":"idor"}} as in existing router tests
    // visible := map[string]bool{} // nothing enabled ⇒ routeWorkerSkillsBlock(..., visible) == ""
    // visible with first expected slug ⇒ block contains that skill's name/anchor and not others
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./agent/ -run 'TestFilterVisibleSkills|TestRouteWorkerSkillsBlockHonoursVisibility' -v -count=1`
Expected: FAIL (undefined `filterVisibleSkills`; signature/visibility not applied).

- [ ] **Step 3: Implement**

- Add private `visibleSkills map[string]bool` to `Worker` next to `lessonsBlock`; add setter.
- Change `routeWorkerSkillsBlock` signature and its single call site at `agent/worker.go:743` to pass `w.visibleSkills`.
- Insert `slugs = filterVisibleSkills(slugs, visible)` after `SelectSkillsForIntent(...)` inside `routeWorkerSkillsBlock`; when `len(slugs) == 0` return `""` before digest assembly (keep chaining-discipline prose only if it already lives after selection AND only when at least one skill remains — match current behavior for unrestricted by returning the same output for nil map, verified by existing `TestSkillRouterMatchesRealSkillsOnDisk`).
- Wire `task_llm.go` as specified; do not change `Skill()`-tool visibility path (`server/assembly.go`) or `skill_enablement.go`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./agent/ -run 'SkillRouter|SkillRoute|TestFilterVisibleSkills|TestRouteWorkerSkillsBlockHonoursVisibility' -count=1 && go test ./server/ -run 'Skill' -count=1 && go build ./...`
Expected: PASS (existing router tests pass because nil default is unrestricted; new tests prove disabled skills are filtered).

- [ ] **Step 5: Commit**

```bash
git add agent/skill_router.go agent/worker.go agent/skill_router_visibility_test.go server/task_llm.go
git commit -m "fix(skills): honour agent skill visibility in worker auto-routing"
```

---

### Task 4: Schema v61 — evolution registry and capability snapshots

**Files:**
- Modify: `db/schema.sql` (append after `task_guard_policy` block at EOF), `db/migrate.go:30` (`schemaVersion` 60 → 61 + comment)
- Create: `db/rsi_evolution_test.go` (schema contract test first)
- (created in Task 5): `db/rsi_evolution.go`

**Interfaces:**
- Produces tables: `rsi_strategy_candidates` and `rsi_capability_snapshots` (columns below), used by Tasks 5–7.

```sql
CREATE TABLE IF NOT EXISTS rsi_strategy_candidates (
    id             BIGSERIAL PRIMARY KEY,
    title          TEXT NOT NULL,
    target         TEXT NOT NULL,  -- planner-prompt | worker-prompt | skill:<name> | tool-guidance:<name>
    hypothesis     TEXT NOT NULL,  -- capability-gap explanation this candidate addresses
    patch          JSONB NOT NULL DEFAULT '{}'::jsonb,  -- described change; stored, never applied
    status         TEXT NOT NULL DEFAULT 'proposed'
                   CHECK (status IN ('proposed','benchmarked','shadow','promoted','rejected','rolled_back')),
    benchmark_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    benchmark_notes TEXT NOT NULL DEFAULT '',
    created_by     TEXT NOT NULL DEFAULT '',
    decided_by     TEXT NOT NULL DEFAULT '',
    decision_note  TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_rsi_candidates_pending_title
    ON rsi_strategy_candidates(title) WHERE status = 'proposed';
CREATE INDEX IF NOT EXISTS idx_rsi_candidates_status
    ON rsi_strategy_candidates(status, created_at DESC);
DROP TRIGGER IF EXISTS trg_rsi_strategy_candidates_upd ON rsi_strategy_candidates;
CREATE TRIGGER trg_rsi_strategy_candidates_upd BEFORE UPDATE ON rsi_strategy_candidates
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS rsi_capability_snapshots (
    id           BIGSERIAL PRIMARY KEY,
    window_start TIMESTAMPTZ NOT NULL,
    window_end   TIMESTAMPTZ NOT NULL,
    generated_by TEXT NOT NULL DEFAULT '',
    metrics      JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (window_end > window_start)
);
CREATE INDEX IF NOT EXISTS idx_rsi_capability_snapshots_created
    ON rsi_capability_snapshots(created_at DESC);
```

- [ ] **Step 1: Write the failing schema contract test**

`TestRSIEvolutionSchemaV61Contract` in `db/rsi_evolution_test.go`: `d := openScratchDB(t, "_rsi_schema")`; assert `schemaVersion == 61` (or just table existence + CHECK behavior), insert a candidate with `status='bogus'` fails CHECK, insert snapshot with `window_end <= window_start` fails CHECK, and `uq_rsi_candidates_pending_title` rejects a second pending row with the same title.

- [ ] **Step 2: Run test to verify it fails**

Run: `OBSIDRA_PG_DSN=... go test ./db/ -run TestRSIEvolutionSchemaV61Contract -v -count=1`
Expected: FAIL (`relation "rsi_strategy_candidates" does not exist`).

- [ ] **Step 3: Append DDL and bump schema version**

Append the SQL above to `db/schema.sql`; change `const schemaVersion = 60` to `61` with comment `61: rsi_strategy_candidates + rsi_capability_snapshots (RSI evolution registry + capability snapshot, shadow-only)`.

- [ ] **Step 4: Run test to verify it passes**

Run: `OBSIDRA_PG_DSN=... go test ./db/ -run TestRSIEvolutionSchemaV61Contract -v -count=1 && OBSIDRA_PG_DSN=... go test ./db/ -run 'TestSchema|TestMigrate|TestDreamerSchemaV55Contract' -count=1 && go build ./...`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add db/schema.sql db/migrate.go db/rsi_evolution_test.go
git commit -m "feat(db): schema v61 RSI evolution registry and capability snapshots"
```

---

### Task 5: Candidate registry DB APIs

**Files:**
- Create: `db/rsi_evolution.go` (candidate half)
- Test: `db/rsi_evolution_test.go` (extend)

**Interfaces:**

```go
type StrategyCandidate struct {
    ID             int64           `json:"id"`
    Title          string          `json:"title"`
    Target         string          `json:"target"`
    Hypothesis     string          `json:"hypothesis"`
    Patch          json.RawMessage `json:"patch"`
    Status         string          `json:"status"`
    BenchmarkRefs  json.RawMessage `json:"benchmark_refs"`
    BenchmarkNotes string          `json:"benchmark_notes"`
    CreatedBy      string          `json:"created_by"`
    DecidedBy      string          `json:"decided_by"`
    DecisionNote   string          `json:"decision_note"`
    CreatedAt      time.Time       `json:"created_at"`
    UpdatedAt      time.Time       `json:"updated_at"`
}

var ErrInvalidCandidateTransition = errors.New("invalid strategy candidate transition")

func validateStrategyCandidate(c *StrategyCandidate) error
func (d *DB) InsertStrategyCandidate(ctx context.Context, c StrategyCandidate) (id int64, inserted bool, err error)
func (d *DB) ListStrategyCandidates(ctx context.Context, status string, limit int) ([]StrategyCandidate, error)
func (d *DB) TransitionStrategyCandidate(ctx context.Context, id int64, to, decidedBy, note string) error
```

- Validation: trimmed `title` 1..200 chars, non-empty `target`/`hypothesis` (≤2000 chars each), `patch` valid JSON object ≤64 KiB (empty → `{}`), `benchmark_refs` valid JSON array ≤64 KiB (empty → `[]`), caller cannot set `Status` (force `proposed` on insert), `created_by` trimmed ≤120.
- Insert: `INSERT ... ON CONFLICT (title) WHERE status='proposed' DO NOTHING RETURNING id`; when no row returned (`sql.ErrNoRows`), look up the existing pending row by title and return `(id, false, nil)`. Return `inserted=true` on new.
- Transitions (exhaustive): `proposed→benchmarked`, `proposed→rejected`, `benchmarked→shadow`, `benchmarked→rejected`, `shadow→promoted`, `shadow→rejected`, `promoted→rolled_back`. Anything else, including same-state and terminal exits, returns an error wrapping `ErrInvalidCandidateTransition` with from/to. `decidedBy` required trimmed non-empty for every transition; `note` trimmed (optional, ≤2000). `UPDATE ... WHERE id=$1 AND status=$from`; if 0 rows, load row to distinguish not-found vs illegal transition (missing row → plain `fmt.Errorf("strategy candidate #%d not found", id)`). Sets `decided_by`, `decision_note`, `status`, trigger updates `updated_at`.

- [ ] **Step 1: Write failing tests** (`TestStrategyCandidateRegistry`): insert→duplicate pending title returns same id + `inserted=false`; invalid candidate (empty hypothesis, oversized patch) errors; walk `proposed→benchmarked→shadow→promoted→rolled_back` storing `decided_by`/`note`; each illegal move returns `ErrInvalidCandidateTransition` (e.g. `proposed→promoted`, `proposed→shadow`); terminal `rejected` row can be re-inserted with same title as new pending (different id); `ListStrategyCandidates(ctx, "", 50)` newest first and `status="shadow"` filter.
- [ ] **Step 2: Run to fail** — `OBSIDRA_PG_DSN=... go test ./db/ -run TestStrategyCandidateRegistry -v -count=1` → FAIL (undefined symbols).
- [ ] **Step 3: Implement `db/rsi_evolution.go`** per interfaces, following `db/legislation.go` scan/dedupe style; use `set_updated_at` trigger so no manual `updated_at` write is needed.
- [ ] **Step 4: Run to pass** — `OBSIDRA_PG_DSN=... go test ./db/ -run 'TestStrategyCandidate|TestRSIEvolutionSchema' -count=1 && go build ./...` → PASS.
- [ ] **Step 5: Commit** — `git add db/rsi_evolution.go db/rsi_evolution_test.go && git commit -m "feat(db): strategy candidate registry with guarded lifecycle"`.

---

### Task 6: Capability snapshot with calibration

**Files:**
- Modify: `db/rsi_evolution.go` (snapshot half)
- Test: `db/rsi_evolution_test.go` (extend)

**Interfaces:**

```go
type CapabilityMetrics struct {
    TasksCreated             int                      `json:"tasks_created"`
    TasksByStatus            map[string]int           `json:"tasks_by_status"`
    FindingsCreated          int                      `json:"findings_created"`
    FindingsByVerification   map[string]int           `json:"findings_by_verification"`
    FindingsBySeverity       map[string]int           `json:"findings_by_severity"`
    HypothesesCreated        int                      `json:"hypotheses_created"`
    HypothesesByState        map[string]int           `json:"hypotheses_by_state"`
    HypothesesClosed         int                      `json:"hypotheses_closed"`
    HypothesesWithSiblings   int                      `json:"hypotheses_with_siblings"` // parent intents with >1 child hyp
    IntentsWithHypotheses    int                      `json:"intents_with_hypotheses"`
    Calibration              CalibrationMetrics       `json:"calibration"`
    LessonsCreated           int                      `json:"lessons_created"`
    LessonUsage              map[string]int           `json:"lesson_usage"` // by mode
    SkillCalls               int                      `json:"skill_calls"`
    TopSkills                map[string]int           `json:"top_skills"` // max 5, descending count
    LLMCalls                 int                      `json:"llm_calls"`
    LLMCostUSD               float64                  `json:"llm_cost_usd"`
    LLMInputTokens           int64                    `json:"llm_input_tokens"`
    LLMOutputTokens          int64                    `json:"llm_output_tokens"`
}

type CalibrationMetrics struct {
    Scored int                 `json:"scored"` // confirmed + refuted hypotheses closed in window
    Brier  *float64            `json:"brier"`  // null when Scored == 0
    Bins   map[string]BinStats `json:"bins"`
}
type BinStats struct {
    N              int     `json:"n"`
    MeanConfidence float64 `json:"mean_confidence"`
    OutcomeRate    float64 `json:"outcome_rate"`
}

type CapabilitySnapshot struct {
    ID          int64           `json:"id"`
    WindowStart time.Time       `json:"window_start"`
    WindowEnd   time.Time       `json:"window_end"`
    GeneratedBy string          `json:"generated_by"`
    Metrics     json.RawMessage `json:"metrics"` // marshaled CapabilityMetrics
    CreatedAt   time.Time       `json:"created_at"`
}

func (d *DB) ComputeCapabilitySnapshot(ctx context.Context, from, to time.Time, generatedBy string) (CapabilityMetrics, error)
func (d *DB) InsertCapabilitySnapshot(ctx context.Context, windowStart, windowEnd time.Time, generatedBy string, m CapabilityMetrics) (int64, error)
func (d *DB) ListCapabilitySnapshots(ctx context.Context, limit int) ([]CapabilitySnapshot, error)
```

Metric definitions (exact, all in one read-only transaction `BeginTx(ctx, &sql.TxOptions{ReadOnly:true})`):
- Window is half-open `[from, to)`; reject `!to.After(from)`.
- Creation counts use `created_at >= $1 AND created_at < $2`: tasks (by `status`), findings (by `verification_status`, `severity`), hypotheses (by `state`); `hypotheses_closed` additionally restricted to `state IN ('confirmed','refuted','blocked')`.
- `intents_with_hypotheses` = `count(DISTINCT parent_intent_id)` over hypotheses with non-null parent intent; `hypotheses_with_siblings` = count of parent intents having >1 hypothesis. (No window restriction on this pair: sibling structure is a property of the graph; state in a comment.)
- Calibration cohort: hypotheses with `state IN ('confirmed','refuted') AND updated_at >= $1 AND updated_at < $2`. Outcome: `confirmed=1`, `refuted=0` (blocked and non-terminal excluded; stale `terminal_cause` irrelevant — filter on state). `Brier = mean((confidence - outcome)^2)`; `Scored` = cohort size; `Brier=nil` if 0. Bins named `"0.0-0.2"`, `"0.2-0.4"`, `"0.4-0.6"`, `"0.6-0.8"`, `"0.8-1.0"`: bucket by first upper bound `>= confidence`, last includes 1.0; only non-empty bins present; each has N, mean confidence, outcome rate (means of 0 or 1, rounded to 4 decimals to stabilize JSON comparisons; compute in Go from the cohort rows — one query).
- `lessons_created`: `rsi_lessons` `created_at` window; `lesson_usage`: `rsi_lesson_usage` `shown_at` window grouped by `mode`.
- `skill_calls`: `skill_usage` `ts` window; `top_skills` top 5 by count desc then skill asc.
- `llm_usage`: `ts` window → count, `COALESCE(SUM(cost_usd),0)`, `SUM(input_tokens)`, `SUM(output_tokens)`; round cost to 6 decimals at marshal time? Keep raw numeric rounded to 6 to avoid float drift in JSON (document in code).
- Maps are non-nil even when empty: marshal `{}` not `null` (initialize maps).

- [ ] **Step 1: Write failing tests** (`TestComputeCapabilitySnapshot`):
  - Empty scratch DB / empty window → all zeros, `Calibration.Scored==0`, `Brier==nil`, maps non-nil and empty; JSON marshals with `"brier":null` and no `NaN`.
  - Seed in window: a task; a finding confirmed verified + another false_positive; hypotheses: one `finding_filed` closed via Task 1 path at confidence 0.8 → `confirmed`, one refuted at confidence 0.2, one blocked at confidence 0.9 (excluded from calibration), one proposed (excluded); expect `HypothesesClosed==2`, `Scored==2`, `Brier == ((0.8-1)^2 + (0.2-0)^2)/2 == 0.04`, bins `"0.8-1.0"` N=1 outcome 1, `"0.2-0.4"` N=1 outcome 0; verify boundary confidence 0.2 → bucket `"0.2-0.4"`, confidence 1.0 → `"0.8-1.0"`.
  - Window boundary: entity created at `from` included, at `to` excluded (insert rows with explicit timestamps via `d.Exec`); inverted window returns error; `ListCapabilitySnapshots` newest first.
- [ ] **Step 2: Run to fail** — `OBSIDRA_PG_DSN=... go test ./db/ -run 'TestComputeCapabilitySnapshot|TestCapabilitySnapshotWindow' -v -count=1` → FAIL.
- [ ] **Step 3: Implement** — query helpers in `db/rsi_evolution.go`; one Go helper `computeCalibration(cohort []struct{conf float64; confirmed bool}) CalibrationMetrics`; round to 4 decimals; marshal metrics in `InsertCapabilitySnapshot`.
- [ ] **Step 4: Run to pass** — `OBSIDRA_PG_DSN=... go test ./db/ -run 'TestComputeCapability|TestCapabilitySnapshot|TestStrategyCandidate|TestRSIEvolution' -count=1` → PASS. (Task 2's trigger means closing findings may create lessons — assert only what's specified; avoid brittle exact lesson counts where not central.)
- [ ] **Step 5: Commit** — `git add db/rsi_evolution.go db/rsi_evolution_test.go && git commit -m "feat(db): capability snapshot with Brier/binned calibration"`.

---

### Task 7: HTTP surfaces (read/record only)

**Files:**
- Create: `server/rsi_evolution.go`
- Modify: `server/server.go` (register next to lessons routes ~1191–1192)
- Test: `server/rsi_evolution_test.go`

**Interfaces:**

- `GET /api/rsi/capability?limit=` → `{"snapshots":[...]}` newest first (default 10, clamp 1..100). Without DB: 503.
- `POST /api/rsi/capability/snapshot` body `{"days":30,"generated_by":"..."}` → default days 30, clamp 1..365; `window_end=now`, `window_start=now-days`; computes + inserts; responds `{"snapshot":{...}, "metrics":{...}}` (201). Body ≤64 KiB.
- `GET /api/rsi/candidates?status=&limit=` → `{"candidates":[...]}`; empty status = all; invalid status → 400; limit default 50 clamp 1..200.
- `POST /api/rsi/candidates` body `{title,target,hypothesis,patch,created_by}` → status forced `proposed`; responds `{"id":N,"inserted":bool}` (200; 400 on validation; body ≤256 KiB for patch).
- `POST /api/rsi/candidates/{id}/transition` body `{to,decided_by,note}` → 400 on invalid transition (`ErrInvalidCandidateTransition` or missing `decided_by`), 404 on not-found; 200 `{"ok":true,"id":N,"status":to}`. No other side effects.

Validation lives in handlers only for JSON decode/limits/allowed status values; DB layer re-validates. Use `writeJSON`/`writeErr` style and `io.LimitReader` as in `server/lessons.go`. Do not add any callers in `agent/` or elsewhere in `server/`.

- [ ] **Step 1: Write failing tests** (`server/rsi_evolution_test.go`, no live DB required): build a `Server{}` or use handler method directly with `httptest` — handler tests for pure validation (invalid status filter 400; transition missing `decided_by` 400; create missing `hypothesis` 400; snapshot `days` clamp path — if the handler needs DB, separate validation helper functions like `parseCandidateInput` / `parseSnapshotRequest` and test those; DB-backed happy paths are covered by Tasks 5–6).
- [ ] **Step 2: Run to fail** — `go test ./server/ -run 'RSI|Rsi' -v -count=1` → FAIL.
- [ ] **Step 3: Implement handlers** + register the five routes in `server/server.go` next to `GET /api/tasks/{id}/lessons`; expose helper `egressScope...`-independent validation functions. Ensure auth middleware applies (all `/api/` routes already gated by server mux middleware — verify pattern in `server/server.go`; register in the same block as lessons).
- [ ] **Step 4: Run to pass** — `go test ./server/ -run 'RSI|Rsi|Lesson' -count=1 && go build ./...` → PASS.
- [ ] **Step 5: Commit** — `git add server/rsi_evolution.go server/rsi_evolution_test.go server/server.go && git commit -m "feat(server): shadow-only RSI capability and candidate endpoints"`.

---

### Task 8: Bookkeeping, non-consumer invariant, docs

**Files:**
- Modify: `docs/rsi-lessons.md` (Loop C status line/paragraph only)
- Modify: `docs/rsi-blueprint-assessment.md` (add a short "Implementation status" section or date note that Tasks 1–7 are planned; update only after implementation is verified — mark Slice status truthfully, not "done" before the code lands)
- No production code changes.

**Interfaces:** consumes Tasks 1–7; produces accurate documentation and a verification note.

- [ ] **Step 1: Update docs**

In `docs/rsi-lessons.md`, amend only the Loop C table row and add one paragraph:

> **Update 2026-12-16:** Slice 1 now provides a shadow-only capability
> snapshot and strategy-candidate registry (`rsi_capability_snapshots`,
> `rsi_strategy_candidates`, `db/rsi_evolution.go`, `server/rsi_evolution.go`,
> plan `docs/superpowers/plans/2026-12-16-rsi-phase5-foundation.md`). No
> candidate is generated, benchmarked, shadowed, promoted, or applied
> automatically; there is still no code path that changes prompts, skills, or
> settings from the registry.

In the assessment, add a dated status note pointing at the plan and the three
measurement fixes; do not claim verification results that weren't recorded.

- [ ] **Step 2: Verify no consumer and no side effects**

```bash
grep -rn "rsi_strategy_candidates\|ComputeCapabilitySnapshot\|InsertStrategyCandidate\|TransitionStrategyCandidate\|rsi_capability_snapshots" --include='*.go' . | grep -vE "db/rsi_evolution|server/rsi_evolution|db/rsi_evolution_test|server/rsi_evolution_test"
# expect: no output (no agent/planner/worker/guard consumer)
git diff --stat <base>..HEAD
# expected files only: Task 1–8 file lists; no guard/, requestpolicy/, egress/, scope, approval files changed.
```

- [ ] **Step 3: Run full targeted regression**

```bash
gofmt -l db/canonical_hunting.go db/findings.go db/notification.go db/finding_retests.go db/rsi_evolution.go server/rsi_evolution.go agent/skill_router.go agent/worker.go server/task_llm.go
go build ./...
go test ./db/ ./agent/ ./server/ -run 'Hypothesis|Lesson|Skill|Retest|RSI|Rsi|Capability|Candidate' -count=1
```

(DB-backed tests need `OBSIDRA_PG_DSN`; without it they skip — record which ran and which skipped in the commit message or final report.)

- [ ] **Step 4: Commit**

```bash
git add docs/rsi-lessons.md docs/rsi-blueprint-assessment.md
git commit -m "docs(rsi): record Phase 5 foundation slice and measurement repairs"
```

---

## Self-Review

- **Spec coverage:** assessment G1 → Task 2; G2 → Task 1; G4 → Task 3; G3 + G10 → Tasks 4–7; §13 metrics → Task 6 (funnel, calibration Brier/bins, lesson usage, skill calls, spend). G5–G9, G11–G12 remain S4/S5/backlog by design (not in this slice).
- **No apply path:** Tasks 4–7 are storage/read/record; Task 8 Step 2 greps for consumers. The only status writers are the transition HTTP handler (human/operator caller) and DB layer invoked from it; `promoted` remains inert.
- **Open risks to check at execution:** (1) calling `syncLessonsForFindingTx` inside `SetFindingStatus`'s transaction requires the tx to be visible to the helper — helper accepts `*sql.Tx`, pass it, do not call `d.ExtractLessonsForTask` (would deadlock on single-conn test DBs). (2) `SetFindingStatusTx` may already be called from retest finalize inside a tx that later updates the retest row — notify event ordering must stay before/after per existing tests; run `server` retest tests. (3) `routeWorkerSkillsBlock` may emit non-skill chaining text when zero slugs — Task 3 defines zero-slug output as `""`; if existing tests expect chaining text regardless, scope the filter only to skill selection and preserve the fixed text (decide by reading `agent/skill_router.go:323-360` during Task 3; existing suite is the check). (4) Skill visibility lookup in `task_llm.go` runs at worker build; verify whether `agentsForTask` rebuilds per task and whether `Sortable`/cache would hold an old map — if workers are cached, load visibility per run inside `Worker` prompt build via a resolver callback instead of snapshotting at construction (mirror `injectConstraints` per-run resolver).
- **Review Focus coverage:** every listed input/failure has a named test in its owning task.
