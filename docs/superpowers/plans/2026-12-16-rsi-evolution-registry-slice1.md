# RSI Evolution Registry + Capability Snapshot (Slice 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the shadow-only foundation of the Evolution Plane: a capability
snapshot aggregating existing research metrics, and a versioned registry of
strategy candidates with a governed lifecycle — with no apply path to prompts,
skills, or any production configuration.

**Architecture:** Additive schema (v61) + one new `db` file following the
legislation-proposals pattern (validate → insert with pending-title dedupe →
explicit reviewed transitions) + thin HTTP handlers next to the lessons
routes. Snapshot metrics are computed by SQL aggregation over tables that
already exist (`findings`, `hypotheses`, `skill_usage`, `llm_usage`, `tasks`).

**Tech Stack:** Go, PostgreSQL (idempotent `db/schema.sql` + `schemaVersion`
bump per `db/migrate.go` rules), existing server mux registration.

**Spec:** `docs/rsi-blueprint-assessment.md` (Slice S1) and
`docs/rsi-lessons.md` Loop-C contract. Blueprint §§7, 13, 15 (Phase 5).

## Global Constraints

- Shadow-only: this slice must not change any prompt, skill, setting, or
  planner/worker behavior. There is deliberately **no apply path**.
- Status transitions are explicit and recorded LOUDLY: `proposed →
  benchmarked → shadow → promoted | rejected`, plus `promoted → rolled_back`.
  `promoted` records a human decision only; nothing consumes it yet.
- Every candidate requires `title`, `target`, `hypothesis`; `patch` is a
  JSON description of the proposed change (stored, never executed/applied).
- Schema change requires bumping `schemaVersion` in `db/migrate.go` (60 → 61)
  with a comment in the existing style, per that file's rules — even though
  the tables are `CREATE TABLE IF NOT EXISTS`.
- Pending-title dedupe mirrors `legislation_proposals`
  (`uq_legislation_pending_title` partial unique index).
- DB tests follow the existing `testDSN(t)` skip pattern in `db/*_test.go`.

## Review Focus

- Empty database window: snapshot over a window with zero findings/
  hypotheses must produce zeros, not division-by-zero or NULL metrics.
- Duplicate pending candidate title (race): second insert returns the
  existing row's ID with `inserted=false`, never a unique-violation error.
- Illegal transitions (`proposed → promoted`, `rejected → shadow`,
  `rolled_back → shadow`) must be rejected with a typed error.
- Oversized `patch`/`metrics` JSON (> 64 KiB) rejected at validation, not truncated.
- Inverted snapshot window (`from >= to`) rejected before aggregation.

---

### Task 1: Schema v61 — evolution tables

**Files:**
- Modify: `db/schema.sql` (append at end, after `task_guard_policy`)
- Modify: `db/migrate.go:30` (`schemaVersion = 60` → `61` + comment)
- Test: `db/rsi_evolution_test.go` (created in Task 2; schema contract test here)

**Interfaces:**
- Consumes: nothing.
- Produces: tables `rsi_strategy_candidates`, `rsi_capability_snapshots` used by Tasks 2–3.

- [ ] **Step 1: Write the failing schema contract test**

In `db/rsi_evolution_test.go`, add `TestRSIEvolutionSchemaV61Contract`
(pattern after `TestDreamerSchemaV55Contract`): open via `testDSN(t)`, then
assert both tables exist with the columns below and the status CHECK rejects
`'bogus'`.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./db/ -run TestRSIEvolutionSchemaV61Contract -v -count=1`
Expected: FAIL (tables missing) with a local Postgres DSN exported, or SKIP
without one — if SKIP, export `OBSIDRA_PG_DSN` from local `.env` before proceeding.

- [ ] **Step 3: Append DDL to `db/schema.sql`**

```sql
-- RSI evolution registry (Slice 1, shadow-only): strategy candidates are
-- versioned proposals with a governed lifecycle; nothing in this table is
-- ever applied automatically (docs/rsi-lessons.md Loop-C contract).
CREATE TABLE IF NOT EXISTS rsi_strategy_candidates (
    id             BIGSERIAL PRIMARY KEY,
    title          TEXT NOT NULL,
    target         TEXT NOT NULL,  -- planner-prompt | worker-prompt | skill:<name> | tool-guidance:<name>
    hypothesis     TEXT NOT NULL,  -- capability-gap explanation the candidate addresses
    patch          JSONB NOT NULL DEFAULT '{}',  -- described change; stored, never applied by this slice
    status         TEXT NOT NULL DEFAULT 'proposed'
                   CHECK (status IN ('proposed','benchmarked','shadow','promoted','rejected','rolled_back')),
    benchmark_refs JSONB NOT NULL DEFAULT '[]',  -- bench run ids / evaluator report refs (Slice 2)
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

-- Capability snapshots: point-in-time aggregates over existing research
-- tables (Slice 1). Metrics are JSON by design; keys are defined by
-- ComputeCapabilitySnapshot in db/rsi_evolution.go.
CREATE TABLE IF NOT EXISTS rsi_capability_snapshots (
    id           BIGSERIAL PRIMARY KEY,
    window_start TIMESTAMPTZ NOT NULL,
    window_end   TIMESTAMPTZ NOT NULL,
    generated_by TEXT NOT NULL DEFAULT '',
    metrics      JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (window_end > window_start)
);
```

Bump `schemaVersion` to 61 with comment:
`61: rsi_strategy_candidates + rsi_capability_snapshots (RSI evolution registry, shadow-only)`.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./db/ -run TestRSIEvolutionSchemaV61Contract -v -count=1`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add db/schema.sql db/migrate.go db/rsi_evolution_test.go
git commit -m "feat(db): RSI evolution registry schema v61 (shadow-only)"
```

---

### Task 2: DB layer — candidates, transitions, capability snapshot

**Files:**
- Create: `db/rsi_evolution.go`
- Test: `db/rsi_evolution_test.go` (extend)

**Interfaces:**

```go
type StrategyCandidate struct {
    ID            int64           `json:"id"`
    Title         string          `json:"title"`
    Target        string          `json:"target"`
    Hypothesis    string          `json:"hypothesis"`
    Patch         json.RawMessage `json:"patch"`
    Status        string          `json:"status"`
    BenchmarkRefs json.RawMessage `json:"benchmark_refs"`
    CreatedBy     string          `json:"created_by"`
    DecidedBy     string          `json:"decided_by"`
    DecisionNote  string          `json:"decision_note"`
    CreatedAt     time.Time       `json:"created_at"`
    UpdatedAt     time.Time       `json:"updated_at"`
}

var ErrInvalidCandidateTransition = errors.New(...) // wrapped with from/to detail

func validateStrategyCandidate(c *StrategyCandidate) error
func (d *DB) InsertStrategyCandidate(ctx context.Context, c StrategyCandidate) (id int64, inserted bool, err error)
func (d *DB) ListStrategyCandidates(ctx context.Context, status string, limit int) ([]StrategyCandidate, error)
func (d *DB) TransitionStrategyCandidate(ctx context.Context, id int64, to, decidedBy, note string) error

type CapabilitySnapshot struct {
    ID          int64           `json:"id"`
    WindowStart time.Time       `json:"window_start"`
    WindowEnd   time.Time       `json:"window_end"`
    GeneratedBy string          `json:"generated_by"`
    Metrics     json.RawMessage `json:"metrics"`
    CreatedAt   time.Time       `json:"created_at"`
}
func (d *DB) ComputeCapabilitySnapshot(ctx context.Context, from, to time.Time, generatedBy string) (CapabilitySnapshot, error)
func (d *DB) InsertCapabilitySnapshot(ctx context.Context, s CapabilitySnapshot) (int64, error)
func (d *DB) ListCapabilitySnapshots(ctx context.Context, limit int) ([]CapabilitySnapshot, error)
```

Allowed transitions (exhaustive): `proposed→benchmarked|rejected`,
`benchmarked→shadow|rejected`, `shadow→promoted|rejected`,
`promoted→rolled_back`. Transitions stamp `decided_by`/`decision_note` and
require non-empty `decidedBy`.

Snapshot metric keys (exact, computed over `[from,to)`):
`tasks_total`, `findings_total`, `findings_verified`
(`verification_status='verified'`), `findings_rejected`,
`hypotheses_total`, `hypotheses_confirmed`, `hypotheses_refuted`,
`skill_calls` (count of `skill_usage`), `by_finding_vulnclass` (map),
`by_hypothesis_terminal_cause` (map). All counts `COALESCE(...,0)`.

- [ ] **Step 1: Write failing tests**

- `TestStrategyCandidateLifecycle`: insert → duplicate pending title returns
  same ID + `inserted=false` → legal walk proposed→benchmarked→shadow→
  promoted→rolled_back → illegal `proposed→promoted` errors.
- `TestComputeCapabilitySnapshot`: seed one task/finding(verified)/
  hypothesis(refuted) via existing test helpers or raw INSERTs; snapshot
  metrics contain the seeded counts; inverted window errors; empty window
  yields zeros without error.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./db/ -run 'TestStrategyCandidate|TestComputeCapability' -v -count=1`
Expected: FAIL (undefined symbols).

- [ ] **Step 3: Implement `db/rsi_evolution.go`**

Follow `db/legislation.go` structure: validation helper (title/target/
hypothesis non-empty after trim; `patch`/`benchmark_refs` valid JSON,
≤ 64 KiB; title ≤ 200 chars), scan helper, insert with
`ON CONFLICT (title) WHERE status='proposed' DO NOTHING` + select-existing
fallback (legislation pattern), transition with the allowed map above and
`updated_at=now()`, snapshot aggregation in one pass using CTE-free
per-metric COUNT queries (window, `COALESCE`), sentinel error
`ErrInvalidCandidateTransition`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./db/ -run 'TestStrategyCandidate|TestComputeCapability|TestRSIEvolution' -v -count=1`
Expected: PASS. Then `go test ./db/ -count=1` full package still PASS.

- [ ] **Step 5: Commit**

```bash
git add db/rsi_evolution.go db/rsi_evolution_test.go
git commit -m "feat(db): strategy candidate registry and capability snapshot APIs"
```

---

### Task 3: HTTP handlers (read + record only)

**Files:**
- Create: `server/rsi_evolution.go`
- Modify: `server/server.go` (register next to lessons routes, ~line 1191)
- Test: `server/rsi_evolution_test.go`

**Interfaces:**

- `GET /api/rsi/capability` — latest snapshots first (`?limit=`, default 10, max 100).
- `POST /api/rsi/capability/snapshot` — body `{"days":30,"generated_by":"..."}`;
  defaults days=30 (clamped 1..365); computes `[now-days, now)`, inserts, returns snapshot.
- `GET /api/rsi/candidates?status=&limit=` — list, optional status filter (validated).
- `POST /api/rsi/candidates` — create (status forced `proposed`); returns `{id, inserted}`.
- `POST /api/rsi/candidates/{id}/transition` — body `{"to","decided_by","note"}`;
  400 with the transition error text on illegal moves. **No other side effects.**

- [ ] **Step 1: Write failing handler tests**

Pattern after `server/evidence_screenshot_test.go` parse tests (no DB):
invalid status filter → 400; transition body missing `decided_by` → 400;
create body missing `hypothesis` → 400. DB-backed happy paths may reuse the
`trafficEvidenceServer`-style fixture if cheap; otherwise cover via Task 2
DB tests and keep handler tests to request-validation only.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./server/ -run 'RSI|Rsi' -v -count=1`
Expected: FAIL (routes undefined / 404).

- [ ] **Step 3: Implement handlers + registration**

Mirror `server/lessons.go` handler style (`writeJSON`/`writeErr`,
`io.LimitReader` bodies ≤ 64 KiB). Register the five routes beside the
lessons routes in `server/server.go`.

- [ ] **Step 4: Run tests and build to verify**

Run: `go test ./server/ -run 'RSI|Rsi' -count=1 && go build ./...`
Expected: PASS, build exit 0.

- [ ] **Step 5: Commit**

```bash
git add server/rsi_evolution.go server/rsi_evolution_test.go server/server.go
git commit -m "feat(server): RSI capability snapshot and candidate registry endpoints"
```

---

### Task 4: Contract bookkeeping

**Files:**
- Modify: `docs/rsi-lessons.md` (Loop C status row + one paragraph)

**Interfaces:** Consumes Tasks 1–3. Produces updated governance note:
Loop C state becomes "registry + snapshots exist (Slice 1, shadow-only); no
candidate generation, no apply path — see `docs/superpowers/plans/2026-12-16-rsi-evolution-registry-slice1.md`".

- [ ] **Step 1: Update the Loop C row and add the Slice 1 paragraph**

Keep the existing contract text intact; only the status description changes.

- [ ] **Step 2: Verify no behavior crept in**

Run: `grep -rn "rsi_strategy_candidates\|ComputeCapabilitySnapshot" --include='*.go' server agent | grep -v rsi_evolution`
Expected: no matches outside the new files (nothing consumes the registry yet).

- [ ] **Step 3: Commit**

```bash
git add docs/rsi-lessons.md
git commit -m "docs(rsi): record Loop C Slice 1 registry status"
```

---

## Self-Review

- Spec coverage: blueprint §7 steps 1–2 (gap detection data, improvement
  hypothesis storage) and §15 Phase 5 items 1–2 (capability matrix,
  candidate registry) → Tasks 1–3. Steps 3–10 (generation, benchmarking,
  shadow, promotion, rollback) are Slices 2+ by design; the lifecycle states
  exist now so those slices need no schema change.
- §13 metrics: snapshot keys cover research-quality counts; calibration
  (Brier/ECE) is explicitly S5 in the assessment.
- No task touches prompts, skills, guard, scope, or approvals — the
  shadow-only constraint is structural (no consumer), verified in Task 4 Step 2.
