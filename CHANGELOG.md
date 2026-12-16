# Changelog

## Unreleased — RSI remaining backlog (feature 001-rsi-remaining-backlog)

Additive evolution-plane work. Existing scope-gate semantics are unchanged; existing installs upgrade by restarting (schema migrates automatically: v62 audit foundation, v63 benchmark evidence, …).

- **Foundation (schema v62):** append-only `rsi_audit_log` with DB triggers and a shared same-transaction audit helper; shared RSI mode resolution for Dreamer (`rsi_dreamer_mode`, env `OBSIDRA_DREAMER` wins), critic (`rsi_critic_mode`, env `OBSIDRA_CRITIC` wins) and global automation pause (`rsi_automation_paused`), with safe defaults (Dreamer off, critic shadow, not paused). Deterministic fixture suite artifacts under `bench/rsi_suites/rsi-fixture-suite/`.
- **US1 verified benchmark evidence (schema v63):** immutable benchmark run registry (`rsi_benchmark_runs`) with local-artifact containment (`OBSIDRA_RSI_ARTIFACT_ROOTS`, default `bench/results` + `data`) and canonical digests (artifact bytes hashed and verified at record time); candidate `benchmark_refs` resolved and verified at shadow/promotion with itemized refusals (`400`) and unchanged status on failure; immutable resolved evidence snapshots (`rsi_candidate_evidence_snapshots`); referenced-run withdrawal protection and append-only audit; legacy references flagged `legacy_unverified` rather than silently verified; additive `POST/GET /api/rsi/benchmarks`, `POST /api/rsi/benchmarks/{run_key}/withdraw`, and `GET /api/rsi/candidates/{id}/evidence`; candidate reads add `benchmark_evidence`. See `docs/rsi-benchmark.md`.
- **US2 shadow evaluation, strategy overlays & rollback (schema v64):** deterministic offline fixture runner (`bench/rsi_fixture.go`, fixture suite + transcript, baseline/candidate/delta metrics, verdicts improved/regressed/equiv/inconclusive) and local bench-report import; `rsi_shadow_evaluations` (terminal-immutable) with sync/async `POST/GET /api/rsi/evaluations`; promotion now requires a completed eligible evaluation (equivalent/inconclusive need explicit operator note) and atomically creates immutable `rsi_strategy_versions`, append-only `rsi_strategy_activations`, and `rsi_strategy_targets` active/previous pointers; active overlays for planner/worker/tool-guidance/skill (skill only after visibility gate) captured at agent-bundle build; operator rollback with verified endpoints, failed-row + retry history, opt-in per-target rollback policy and automatic rollback; `GET/PUT /api/rsi/targets*`, `GET /api/rsi/strategy-versions*`, `GET /api/rsi/rollbacks`, `POST /api/rsi/rollbacks/{id}/retry`, `POST /api/rsi/targets/{target}/rollback`. See `docs/rsi-evaluation.md`.
- **US3 memory lifecycle, Dreamer & operating memory (schema v65):** claim-key fact dedupe/supersession with observed/verified protection, `contradicts` conflicts, history and non-resurrection; Dreamer off/shadow/on resolved from env/setting/pause, shadow stores pending `rsi_memory_proposals` + deduped `rsi_blindspots` with no graph/lesson writes, on links/auto-applies eligible inferred fact/relation proposals without overriding evidence and never re-applies rejected claims; operator proposal review/retract, blindspot queue + `record_blindspot`, memory health; KB `kb_usage` ledger/counters, active-only default search, audited retire/reactivate; legislation dismiss/expiry/lazy expiry/rollback with KB retirement; target-learning task/company/program scope isolation with operator scope/expiry; new operator endpoints in `server/rsi_memory.go`. See `docs/rsi-memory.md` and `docs/rsi-lessons.md`.
- **US4 experiments, VOI & budgets (schema v66):** planner-path `add_intent` requires structured experiment metadata (expected outcome, value estimate, uncertainty rationale, falsifiers, competing hypothesis ids; legacy non-planner calls accepted and flagged `legacy_unstructured`); deterministic entropy-based distinguishing power and VOI added to EV scoring (`voi_score`/`total_score`, structured-first frontier order preserving legacy EV ordering); hypothesis `falsifier`/`question_key`/`predicted_outcome`; `task_budgets` + advisory-locked `budget_reservations` with task/goal/per-intent caps, structured `budget_exhausted` refusals before side effects, settlement/release, pre-existing intent accounting; `rsi_experiment_outcomes` idempotent settlement + deterministic calibration residual; operator `GET/PUT /api/tasks/{id}/budget` (audited) and `GET /api/rsi/experiments*`; graph_overview budget/experiment summaries. See `docs/rsi-experiments.md`.
- **Slice 2 re-review follow-up:** fixture and imported evaluation metrics now carry `verified_findings` so `min_verified_findings` rollback policies are satisfiable through the API (missing evidence still fails closed); fixture manifest/transcript error paths sanitized; strict integer parser rejects JSON `null`.
- **Slice 2 review fixes:** auto-rollback metrics/gates now fail closed (`min_samples`, `max_error_rate`, `evaluation_window_hours`, `min_verified_findings` enforced); imported bench reports must bind to the evaluated candidate artifact and declare positive integer samples with allowlisted metrics; promotion/rollback lock the target row `FOR UPDATE` with pinned expectations and per-evaluation idempotency; nested candidate rollback failures persist a failed row+audit; retries pin the original transition and operator retries of automatic failures record `trigger:operator`; decoded artifact strings are secret-screened (JSON escapes included) and skill paths reject control characters; import fields are bounded; `BEFORE TRUNCATE` guards added for evaluation/activation/rollback tables; fixture suite symlinks cannot escape the configured root; concurrent evaluation completion is serialized.
- **Slice 1 review fixes:** benchmark artifact `artifact_sha256` is verified against local artifact bytes at record time, referenced runs are locked `FOR SHARE` during transition verification (serializing with withdrawal `FOR UPDATE`), `TRUNCATE rsi_benchmark_runs` is blocked by trigger, and contract drift is corrected.

## 2.3.0 — 2026-12-12: Audit hardening (security & reliability passes 1–6)

A full adversarial audit of the 2.2.x codebase, fixed over six passes. The theme: gates that used to fail **open** on missing/errors now fail **closed**. No feature removals; existing installs upgrade by restarting (schema migrates automatically, now at v50).

- **Fail-closed scope, judge & proxy:**
  - Scope-check database errors now deny instead of allowing the host through; explicit program exclusions remain hard-blocked in every mode.
  - The intercept judge defaults to **deny** when it errors, times out, or cannot load its rules (it previously defaulted to allow).
  - The `:8788` recording proxy fails closed when a configured upstream proxy is unreachable, instead of silently dialing targets direct from the real IP; a malformed response no longer puts a host into permanent unrecorded passthrough (TTL + health surfaced instead).
- **Cookie auth & SSE tickets:** sessions are now an HttpOnly cookie (memory-only client token, nothing JS-readable in storage); SSE/download streams use single-use 60-second tickets, and `?token=` is accepted only on streaming routes. `Authorization: Bearer` still works for API clients. Password changes fail closed if session revocation cannot be applied.
- **Scheduler reliability:** scheduled runs now go through a durable outbox with claim leases, so a crash between enqueue and fire no longer loses events or double-fires them.
- **Windows support:** the traffic index lock uses a real Windows file lock (`LockFileEx`), covered by a dedicated `traffic-windows` CI job.
- **Supply-chain pinning:** Postgres and the Docker socket-proxy are pinned by digest (`tecnativa/docker-socket-proxy:3.4`, replacing the direct host-socket mount); pip installs use `--require-hashes`, and tool tarballs/npm globals are pinned by sha256 with a signed-by NodeSource repo.
- **Standalone helpers fail closed:** `egressgw` refuses to start without `EGRESS_AUTH_TOKEN`, and the device-agent refuses to start without a ≥32-byte `OBSIDRA_DEVICE_TOKEN` (loopback by default either way).
- **Secrets at rest:** sealing coverage completed (MCP server env values, mobile/VSPhone credential keys, task credentials), so stored secrets are encrypted whenever a master key is configured.
- **UI poller consolidation:** all fetch-driven polling now runs on one shared poller with backoff and hidden-tab pausing, and the SSE stream catches up from the database after a drop instead of silently gapping transcripts.

## 2026-12-03: Autonomous Bug-Bounty Engine, Deterministic Policy Enforcement & Structured UI

- **Deterministic Policy, Exclusion & Rate-Limit Enforcement (`guard`, `traffic`, `server/task_policy.go`):**
  - Persists all non-submission-eligible program assets and description `Out-of-scope assets` into `task_scope_exclusion` (including wildcard programs) and hard-blocks explicit exclusions even in default `ScopeModeWarn`.
  - Enforces mandatory per-task researcher headers (`X-HackerOne`, `X-HackerOne-Research`, `User-Agent: HackerOne/<handle>`) and per-host RPS limits directly in the `:8788` recording proxy.
- **Canonical Surface Speed, Prefixed-ID Collapsing & Wildcard Host Triage (`db/nkey.go`, `db/canonical_hunting.go`):**
  - Eliminated N+1 open-cursor timeouts in `ListTaskCanonicalSurface`.
  - Added prefixed SaaS/API resource ID collapsing (`WO_...`, `AGR-...`, `cus_...`, `acct_...`, `round_...`, `user_01J...` -> `{id}`) in `TemplatePath` and `DeriveCanonicalRouteAndInputs`.
  - Added `ListWildcardHostTriage` ranking multi-host targets by untested inputs, object-ID density, auth routes, and staging/dev/admin/api novelty.
- **Auto Skill Router & Modern Class Recommendations (`agent/skill_router.go`, `agent/worker.go`):**
  - Automatically routes 1-2 relevant playbooks from the 409 local `skills/*/SKILL.md` catalog into worker prompts by class and tech cues.
  - Surfaces signal-driven `recommended_untested_classes` (`oauth-oidc`, `race-condition`, `graphql`, `mass-assignment`, `cache-poisoning`, `cors`, `request-smuggling`) in `graph_overview`.
- **Passive Auth Matrix & Deep JS/Chunk/Sourcemap Mining (`traffic/auth_artifacts.go`, `db/auth_matrix_auto.go`, `jsanalysis`, `server/js_tools.go`):**
  - Passively extracts credential fingerprints and domain object IDs from 200/201 exchanges into `test_principals`, `observed_objects`, and `auth_matrix_cells`.
  - Runs SHA-deduped `js_pipeline` automatically every 2 minutes, mines secrets and high-signal sinks inside both bundles and recovered `.js.map` source maps (`postMessage`, GraphQL ops, gRPC services, cloud buckets, client auth gates), fetches authorized lazy chunks and `.js.map` files, and emits deduped planner hints.
- **Worker Capability Ledger & Primitive x Consumer Chain Synthesis (`agent/capability.go`, `agent/chain_synthesizer.go`, `db/escalation.go`):**
  - Exposed `record_capability` to workers, waking the planner and reopening up to 3 stale non-critical `not_escalatable` findings when a new verified capability lands.
  - Added deterministic top-8 EV `chain_opportunities` synthesis in `graph_overview`.
- **Resilience & Console UI (`traffic`, `agent/compaction.go`, `web/src/components/`):**
  - Added health-checked upstream proxy fail-open and auto-recovery on `:8788`, immediate SSE flush for Firefox, compaction empty-body token-budget retries (`1500 -> 4000`), interactive animated brand/telemetry visuals, and the typed Structured Evidence/Probe/JSON renderer.

## 2026-11-30 — initial public release

- Autonomous black-box hunting with a planner and parallel workers sharing asset
  and exploration graphs.
- Embedded Next.js console with tasks, findings, assets, traffic, approvals,
  skills, agents and LLM configuration.
- Full traffic recording with capture proxy, replay, full-text search and
  artifacts, plus scope and egress enforcement.
- Lease-backed browser engine and mobile/Android testing lane.
- Finding integrity pipeline: verification gates, host-derived proof levels,
  finding events and duplicate handling.
