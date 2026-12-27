# Tasks: Lease-Scoped Browser Takeover

**Input**: Design documents from `/specs/003-browser-takeover/`

**Prerequisites**: [plan.md](./plan.md), [spec.md](./spec.md), [research.md](./research.md), [data-model.md](./data-model.md), [contracts/browser-takeover.md](./contracts/browser-takeover.md), [quickstart.md](./quickstart.md)

**Tests**: Included because the plan and constitution require failing-first regression tests and explicit verification evidence.

**Organization**: Tasks are grouped by user story to enable independent implementation and testing of each story.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (e.g., US1, US2, US3)
- Every task includes an exact file path.

## Path Conventions

- Go backend: `browser/`, `db/`, `server/`
- Web UI: `web/src/`
- Feature artifacts: `specs/003-browser-takeover/`

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Additive schema, shared browser types, and feature scaffolding. No user story behavior is implemented here.

- [x] T001 [P] Add the additive v80 migration in `db/schema.sql` and bump `schemaVersion` in `db/migrate.go`; update the existing schema-version assertions in `db/*_test.go` to 80 without weakening any other test. The migration creates `browser_takeovers`, `browser_takeover_events`, and their indexes as specified by `data-model.md` (`Browser Takeover Session`, `Browser Takeover Event`); existing `browser_leases` rows and status constraints remain untouched.
- [x] T002 [P] Add shared browser live-control types and capability flag in `browser/takeover.go` and `browser/backend.go`: `LiveController`, `ControlAction`, `Frame`, `PageInfo`, `ControlResult`, and `Capabilities.LiveControl`. Keep the existing `Session` interface source-compatible for engines that do not implement live control; document the optional interface contract in code comments.
- [x] T003 [P] Add the initial feature test fixtures in `browser/takeover_test.go` and `server/browser_takeover_test.go`: a scripted `LiveController`/fake browser session, local `httptest` server helper, and disposable-DB cleanup helper. Fixtures must not contact live targets or production data.

**Checkpoint**: Schema and shared types compile; foundation work can begin.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core persistence, checkpoint, live-control, serialization, and stream-auth infrastructure required by every user story.

**CRITICAL**: No user story work can begin until this phase is complete.

### Tests first (write and observe red before corresponding implementation)

- [x] T004 [P] Write failing DB tests in `db/browser_takeover_test.go` covering the schema migration, enum constraints, single-active-takeover partial unique index, cascade behavior, cross-task lease/task validation, append-only audit events, timeout/deadline fields, and state-transition persistence. Run `go test ./db -run 'BrowserTakeover|Takeover' -count=1` and record the red result.
- [x] T005 [P] Write failing browser checkpoint tests in `browser/takeover_checkpoint_test.go` covering checkpoint envelope v1 compatibility, v2 page URL/takeover provenance round-trip, integrity verification, restore of an allowed page URL, refusal of an invalid/disallowed page URL, and unsupported storage-state engines. Run `go test ./browser -run 'TakeoverCheckpoint|Checkpoint' -count=1` and record the red result.
- [x] T006 [P] Write failing browser live-control tests in `browser/takeover_live_test.go` covering the optional `LiveController` capability, frame bounds/rate, click/type/key/scroll/navigate dispatch, coordinate validation, and no-secret error text using a fake controller and scripted CDP responses. Run `go test ./browser -run 'TakeoverLive|LiveControl' -count=1` and record the red result.
- [x] T007 [P] Write failing server gate/serialization tests in `server/browser_takeover_gate_test.go` covering the per-lease operation lock, agent-action refusal during every non-released takeover state, in-flight agent action vs takeover serialization, and exactly-one active takeover under concurrency. Run `go test ./server -run 'TakeoverGate|TakeoverConcurrency' -count=1` and record the red result.
- [x] T008 [P] Write failing stream-auth tests in `server/auth_takeover_test.go` covering takeover stream path ticket acceptance, cookie acceptance, rejection of an invalid/expired ticket, rejection of query JWT on mutating routes, and rejection of a ticket on non-stream paths. Run `go test ./server -run 'Takeover.*Auth|StreamTicket' -count=1` and record the red result.

### Implementation

- [x] T009 Implement the browser takeover store in `db/browser_takeover.go` and wire it into the existing DB accessors. Persist every constrained field from `data-model.md` `Browser Takeover Session.id`, `Browser Takeover Session.lease_id`, `Browser Takeover Session.task_id`, `Browser Takeover Session.operator`, `Browser Takeover Session.state`, `Browser Takeover Session.started_at`, `Browser Takeover Session.last_activity_at`, `Browser Takeover Session.idle_deadline_at`, `Browser Takeover Session.max_deadline_at`, `Browser Takeover Session.ended_at`, `Browser Takeover Session.end_reason`, `Browser Takeover Session.checkpoint_seq`, `Browser Takeover Session.checkpoint_status`, `Browser Takeover Session.checkpoint_error`, `Browser Takeover Session.created_at`, and `Browser Takeover Session.updated_at`; append every audit row with `Browser Takeover Event.id`, `Browser Takeover Event.takeover_id`, `Browser Takeover Event.lease_id`, `Browser Takeover Event.task_id`, `Browser Takeover Event.actor`, `Browser Takeover Event.event`, `Browser Takeover Event.prior_state`, `Browser Takeover Event.new_state`, `Browser Takeover Event.reason`, `Browser Takeover Event.outcome`, `Browser Takeover Event.metadata`, and `Browser Takeover Event.created_at`. Enforce task/lease matching and one non-released row per lease in transactions with row locking; use existing `Browser Lease.id`, `Browser Lease.task_id`, `Browser Lease.intent_id`, `Browser Lease.engine`, `Browser Lease.profile_path`, `Browser Lease.status`, `Browser Lease.awaiting_operation`, `Browser Lease.artifact_root`, `Browser Lease.expires_at`, and `Browser Lease.owner` for eligibility queries. Make T004 green.
- [x] T010 Extend the protected checkpoint writer and restore path in `browser/session.go` for checkpoint v2. Implement `Session Checkpoint.version`, `Session Checkpoint.page_url`, `Session Checkpoint.takeover_id`, `Session Checkpoint.operator`, `Session Checkpoint.storage_state`, `Session Checkpoint.lease_id`, `Session Checkpoint.task_id`, `Session Checkpoint.engine`, `Session Checkpoint.seq`, and `Session Checkpoint.created_at` with v1 backward compatibility; validate page URL restore through existing scope/flow policy and return honest errors on failure. Make T005 green.
- [x] T011 Implement the Obscura CDP live controller in `browser/obscura_cdp.go` and any shared adapter in `browser/takeover.go` for bounded `Frame` capture, `PageInfo`, and `ControlAction` dispatch (`Control Action.kind`, `Control Action.x`, `Control Action.y`, `Control Action.button`, `Control Action.text`, `Control Action.key`, `Control Action.dx`, `Control Action.dy`, `Control Action.url`). Report `Capabilities.LiveControl` only when the engine truly supports it; keep Playwright MCP ineligible for takeover until it supports both storage state and live control. Make T006 green.
- [x] T012 Implement the per-lease operation lock and authoritative takeover gate in `server/browser_takeover.go` and `server/browser_tools.go`: agent browser actions acquire the lock and are refused when any non-released takeover row exists; takeover/pause acquisition waits for or cancels an in-flight agent action; state changes use the DB store's locked transitions. Make T007 green.
- [x] T013 Add the takeover stream path to the streaming allowlist and implement the shared stream-auth helper in `server/auth.go` (cookie or single-use `?ticket=`, never query JWT on mutating routes). Make T008 green.

**Checkpoint**: Foundational tests are green; US1, US2, and US3 can now begin.

---

## Phase 3: User Story 1 - Operator takes over a live browser lease (Priority: P1) 🎯 MVP

**Goal**: An authorized operator can start takeover on a live lease, see a live page, send bounded click/type/key/scroll/navigation controls, and have agent browser actions blocked while controlling.

**Independent Test**: With a fake live browser lease on a sign-in fixture, open takeover through the task-detail Browser tab or API/WebSocket contract, observe state `operator_controlled`, receive a frame, apply each control kind, verify an agent browser action is refused, then release successfully.

### Tests for User Story 1 (write first, observe red)

- [x] T014 [P] [US1] Write failing API/WebSocket tests in `server/browser_takeover_us1_test.go` for lease list/status, takeover start, state event, bounded frame event, each control action ack, out-of-scope navigation refusal, and agent-action refusal during control. Run `go test ./server -run 'TakeoverUS1|BrowserTakeover' -count=1` and record the red result.
- [x] T015 [P] [US1] Write failing UI contract tests or component checks in `web/src/app/(main)/function/tasks/detail/_tabs/browser-tab.test.tsx` (or the existing frontend test convention if present) for lease list, live frame rendering, state badge, control enablement, and reconnect/stale state; run the project's frontend test/lint command and record the red result. If no frontend unit runner exists, document that fact and cover the contract with the server/API tests instead of adding a new framework.

### Implementation for User Story 1

- [x] T016 [US1] Implement `GET /api/tasks/{taskID}/browser/leases` and `GET .../leases/{leaseID}/takeover` in `server/browser_takeover.go`, register routes in `server/server.go`, and return the contract's lease/takeover/eligibility fields (including checkpoint/live-control capabilities and unavailable reasons). Depends on T009, T012.
- [x] T017 [US1] Implement `POST /api/tasks/{taskID}/browser/leases/{leaseID}/takeover` in `server/browser_takeover.go` with eligibility checks, per-lease lock, state creation/transition, audit event, and typed errors; return the updated state per `contracts/browser-takeover.md`. Depends on T016.
- [x] T018 [US1] Implement the WebSocket live channel in `server/browser_takeover_stream.go`: stream auth, state event on connect, bounded frame loop, heartbeat, control command validation/dispatch through the live controller, ack/error messages, and operator navigation scope-gate enforcement. Depends on T011, T012, T013, T017.
- [x] T019 [US1] Wire agent-visible browser status and refusal reasons in `server/browser_tools.go`: `browser_session` status reports takeover state/operator/reason, and every agent browser action returns a typed refusal naming the takeover state and lease when blocked. Depends on T012.
- [x] T020 [US1] Add takeover TypeScript types, API client methods, and WebSocket URL helper in `web/src/lib/types.ts`, `web/src/lib/api.ts`, and `web/src/lib/takeover-ws.ts`; use the existing cookie/ticket auth conventions and keep all response types aligned with `contracts/browser-takeover.md`.
- [x] T021 [US1] Add the task-detail **Browser** tab in `web/src/app/(main)/function/tasks/detail/_tabs/browser-tab.tsx` and register it in `web/src/app/(main)/function/tasks/detail/page.tsx`: lease list, live frame viewer with pointer-to-viewport mapping, text/key/scroll/navigation controls, state/controller/eligibility display, and explicit error/reconnect handling. Depends on T020.
- [x] T022 [US1] Add the US1 end-to-end integration test in `server/browser_takeover_us1_test.go` using the fake live controller and local fixture: open lease, start takeover, receive frame, send each control kind, confirm agent refusal, and verify state/audit. Make T014 and T015 (where applicable) green.

**Checkpoint**: US1 is independently functional and testable; the MVP can be demonstrated with a local fake browser/fixture.

---

## Phase 4: User Story 2 - Pause, release, and resume handoff without losing session state (Priority: P2)

**Goal**: Pause/resume/release handoffs are explicit, checkpoint-gated, and fail closed on disconnect, timeout, lease expiry, engine failure, service restart, and checkpoint failure.

**Independent Test**: Exercise pause, takeover, release-only, release-and-resume, resume, timeout, disconnect grace, lease close/expiry, checkpoint failure, and restart recovery against a fake live session; verify checkpoint sequence/status and that the agent is blocked until a verified checkpoint permits resume.

### Tests for User Story 2 (write first, observe red)

- [x] T023 [P] [US2] Write failing DB state-machine tests in `db/browser_takeover_us2_test.go` for every row of the `data-model.md` state transition matrix: pause, takeover, release-only, release-and-resume, resume, timeout, lease expiry, engine failure, restart, interrupted/blocked recovery, and checkpoint failure. Run `go test ./db -run 'TakeoverUS2|TakeoverState' -count=1` and record the red result.
- [x] T024 [P] [US2] Write failing server handoff tests in `server/browser_takeover_us2_test.go` for pause/release/resume/recover endpoints, checkpoint verification before agent resume, checkpoint failure -> blocked, disconnect grace, idle/max timeout, lease close/expiry hooks, restart reconciliation, and agent refusal after every failed path. Run `go test ./server -run 'TakeoverUS2|TakeoverHandoff' -count=1` and record the red result.

### Implementation for User Story 2

- [x] T025 [US2] Implement `POST .../pause`, `POST .../release`, `POST .../resume`, and `POST .../recover` in `server/browser_takeover.go` using the locked DB transitions and `browser.Manager` checkpoint writer; return `checkpoint_seq`/`checkpoint_status` and never mark `released` without a verified checkpoint. Depends on T009, T010, T017.
- [x] T026 [US2] Implement the fail-closed checkpoint-on-release orchestration in `server/browser_takeover.go` and `browser/session.go`: set `releasing`, capture/verify checkpoint, persist sequence/status/error, transition to `operator_paused` or `released` only on success, and transition to `blocked` on any failure. Cite `Session Checkpoint.page_url`, `Session Checkpoint.storage_state`, and `Session Checkpoint.takeover_id` behavior from `data-model.md`; update `Browser Takeover Session.checkpoint_seq`, `.checkpoint_status`, and `.checkpoint_error` accordingly. Depends on T025.
- [x] T027 [US2] Implement the takeover deadline/recovery engine in `server/browser_takeover.go` and `server/browser_takeover_stream.go`: periodic idle/max-duration ticker, reconnect grace, lease-expiry/engine-failure detection, auto-release through the checkpoint path, and startup reconciliation to `interrupted`. Ensure no background path can return a lease to agent-active without verified checkpoint and explicit operator resume. Depends on T025, T026.
- [x] T028 [US2] Hook lease close/expiry/teardown paths in `server/browser_tools.go`, `server/task_metadata.go`, and `server/browser_takeover.go` so closing/releasing a lease with an active takeover checkpoints first and fails closed on checkpoint failure. Depends on T026, T027.
- [x] T029 [US2] Implement checkpoint restore/resume behavior in `browser/session.go` and `server/browser_tools.go`: restore storage state and allowed page URL on resume/restart recovery, report degradation/blocked honestly on restore failure, and include `takeover_state`, `takeover_operator`, and reason in agent status. Depends on T010, T026.
- [x] T030 [US2] Extend the Browser tab in `web/src/app/(main)/function/tasks/detail/_tabs/browser-tab.tsx` and API types/client in `web/src/lib/types.ts`/`web/src/lib/api.ts` with Pause, Release, Release & resume, Resume, and Recover controls; show idle/max deadlines, checkpoint status/sequence/error, connection-loss/stale state, and disable invalid actions with reasons. Depends on T021.
- [x] T031 [US2] Add US2 integration tests in `server/browser_takeover_us2_test.go` and `browser/takeover_checkpoint_test.go` for normal release, release-only, resume, checkpoint failure, disconnect, timeout, lease expiry, lease close, restart, and restore; make T023 and T024 green.

**Checkpoint**: US2 handoff and recovery behavior is independently testable; no failure path resumes the agent.

---

## Phase 5: User Story 3 - Lease-scoped authorization, scope preservation, and audit (Priority: P3)

**Goal**: Takeover is limited to the authorized task/lease and one controller; operator navigation cannot bypass scope/exclusions; sensitive input never leaks to audit/logs/UI history.

**Independent Test**: Attempt cross-task/cross-lease/unauthenticated operations, concurrent controllers, out-of-scope navigation, and canary secret typing; inspect API/WS responses, audit events, logs, and UI history for refusal/absence of canary.

### Tests for User Story 3 (write first, observe red)

- [x] T032 [P] [US3] Write failing security tests in `server/browser_takeover_us3_test.go` for unauthenticated/cross-task/cross-lease access, second-controller conflict/read-only behavior, operator scope/exclusion refusal, secret-canary absence from audit/log/ack/HTTP/UI-history, and audit completeness for allowed/denied/timeout/checkpoint-failure transitions. Run `go test ./server -run 'TakeoverUS3|TakeoverSecurity' -count=1` and record the red result.
- [x] T033 [P] [US3] Write failing audit/redaction tests in `db/browser_takeover_us3_test.go` for append-only event behavior, bounded/safe metadata, event filtering by task/lease, and rejection of secret-bearing metadata; run `go test ./db -run 'TakeoverAudit|TakeoverRedaction' -count=1` and record the red result.

### Implementation for User Story 3

- [x] T034 [US3] Enforce task/lease ownership, operator authentication, single-controller checks, and operator navigation scope/exclusion gates in `server/browser_takeover.go` and `server/browser_takeover_stream.go`; return typed refusals and never mutate state on denial. Depends on T013, T017, T018, T025.
- [x] T035 [US3] Implement secret-safe control/audit handling in `db/browser_takeover.go`, `server/browser_takeover.go`, and `server/browser_takeover_stream.go`: never persist/echo/log `Control Action.text` or raw secret key values; audit only action kind, safe coordinates/URL/length/outcome; bound/redact `Browser Takeover Event.metadata`, `.reason`, and `.checkpoint_error`; ensure `Browser Takeover Event.actor`, `.event`, `.prior_state`, `.new_state`, `.outcome`, and `.created_at` are populated for every transition/denial. Make T033 green.
- [x] T036 [US3] Implement `GET .../takeover/events` in `server/browser_takeover.go` with task/lease scoping, bounded chronological output, and safe event fields; never return checkpoint contents, cookies, frames, or control text. Depends on T035.
- [x] T037 [US3] Extend the Browser tab in `web/src/app/(main)/function/tasks/detail/_tabs/browser-tab.tsx` with the audit timeline, read-only/denied states, controller identity, and scope-refusal messages; ensure no raw control text or secrets are rendered/stored in UI history. Depends on T030, T036.
- [x] T038 [US3] Add US3 integration/security tests in `server/browser_takeover_us3_test.go` and `db/browser_takeover_us3_test.go` covering all denial paths, concurrent controllers, scope refusal, audit completeness, and canary sweep; make T032 and T033 green.

**Checkpoint**: All three user stories are independently functional and the security invariants are pinned by tests.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Documentation, end-to-end validation, security review, and honest verification evidence.

- [x] T039 [P] Update operator/developer documentation in `docs/browser-takeover.md` and the existing `skills/browser-session/SKILL.md` / `CHANGELOG.md` with the implemented Browser tab workflow, takeover states, checkpoint/recovery behavior, and known limitations; describe only verified behavior.
- [x] T040 [P] Add a security/regression review checklist in `specs/003-browser-takeover/verification.md` mapping SC-001–SC-010 to concrete tests/evidence and explicitly recording tests not run; review for secret-canary leakage, scope bypass, test weakening, and schema compatibility.
- [x] T041 [P] Run the full verification suite: `go build ./...`, `go vet ./...`, `git diff --check`, `go test ./browser ./db ./server -count=1`, relevant `-race` tests, and `cd web && npm run check && npm run build:static`; record exact results and any UNKNOWN/unavailable checks in `specs/003-browser-takeover/verification.md`. Do not claim a test passed unless its output was observed.
- [x] T042 [P] Validate the `specs/003-browser-takeover/quickstart.md` acceptance scenarios against local fixtures/disposable DB, clean up temporary test data/artifacts, and update `specs/003-browser-takeover/verification.md` with the final results and any residual risks. Depends on T041.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 Setup (T001–T003)**: no dependencies; can run in parallel.
- **Phase 2 Foundational (T004–T013)**: depends on Setup; **blocks all user stories**. Tests T004–T008 must be written and observed red before their corresponding implementations T009–T013.
- **Phase 3 US1 (T014–T022)**: depends on Foundational; no dependency on US2/US3.
- **Phase 4 US2 (T023–T031)**: depends on Foundational and integrates with US1 state/endpoints; independently testable with a fake live controller.
- **Phase 5 US3 (T032–T038)**: depends on Foundational and integrates with US1/US2 endpoints; independently testable for authorization/audit/scope behavior.
- **Phase 6 Polish (T039–T042)**: depends on all desired stories.

### Within Each Story

- Tests are written and observed failing before implementation.
- Models/store before services/handlers before UI integration.
- Core implementation before end-to-end tests.
- A story is not complete until its independent tests pass and its failure paths remain blocked.

### Parallel Opportunities

- Setup: T001, T002, T003 can run in parallel.
- Foundational tests: T004–T008 can be authored in parallel; implementations T009–T013 touch separate files and can run in parallel once their tests exist.
- US1: T014/T015 tests can be authored in parallel; T016–T019 backend work and T020–T021 frontend work can proceed in parallel after endpoints/types are defined.
- US2: T023/T024 tests in parallel; T025–T029 backend and T030 frontend can run in parallel after US1 API shapes exist.
- US3: T032/T033 tests in parallel; T034–T036 backend and T037 frontend can run in parallel after US2 endpoints exist.
- Polish: T039–T042 documentation/review/verification tasks can run in parallel once implementation is complete, except T042 depends on T041.

---

## Parallel Example: User Story 1

```bash
# Tests first:
Task: T014 Write failing API/WebSocket tests in server/browser_takeover_us1_test.go
Task: T015 Write failing UI contract checks for the Browser tab

# Backend and frontend implementation can proceed in parallel after API shapes are set:
Task: T016 Implement lease list/status endpoints in server/browser_takeover.go
Task: T018 Implement WebSocket live channel in server/browser_takeover_stream.go
Task: T020 Add takeover types/API/WebSocket helper in web/src/lib/
Task: T021 Add Browser tab in web/src/app/(main)/function/tasks/detail/_tabs/browser-tab.tsx
```

## Parallel Example: User Story 2

```bash
Task: T023 Write failing DB state-machine tests in db/browser_takeover_us2_test.go
Task: T024 Write failing server handoff tests in server/browser_takeover_us2_test.go
Task: T026 Implement checkpoint-on-release orchestration in server/browser_takeover.go
Task: T027 Implement deadline/recovery engine in server/browser_takeover.go
Task: T030 Extend Browser tab controls in browser-tab.tsx
```

## Parallel Example: User Story 3

```bash
Task: T032 Write failing security tests in server/browser_takeover_us3_test.go
Task: T033 Write failing audit/redaction tests in db/browser_takeover_us3_test.go
Task: T035 Implement secret-safe control/audit handling in server/browser_takeover.go
Task: T036 Implement events endpoint in server/browser_takeover.go
Task: T037 Extend Browser tab audit timeline in browser-tab.tsx
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1 Setup and Phase 2 Foundational; keep foundational tests red-to-green.
2. Complete Phase 3 US1: lease list, takeover start, live view/control, agent gate, Browser tab.
3. Run US1 independent tests and verify all acceptance scenarios with a fake live controller/local fixture.
4. Stop and validate the MVP before adding handoff/recovery or hardening.

### Incremental Delivery

1. Setup + Foundational -> shared schema, store, checkpoint, live controller, gate, stream auth.
2. US1 -> live view/control MVP; validate independently.
3. US2 -> pause/release/resume, checkpoint-on-release, timeout/disconnect/restart recovery; validate failure paths.
4. US3 -> authorization/scope/audit/secret-safety hardening; validate denial and canary tests.
5. Polish -> docs, quickstart validation, full verification evidence, residual-risk record.

### Notes

- Tests are mandatory for this feature because the plan and constitution require failing-first regression coverage.
- Do not weaken or delete existing browser/lease/scope tests; update only the schema-version assertions required by migration v80.
- Never use live targets, production rows, real cookies, or real credentials as fixtures.
- Report PostgreSQL-backed, race, frontend, and any unrun checks separately and honestly.
