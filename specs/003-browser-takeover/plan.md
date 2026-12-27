# Implementation Plan: Lease-Scoped Browser Takeover

**Branch**: `003-browser-takeover` | **Date**: 2026-12-27 | **Spec**: [spec.md](./spec.md)

## Summary

Add an operator-controlled takeover channel for an existing browser lease: a live view, bounded page controls, explicit pause/controlled/releasing/resumed states, fail-closed checkpoint-on-release, and a task-detail Browser tab. The implementation builds on the existing supervised browser stack (`browser`), browser lease rows (`browser_leases`), capture proxy attribution, navigation gate, protected checkpoint files, and existing single-operator JWT auth. No second browser engine, identity system, or task execution path is introduced.

The primary technical approach is a DB-backed takeover session and audit ledger plus an optional `browser.LiveController` capability implemented first by the Obscura CDP backend. Agent browser actions are serialized with operator control through a per-lease operation lock and an authoritative takeover-state check. The live channel is a WebSocket authenticated by the existing operator session cookie (or single-use stream ticket); page frames and control commands use a small JSON protocol. Release always writes and verifies a checkpoint before the agent can be resumed; any checkpoint or engine failure leaves the lease blocked for explicit operator recovery.

## Technical Context

**Language/Version**: Go 1.27.5 (`go.mod`); TypeScript/React in the existing Next.js `web/` application.

**Primary Dependencies**: Existing Go server/router, `github.com/gorilla/websocket` (already a module dependency), PostgreSQL via the existing `db` layer, existing `browser` supervisor/manager/backends, existing single-operator JWT authentication and stream-ticket mechanism, existing Next.js/React UI components and API client.

**Storage**: PostgreSQL for takeover sessions and audit events; protected filesystem checkpoints under the lease's existing artifact root. No new external service or credential store.

**Testing**: Go unit tests with fake browser sessions and local `httptest` servers; PostgreSQL-backed integration tests in disposable scratch databases; WebSocket/API tests; frontend `npm run check` and `npm run build:static`. No live target or production row is used as a fixture.

**Target Platform**: Linux server deployment (`obsidra-obsidra-1`) and the existing browser web UI.

**Project Type**: Web service plus embedded/static web frontend.

**Performance Goals**: Operator sees a live frame within 1 second of capture and at a bounded rate of at most 2 frames/second; control actions acknowledge within 1 second when the engine is live; takeover starts within 5 seconds; state changes propagate to operator and agent-visible status within 3 seconds; connection loss or engine failure is reported within 5 seconds.

**Constraints**: One controller per lease; only checkpoint-capable, live leases are eligible; existing scope/exclusion/egress rules apply to operator navigation; no raw secret input in audit/log/UI history; checkpoint failure blocks resume; no schema weakening or test deletion; additive schema migration v80; existing browser lease status values remain compatible.

**Scale/Scope**: Per task there are a small number of browser leases (typically one per profile slot); one operator controls one lease at a time; one live stream per controlled/paused lease; frames are bounded in size and not persisted as evidence by this feature.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

- **Evidence-Backed Findings**: Plan tasks require a failing regression test before each behavior change and exact test commands/results in verification. No behavior or reliability claim is made from UI state alone. Pass.
- **Read-Only Discovery and Isolated Verification**: Tests use fake browser backends, local fixtures, and disposable scratch databases; no production task, target, cookie, or live quota is used as a test fixture. The plan does not modify existing production data during discovery. Pass.
- **Fail-Closed Enforcement and Human Authority**: Authorization, lease scoping, takeover state, scope/exclusion checks, and checkpoint failure handling are enforced in server code, not UI or prompt text. Missing/errored state denies agent actions and blocks resume. Operator authority is explicit and audited. Pass.
- **Test Evidence and Honest Reporting**: Verification distinguishes Go unit, PostgreSQL-backed integration, WebSocket/API, race, frontend lint/build, and tests not run; skipped/unavailable checks are reported as unknown. Existing tests, fixtures, thresholds, and checklists are not weakened. Pass.
- **Reproduce, Then Remediate with Regression Coverage**: Each defect discovered during implementation gets a red test before the fix; feature acceptance tests are written before implementation slices. Existing scope gates and additive schema behavior are preserved. Pass.
- **Evidence-First Reliability for the RSI Agent**: This feature does not alter benchmark thresholds, scoring rules, RSI gates, or fixture expectations. Pass.

**Post-Phase 1 re-check**: Pass. The design keeps authorization/scope/checkpoint decisions in deterministic server and database state, uses additive schema changes, adds no scope bypass, and makes all state transitions testable. No constitution violations; Complexity Tracking is not required.

## Project Structure

### Documentation (this feature)

```text
specs/003-browser-takeover/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   └── browser-takeover.md
├── checklists/
│   └── requirements.md
└── tasks.md              # created by /speckit-tasks, not this phase
```

### Source Code (repository root)

```text
browser/
├── backend.go            # add optional LiveController capability + ControlAction/Frame types
├── obscura_cdp.go        # implement CDP live frame capture and bounded input actions
├── session.go            # extend checkpoint envelope with page URL/provenance; restore behavior
└── ..._test.go           # fake/CDP/unit tests

db/
├── browser_takeover.go   # takeover session + audit store and state transitions
├── browser_takeover_test.go
├── schema.sql            # additive tables/indexes (schema v80)
└── migrate.go            # bump schemaVersion to 80

server/
├── browser_takeover.go   # HTTP handlers, authorization, state machine orchestration, timers
├── browser_takeover_stream.go # WebSocket live view/control channel
├── browser_takeover_test.go   # API/WS/state/checkpoint/concurrency tests
├── browser_tools.go      # agent action gate + close/pause/resume handoff hooks
├── server.go             # route registration
├── auth.go               # allow takeover stream ticket path
└── task_teardown / startup reconciliation hooks

web/src/
├── app/(main)/function/tasks/detail/page.tsx      # add Browser tab
├── app/(main)/function/tasks/detail/_tabs/browser-tab.tsx
├── lib/api.ts                                     # takeover HTTP client methods
└── lib/types.ts                                   # lease/takeover/audit types

specs/003-browser-takeover/                       # this feature's design artifacts
```

**Structure Decision**: Existing single Go module with the existing Next.js frontend. Backend browser primitives stay in `browser`, persistence in `db`, operator HTTP/WebSocket orchestration in `server`, and UI in the task-detail tab area. No new service or package boundary is introduced.

## Design Decisions

Detailed rationale and alternatives are in [research.md](./research.md); the normative shapes are in [data-model.md](./data-model.md) and [contracts/browser-takeover.md](./contracts/browser-takeover.md).

1. **Takeover state is separate from the lease status.** Add `browser_takeovers` and `browser_takeover_events` rather than widening `browser_leases.status`; existing lease statuses remain valid and the agent gate checks both.
2. **One active takeover row per lease.** A partial unique index and row locking enforce single controller and atomic transitions.
3. **Optional live-control capability.** Add `Capabilities.LiveControl` and an optional `LiveController` interface; Obscura CDP implements it first. Engines without restorable storage state remain unavailable for takeover.
4. **Checkpoint-on-release is mandatory.** Reuse the existing protected checkpoint writer; extend the envelope with page URL and takeover provenance; any failure enters `blocked`, and no transition to agent-active is allowed until a verified checkpoint exists.
5. **WebSocket is bidirectional.** It carries bounded live frames, state events, acknowledgements, and operator control commands. It authenticates with the existing operator cookie or a single-use stream ticket; it never accepts a long-lived JWT in a query string by default.
6. **Serialization and fail-closed gates.** A per-lease operation lock serializes agent browser work and operator control; the server checks takeover state, task/lease scope, navigation gate, and checkpoint capability on every action.
7. **No secret persistence.** Control input is applied to the page but never written to audit, logs, UI history, or non-protected metadata. Frames are transient; checkpoints remain protected lease evidence.
8. **UI lives in the task detail Browser tab.** The tab lists leases, shows state/controller/timeout/checkpoint/audit, renders live frames, and exposes Pause, Take over, Release, Release & resume, and Resume controls.

## Complexity Tracking

No constitution violations. No additional projects, services, or persistent stores are introduced.

| Violation | Why Needed | Simpler Alternative Rejected Because |
|-----------|------------|-------------------------------------|
| None | N/A | N/A |
