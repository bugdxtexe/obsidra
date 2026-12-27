# Quickstart: Validating Lease-Scoped Browser Takeover

**Feature**: `003-browser-takeover`
**Plan**: [plan.md](./plan.md) | **Data model**: [data-model.md](./data-model.md) | **Contract**: [contracts/browser-takeover.md](./contracts/browser-takeover.md)

This is a validation/run guide, not an implementation. Use only disposable databases, local fixtures, and fake browser sessions; do not point validation at a live target.

## Prerequisites

- Go 1.27.5 (`go version`) with the module cache configured; repository root is the working directory.
- PostgreSQL available for database-backed tests (existing `OBSIDRA_PG_DSN`/test harness convention); use a disposable scratch database.
- Node/npm for frontend checks; `web/node_modules` installed for `npm run check` / `npm run build:static`.
- No live browser engine or target is required for unit/API tests; fake `LiveController`/fake backend and local `httptest` servers are used.

## 1. Build and static checks

```bash
go build ./...
go vet ./...
git diff --check
```

Expected: exit 0 for each. Frontend after UI work:

```bash
cd web
npm run check
npm run build:static
```

Expected: lint/check and static export succeed. Report any check not run separately.

## 2. State machine and persistence (disposable database)

Run the new database tests (names are illustrative; use the actual test names added with the feature):

```bash
go test ./db -run 'BrowserTakeover|Takeover' -count=1
```

Validate with a scratch database:

1. Start with no takeover row; agent-active is derived and a live lease is takeover-eligible.
2. `pause` creates `operator_paused`; a second active takeover for the same lease is refused by the partial unique index/store transaction.
3. `takeover` moves `operator_paused` → `operator_controlled`; only the recorded operator is controller.
4. `release` with `resume_agent=false` captures a verified checkpoint and ends in `operator_paused`.
5. `resume`/`release` with `resume_agent=true` ends in `released` only after verified checkpoint; checkpoint failure ends in `blocked`.
6. Cross-task lease ids are rejected; event rows are append-only and contain no control text.
7. Schema migration from the previous version creates the new tables/indexes and preserves existing lease rows.

Expected: all assertions pass; failure paths leave the lease blocked/paused and never agent-active.

## 3. Browser live-control unit tests

```bash
go test ./browser -run 'LiveControl|Takeover|Checkpoint' -count=1
```

Use a fake `LiveController` and scripted CDP/MCP responses to verify:

- `Capabilities.LiveControl` is true only for engines that implement it; Obscura reports storage + live control; unsupported engines are ineligible.
- Frame capture returns bounded image metadata/data; frame size/rate caps produce an explicit error, not stale data.
- Click/type/key/scroll/navigate actions map to the expected backend calls; text/key values are not included in errors or audit metadata.
- Checkpoint envelope v2 round-trips page URL/takeover provenance; v1 remains readable; restore sets storage state and restores an allowed page URL; disallowed/invalid URL is refused and reported.

## 4. Server API, WebSocket, gate, and failure-path tests

```bash
go test ./server -run 'BrowserTakeover|Takeover' -count=1
```

Validate using local `httptest` and fake browser sessions:

1. Unauthenticated/cross-task requests are refused (`401`/`403`/`404`); lease state unchanged.
2. `POST .../takeover` and `POST .../pause` create the expected state and audit events; a second controller gets conflict/read-only.
3. While paused/controlled/releasing/blocked/interrupted, agent browser actions are refused with a typed error; zero agent actions reach the engine.
4. WebSocket with cookie or single-use ticket receives `state` and bounded `frame` events; invalid/expired ticket is refused; no long-lived JWT query auth is required.
5. Control commands are accepted only from the controller in `operator_controlled`; a `type` canary (e.g. a synthetic password/OTP) reaches the fake engine but never appears in audit events, server logs, acks, HTTP responses, or UI history; metadata records only kind/length/outcome.
6. Operator `navigate` outside task scope is refused with `out_of_scope` and the fake engine receives no navigation.
7. Release checkpoint failure, disconnect grace expiry, idle timeout, max-duration timeout, lease expiry, engine failure, and service-restart recovery all leave the agent blocked; only a verified checkpoint plus explicit operator resume can transition to `released`/agent-active.
8. In-flight agent action vs takeover request: takeover waits for/cancels the agent action and never interleaves; concurrent takeover attempts allow exactly one active row.
9. Lease close while controlled attempts checkpoint first; checkpoint failure blocks close/release and reports the reason.

Run concurrency-sensitive tests with the race detector when feasible:

```bash
go test -race ./browser ./server -run 'BrowserTakeover|Takeover' -count=1
```

## 5. UI validation (task detail → Browser tab)

Run the app against a scratch database and a local fixture target/fake browser, create a task, open a browser lease, then open the task detail **Browser** tab:

1. The tab lists the lease with engine, status, expiry, capabilities, checkpoint state, and `agent_active` state.
2. **Pause** shows `operator_paused`, disables agent browser actions, and allows live viewing.
3. **Take over** shows `operator_controlled` with controller and deadlines; the live frame updates; click/type/key/scroll/navigate controls work against the fixture; out-of-scope navigation shows a clear refusal.
4. **Release** captures a checkpoint and leaves `operator_paused` with checkpoint sequence/status; **Resume**/Release & resume returns to agent-active only after verification.
5. Simulate disconnect, timeout, engine failure, and backend restart: the UI shows `interrupted`/`blocked`/connection-lost honestly, never a stale frame as live/controllable, and the agent remains blocked until explicit recovery.
6. The audit timeline shows actor/state/timestamp/outcome and no secret input.

## 6. Required Evidence to Report

Report separately:

- `go build ./...`, `go vet ./...`, `git diff --check` results.
- Go unit tests (browser), PostgreSQL-backed tests (db/server), API/WebSocket tests, race tests if run, and frontend lint/build.
- Any test that could not run (e.g. no PostgreSQL/DSN or no browser) as UNKNOWN, not passed.
- The exact acceptance scenario results for SC-001–SC-010, including secret-canary checks and failure-path state assertions.
