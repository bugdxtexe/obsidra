# Research: Lease-Scoped Browser Takeover

**Date**: 2026-12-27
**Feature**: `003-browser-takeover`
**Input**: [spec.md](./spec.md)

No `[NEEDS CLARIFICATION]` markers remain in the specification. The decisions below resolve the open implementation choices using the existing architecture and the defaults recorded in the spec's Assumptions.

## Current Architecture Findings

- `browser_session` is a synchronous, task-scoped host tool in `server/browser_tools.go`. It owns per-task leases, calls `browserSessionTrafficGate` before agent actions, opens supervised sessions through `browserSessionStack`, and uses `browser.Manager.Checkpoint` for checkpoint writes.
- `browser_leases` has an existing status check: `active`, `awaiting_approval`, `degraded`, `blocked`, `expired`, `released`, `failed`. A partial unique index allows one non-terminal lease per `(task_id, engine, profile_path)`.
- `browser/session.go` writes protected checkpoint envelopes (version 1) containing lease/task/engine provenance and storage state. `restoreCheckpoint` restores storage state but does not record or restore the current page URL.
- `browser.Session` currently exposes `Capabilities`, `Navigate`, `Evaluate`, `Screenshot`, `StorageState`, `SetStorageState`, and `Close`. Obscura CDP has storage-state support; the default Playwright MCP tool list does not, so Playwright cannot satisfy the spec's checkpoint requirement without an additional capability.
- `server/auth.go` uses a single-operator JWT (subject `obsidra`) delivered through an HttpOnly cookie or Bearer header. Streaming GET routes may use a single-use `?ticket=` issued by the existing auth ticket endpoint; `extractToken` only accepts query credentials on paths returned by `isStreamPath`.
- The task detail UI is a tabbed page in `web/src/app/(main)/function/tasks/detail/page.tsx`; there is currently no Browser tab or browser lease API.
- Existing browser approval and pause semantics are enforced by lease status and `browserSessionTrafficGate`. Takeover must layer on top without weakening those gates.

## Decisions

### D1 — Live channel transport: WebSocket

**Decision**: Use one authenticated WebSocket per active operator view/control connection at `GET /api/tasks/{taskID}/browser/leases/{leaseID}/takeover/stream`.

**Rationale**: Live view frames and operator controls are bidirectional and latency-sensitive; WebSocket preserves ordering and avoids polling. The repository already depends on `github.com/gorilla/websocket` through the browser package, so no new dependency is required. State transitions remain idempotent HTTP POSTs; the WebSocket carries frames, state events, acknowledgements, and control commands.

**Alternatives considered**:
- SSE for frames plus POST for control: simpler auth reuse, but more round trips, ordering ambiguity between commands and frames, and extra endpoint surface. Rejected.
- Polling screenshot/status endpoints: easier to implement but cannot meet the live-view/control latency goals and increases load. Rejected.

**Auth**: Same-origin browser connections use the existing HttpOnly session cookie. Cross-origin development uses the existing single-use stream ticket (`?ticket=...`). Add the takeover stream path to the `isStreamPath` allowlist so a ticket is accepted only for a GET stream; mutating state changes remain POST with Authorization/cookie. No long-lived JWT in a query string is required.

### D2 — Persistence: separate takeover tables, additive schema v80

**Decision**: Add `browser_takeovers` (current/historical takeover session rows) and `browser_takeover_events` (append-only audit). Leave `browser_leases.status` values and constraints unchanged.

**Rationale**: Existing lease statuses describe engine/approval lifecycle; operator handoff is orthogonal and needs its own state, controller, deadlines, and checkpoint outcome. A separate table preserves all existing lease queries and migrations, while a partial unique index on active takeover rows guarantees one controller per lease. Agent gates query the active takeover row in addition to the existing lease status.

**Alternatives considered**:
- Add `operator_paused`/`operator_controlled` to `browser_leases.status`: requires changing an existing CHECK constraint and touches every lease query and test. Rejected.
- Store takeover state only in memory: violates restart recovery and audit requirements. Rejected.

### D3 — State model and transitions

**Decision**: Non-released takeover states are `operator_paused`, `operator_controlled`, `releasing`, `interrupted`, and `blocked`; `released` is terminal. Absence of a non-released takeover row means agent-active. `operator_paused` blocks agent actions and permits live viewing; `operator_controlled` permits control; `releasing` blocks all actions while checkpointing; `interrupted` is the restart-recovery state; `blocked` is a fail-closed checkpoint/engine failure state requiring operator recovery.

**Rationale**: This makes agent-active the default without storing a second redundant lease state, and makes every blocking state explicit in one row. `operator_paused` is distinct from the existing agent-initiated `blocked` lease status. A transition to `released` is allowed only when the checkpoint is verified (or the lease is already terminal/expired and cannot return to agent control). `release` with `resume_agent=false` transitions `operator_controlled` to `operator_paused` after checkpoint verification; `resume_agent=true` or a later `resume` transitions through `releasing` to `released` after checkpoint verification.

**Alternatives considered**:
- Treat release-only as terminal `released` and rely on a separate pause flag: two sources of truth. Rejected.
- Allow checkpoint failure to auto-resume: violates the fail-closed requirement. Rejected.

### D4 — Live view and control capability

**Decision**: Add `Capabilities.LiveControl bool` and an optional `LiveController` interface in `browser/backend.go`:

- `CaptureFrame(ctx) (Frame, error)` returns bounded viewport image bytes, MIME type, dimensions, captured timestamp, and current page URL/title.
- `Control(ctx, ControlAction) (ControlResult, error)` accepts validated `click`, `type`, `key`, `scroll`, and `navigate` actions.
- `PageInfo(ctx) (PageInfo, error)` returns current URL/title for state events.

Implement it first in Obscura CDP (`Page.captureScreenshot` for frames; `Input.dispatchMouseEvent`, `Input.insertText`/`Input.dispatchKeyEvent`, `Runtime.evaluate` scroll, `Page.navigate` for actions). Playwright MCP remains unsupported for takeover until it advertises checkpoint storage state and a live-control capability. `Capabilities.LiveControl` and `Capabilities.StorageState` must both be true for takeover eligibility.

**Rationale**: Keeps the existing `Session` contract stable for all callers, makes engine support explicit and testable, and avoids pretending an unsupported engine can checkpoint or control. The existing Obscura screenshot path already proves CDP capture works.

**Alternatives considered**:
- Extend the mandatory `Session` interface for every engine: forces unsupported implementations and broad test churn. Rejected.
- Implement takeover only in the server using `Evaluate` JavaScript for clicks/typing: brittle against cross-origin frames and native input; rejected.

### D5 — Frame format and bounds

**Decision**: Live frames are bounded JPEG or PNG images (prefer JPEG at bounded quality for bandwidth) delivered as base64 JSON in `frame` events. At most 2 frames/second per connection; one frame at a time per lease; frame size capped (1.5 MiB encoded) with an explicit `frame_too_large`/error event rather than unbounded memory. Frames are transient and are not written to evidence or audit. Screenshot evidence remains the existing explicit `browser_session screenshot` action.

**Rationale**: JSON text frames fit the existing WebSocket toolchain and browser UI without binary framing complexity; a bounded rate/size protects server and tunnel capacity. Live frames are operator view data, not evidence, so not persisting them avoids a second evidence path and secret retention.

**Alternatives considered**:
- Binary WebSocket frames: lower overhead but adds framing/codec complexity across the UI and tests. Rejected for v1.
- Persisting frames: creates unredacted evidence and storage growth; rejected.

### D6 — Per-lease serialization and concurrency

**Decision**: Add a per-lease operation lock in the browser session stack/server layer. Agent `browser_session` actions and operator control actions acquire the lock for the duration of one action; takeover/pause acquisition waits for an in-flight agent action to finish (or cancels it when safe) before entering the blocking state. State transitions use PostgreSQL row locking (`SELECT ... FOR UPDATE`) and the partial unique active-takeover index. The agent gate checks the active takeover row on every browser action, including requests that started before takeover.

**Rationale**: State checks alone cannot stop an in-flight agent action from interleaving with the first operator click. One serialization point plus DB uniqueness makes the single-controller and zero-interleaving guarantees testable under concurrency.

**Alternatives considered**:
- Only check state before each action: race window with in-flight actions. Rejected.
- Kill the browser engine on takeover: loses session state and violates handoff requirements. Rejected.

### D7 — Checkpoint-on-release and page URL

**Decision**: Extend the existing checkpoint envelope (version 2; reader accepts version 1) with optional `page_url`, `takeover_id`, and `operator` provenance. `takeCheckpoint` captures the current page URL through the live controller/page info when available. On restore, after `SetStorageState`, restore the recorded `page_url` when it is an allowed http(s) URL under the existing policy; if the page cannot be restored, mark the lease degraded/blocked and report the honest error. The release path uses `browser.Manager.Checkpoint` and verifies the written sequence before marking the checkpoint verified.

**Rationale**: Storage state alone preserves authentication cookies/storage but not which page the operator was on; the spec requires current page context to resume. Extending the existing protected envelope preserves the existing retention, 0600 permissions, provenance, and prune behavior. Version 1 checkpoints remain readable.

**Alternatives considered**:
- New checkpoint file format/path: duplicates retention/provenance and risks divergence. Rejected.
- Navigate to a hard-coded URL on resume: wrong page and potentially out of scope. Rejected.

### D8 — Operator identity and authorization

**Decision**: Reuse the existing single-operator JWT auth. The authenticated subject is the operator actor recorded in takeover/audit rows. Every route verifies the lease belongs to the task in the URL and that the lease is live/eligible. No new role system or multi-user login is introduced in v1; a second authenticated operator is refused or limited to read-only while another controller is active. Existing task scope/ownership checks remain authoritative.

**Rationale**: Obsidra currently has a single admin operator credential; adding a user/role model would expand scope far beyond takeover. Lease/task matching and the single active row still enforce cross-task/lease boundaries and make future multi-user identity a drop-in actor value.

**Alternatives considered**:
- New operator account/role subsystem: unnecessary scope and risk. Rejected.
- Allow unauthenticated localhost control: violates fail-closed/auth requirements. Rejected.

### D9 — Agent and operator scope gates

**Decision**: Operator `navigate` and control actions pass through the same task navigation gate/flow-host rules used by agent browser navigation. Operator actions are human-authorized and do not require an agent approval token, but they never auto-approve/cancel a pending agent approval and takeover is unavailable while a lease is awaiting approval or blocked. If an operator navigation is out of scope, the server refuses it before sending it to the engine.

**Rationale**: The spec requires takeover not to widen scope. Human operator input is not agent LLM output, so it does not need an agent approval handshake, but it must not bypass deterministic scope/exclusion/egress policy or silently resolve an agent approval.

**Alternatives considered**:
- Let operator actions bypass the navigation gate: unacceptable scope/egress bypass. Rejected.
- Require agent approval tokens for operator typing: blocks the very human-only flows takeover exists for. Rejected.

### D10 — Secret handling

**Decision**: Control `text` and raw `key` values are delivered to the engine but never included in audit `metadata`, server logs, WebSocket acknowledgements, UI history, or database error strings. Audit records store action kind, target coordinates/selector/URL where applicable, outcome, duration, and optionally a length for text, never the text itself. Frames are transient. Checkpoints contain authentication state and remain protected under the lease's existing artifact root; they are never returned in ordinary API responses.

**Rationale**: Operator takeover is expected to handle passwords, OTPs, CAPTCHA responses, and payment details. Persisting them in observability surfaces would create a credential leak. The checkpoint is the only intentional persistence of authenticated session state and already has protected storage semantics.

### D11 — UI placement and behavior

**Decision**: Add a `Browser` tab to the task-detail page in `web/src/app/(main)/function/tasks/detail/page.tsx`, implemented by a new `_tabs/browser-tab.tsx` component. The tab lists task browser leases with state/engine/expiry/checkpoint capability, renders the live frame in a canvas/image with pointer-to-viewport mapping, exposes text/key/scroll/navigation controls, and shows state, controller, deadlines, checkpoint status, and audit events. It uses the existing API client (`web/src/lib/api.ts`) and type conventions (`web/src/lib/types.ts`); the live WebSocket uses the existing cookie/ticket auth pattern.

**Rationale**: Task detail already owns Sessions/Intercept/Device tabs; Browser belongs there beside them. Keeping live transport/state in a focused component avoids touching unrelated pages.

### D12 — Restart, timeout, disconnect, and lease expiry

**Decision**: Startup reconciliation marks non-released takeover rows `interrupted` (or lets existing stale-lease expiry run first) and never clears them to agent-active. A lease with an active/interrupted/blocked takeover cannot be used by the agent. A periodic server ticker enforces idle (15 min default) and max (60 min default) deadlines, ending control with the same release/checkpoint path. Connection loss starts a short grace period (10 seconds) for reconnect; if not reconnected, it auto-releases. Lease expiry or engine failure ends control and attempts checkpoint; failures become `blocked`. Operator recovery actions are explicit (`release`, `resume`, or `retry release`) and audited.

**Rationale**: Satisfies fail-closed restart and timeout requirements without relying on a live browser tab or in-memory channel. Reconnect grace avoids dropping a human mid-login on a transient network blip.

### D13 — Testing strategy

**Decision**: Add failing-first tests at each layer:

- `browser`: fake `LiveController` tests for frame/control contract; Obscura CDP frame/control tests with a scripted CDP server; checkpoint envelope v1/v2 round-trip and page URL restore.
- `db`: state transition table tests, single-active-row constraint, audit append-only behavior, timeout/expiry transitions, cross-task/lease queries using a disposable PostgreSQL scratch database.
- `server`: HTTP API authorization/conflict tests, WebSocket auth (cookie/ticket) tests, agent gate tests during paused/controlled/releasing/blocked/interrupted states, checkpoint failure/timeout/disconnect/restart tests, concurrency test for in-flight agent action vs takeover, secret-canary sweep across audit/log/ack/response, and operator navigation scope refusal.
- `web`: `npm run check` and `npm run build:static`; component-level tests where the existing frontend test setup supports them.

**Rationale**: Directly maps to the spec's acceptance scenarios and measurable success criteria; uses local fakes/httptest/scratch DB and no live targets.

## Open Issues

None. All choices have reasonable defaults recorded in the spec Assumptions and this research; implementation should stop and revisit only if a test reveals a contradiction with existing browser/lease contracts.
