# Contract: Browser Takeover API and Live Channel

**Feature**: `003-browser-takeover`
**Base**: existing authenticated `/api` surface. All endpoints require the existing operator session (`Authorization: Bearer <JWT>` or HttpOnly session cookie) unless explicitly noted as a streaming GET.

## Authentication and Authorization

- All state-changing routes are POSTs and accept credentials only through the existing `Authorization` header or HttpOnly session cookie.
- `GET .../takeover/stream` (WebSocket) accepts the session cookie or a single-use `?ticket=<id>` issued by the existing auth ticket endpoint. The path must be added to the streaming allowlist in `server/auth.go`; long-lived JWT query parameters remain unsupported for this route.
- Every route resolves `taskID` and `leaseID`, requires the lease to belong to the task, and refuses missing/invalid/expired sessions.
- The authenticated subject is recorded as `operator` in takeover and audit rows.
- Only one non-released takeover row may exist per lease. A second operator receives `409` (or read-only view where specified) and never gets control authority.

## Lease List and Status

### `GET /api/tasks/{taskID}/browser/leases`

Returns the task's browser leases and current takeover state.

Response `200`:

```json
{
  "leases": [
    {
      "id": 317,
      "task_id": 137,
      "intent_id": 36991,
      "engine": "obscura-cdp",
      "status": "active",
      "proxy_policy": "capture-proxy",
      "profile_slot": "signup-a",
      "expires_at": "2026-12-27T01:13:27Z",
      "capabilities": {
        "storage_state": true,
        "live_control": true
      },
      "takeover_eligible": true,
      "takeover_unavailable_reason": "",
      "latest_checkpoint_seq": 4,
      "takeover": {
        "id": 12,
        "state": "operator_controlled",
        "operator": "obsidra",
        "controller": "obsidra",
        "started_at": "2026-12-27T00:00:00Z",
        "last_activity_at": "2026-12-27T00:01:00Z",
        "idle_deadline_at": "2026-12-27T00:16:00Z",
        "max_deadline_at": "2026-12-27T01:00:00Z",
        "checkpoint_seq": null,
        "checkpoint_status": "none",
        "checkpoint_error": ""
      }
    }
  ]
}
```

`takeover` is `null` when the lease is agent-active. `takeover_eligible` is `false` with a reason when the lease is not active/degraded, expired, not checkpoint/live-control capable, awaiting approval, blocked, or already controlled.

### `GET /api/tasks/{taskID}/browser/leases/{leaseID}/takeover`

Returns the current takeover state for one lease (same `takeover` object) plus `takeover_eligible`, `takeover_unavailable_reason`, `latest_checkpoint_seq`, and `lease` summary. Returns `404` if the lease does not belong to the task.

### `GET /api/tasks/{taskID}/browser/leases/{leaseID}/takeover/events?limit=50`

Returns the newest audit events for the lease (bounded, default 50, max 200) in chronological order, with safe metadata only. Never returns control text, key values, credentials, cookies, or checkpoint contents.

## State-Change Endpoints

All state changes return the updated `takeover` object and `lease` summary on success. Errors use the existing `{"error":"..."}` envelope with a typed `code` where possible.

### `POST /api/tasks/{taskID}/browser/leases/{leaseID}/takeover`

Starts operator control.

- Request body: `{}` (empty object).
- Allowed from: agent-active (active/degraded lease) or `operator_paused`.
- Behavior: acquires the per-lease operation lock, waits for an in-flight agent action to finish or cancels it, re-checks eligibility and single-active constraint, creates/updates takeover row to `operator_controlled`, updates `last_activity_at`, appends audit event `takeover_started`, returns state.
- Errors: `401`, `403` (lease/task mismatch/unauthorized), `404`, `409` (not eligible, awaiting approval, blocked, expired, another controller, engine not live), `503` (state lookup/engine unavailable). No state change on error.

### `POST /api/tasks/{taskID}/browser/leases/{leaseID}/pause`

Pauses agent browser actions without granting operator control.

- Request body: `{}`.
- Allowed from: agent-active (active/degraded lease) or `operator_controlled`? Starting pause while controlled is a no-op/conflict; only agent-active → `operator_paused`.
- Behavior: acquires operation lock, creates takeover row in `operator_paused` (or returns existing paused state if same operator), audit `operator_paused`, returns state.
- Errors: same as takeover; `409` if a different operator already holds the lease or state is not eligible.

### `POST /api/tasks/{taskID}/browser/leases/{leaseID}/release`

Ends operator control. Requires the caller to be the current controller (or `operator_paused` owner for release/resume).

Request body:

```json
{ "resume_agent": false, "close_lease": false }
```

`close_lease` is optional (default `false`). When `true`, the engine is closed and the lease released only after the checkpoint is verified; a close failure after checkpoint leaves the takeover `blocked`. Agent `browser_session close` remains refused while a takeover row is active.

- Allowed from: `operator_controlled` (release control) or `operator_paused` (release/close paused handoff).
- Behavior:
  1. Lock lease/takeover; set state `releasing`; update `checkpoint_status='pending'`; append audit `release_requested`.
  2. Capture and verify a session checkpoint using the existing protected checkpoint writer.
  3. On success: record `checkpoint_seq`, `checkpoint_status='verified'`; if `resume_agent=true` transition to `released` with `end_reason=operator_release`, agent gate may allow actions; if `resume_agent=false` transition to `operator_paused`, agent remains blocked. Append `checkpoint_verified` and `state_changed`.
  4. On failure: set `checkpoint_status='failed'`, `state='blocked'`, `checkpoint_error` bounded; append `checkpoint_failed`; return `409` with the blocked state; never resume the agent.
- Response on success: `200` with `takeover`, `lease`, `checkpoint_seq`, `checkpoint_status`, `agent_active` boolean.
- Response on checkpoint failure: `409` with `takeover.state="blocked"`, `checkpoint_status="failed"`, and an operator-safe error message.

### `POST /api/tasks/{taskID}/browser/leases/{leaseID}/resume`

Resumes the agent from `operator_paused` (or retries from `blocked`/`interrupted` only when the engine is live and checkpoint succeeds).

- Request body: `{}`.
- Behavior: set `releasing`, capture/verify checkpoint, then on success set `released` with `end_reason=operator_resume`; on failure set `blocked`; audit events as in release.
- Errors: `409` if state is `operator_controlled` (must release first), another operator owns the row, or checkpoint fails; `404` for task/lease mismatch.

### `POST /api/tasks/{taskID}/browser/leases/{leaseID}/recover`

Explicit operator recovery for `interrupted`/`blocked` rows after restart/engine recovery.

- Request body: `{ "action": "release" | "resume" | "release_and_resume" }`.
- Behavior: performs the requested release/resume path with checkpoint verification; only `resume`/`release_and_resume` may transition to `released` after a verified checkpoint; failures remain `blocked`. Audits `recovered`.
- `409` when not in `interrupted`/`blocked` or checkpoint/engine unavailable.

### Lease close/release hooks

Existing lease close/expiry/teardown paths must check for a non-released takeover row:

- If a takeover is active, checkpoint before stopping the engine; failure blocks close/release and reports the reason.
- On successful lease close/expiry, terminal takeover rows become `released` with `end_reason=lease_closed`/`lease_expired`; the lease's existing terminal status remains authoritative and blocks agent actions.
- Service restart reconciliation marks non-released takeover rows `interrupted` and never returns the lease to agent-active automatically.

## Live View / Control WebSocket

### `GET /api/tasks/{taskID}/browser/leases/{leaseID}/takeover/stream` (Upgrade: websocket)

Auth: session cookie or single-use stream ticket as above. Connection allowed for an authorized operator on an active/degraded, unexpired lease. With no non-released takeover row (`agent_active`) the stream is a **read-only** live view (`takeover: null` in state events; controls refused with `invalid_state` and never reach the engine). `operator_paused` connections are view-only; `operator_controlled` connections from the controller may send control commands. `releasing`, `interrupted`, `blocked`, expired/released, and unavailable leases are refused or closed.

#### Server → client messages (JSON text frames)

1. **State event** — sent immediately on connect and after every transition:

```json
{
  "type": "state",
  "takeover": {
    "id": 12,
    "state": "operator_controlled",
    "operator": "obsidra",
    "controller": "obsidra",
    "started_at": "2026-12-27T00:00:00Z",
    "last_activity_at": "2026-12-27T00:01:00Z",
    "idle_deadline_at": "2026-12-27T00:16:00Z",
    "max_deadline_at": "2026-12-27T01:00:00Z",
    "checkpoint_seq": null,
    "checkpoint_status": "none",
    "checkpoint_error": ""
  },
  "lease": { "id": 317, "task_id": 137, "engine": "obscura-cdp", "status": "active" },
  "page": { "url": "https://example.test/login", "title": "Sign in" }
}
```

2. **Frame event** — bounded live viewport image:

```json
{
  "type": "frame",
  "seq": 42,
  "mime": "image/jpeg",
  "width": 1280,
  "height": 720,
  "data": "<base64 image>",
  "page": { "url": "https://example.test/login", "title": "Sign in" },
  "captured_at": "2026-12-27T00:01:02Z"
}
```

- At most 2 frames per second per connection; one capture at a time per lease.
- Frame data is transient and never persisted by this feature.
- If the frame cannot be captured or exceeds the encoded size cap, send an `error` event and keep the state honest; do not send stale frames as live.

3. **Acknowledgement** — for each control command with a client `id`:

```json
{ "type": "ack", "id": "cmd-1", "ok": true }
```

On refusal: `{ "type":"ack", "id":"cmd-1", "ok":false, "code":"out_of_scope", "message":"navigation is outside the task scope" }`. Acks never echo control text or key values.

4. **Error** — connection/state/frame/engine failure:

```json
{ "type": "error", "code": "engine_unavailable", "message": "the browser engine is not live" }
```

5. **Heartbeat** — at least every 20 seconds:

```json
{ "type": "heartbeat", "ts": "2026-12-27T00:01:20Z" }
```

#### Client → server control messages (JSON text frames)

Only accepted when the connection's operator is the controller and takeover state is `operator_controlled`. Each command has a unique client `id` (bounded string). Invalid/out-of-state commands get a negative ack and do not touch the engine.

| `action` | Shape | Notes |
|---|---|---|
| `click` | `{"type":"control","id":"cmd-1","action":"click","x":320,"y":180,"button":"left"}` | Integer viewport coordinates; optional `button` (`left` default, `right`, `middle`). |
| `type` | `{"type":"control","id":"cmd-2","action":"type","text":"…"}` | Bounded text length; text is never logged/audited/acked/echoed or stored. |
| `key` | `{"type":"control","id":"cmd-3","action":"key","key":"Enter"}` | Supported key names/aliases; bounded; no secret text. |
| `scroll` | `{"type":"control","id":"cmd-4","action":"scroll","dx":0,"dy":400}` | Bounded signed deltas. |
| `navigate` | `{"type":"control","id":"cmd-5","action":"navigate","url":"https://example.test/…"}` | Must pass the same task navigation/scope gate as agent navigation; refusal returns `out_of_scope`/`redirect_out_of_scope` without sending a request. |

Control commands update `last_activity_at` and idle deadline (capped by max deadline). Text/key values are never persisted; audit metadata records action kind, coordinates/URL/length/outcome only.

## Error Codes

| Code | HTTP/WS | Meaning |
|---|---|---|
| `unauthorized` | 401 | Missing/invalid operator session or ticket. |
| `forbidden` / `lease_not_found` | 403/404 | Task/lease mismatch or unauthorized operator. |
| `not_eligible` | 409 | Lease not live/active/degraded, expired, blocked, awaiting approval, or not checkpoint/live-control capable. |
| `controller_conflict` | 409 | Another operator controls/holds the lease. |
| `invalid_state` | 409 | Action is not valid for the current state. |
| `checkpoint_failed` | 409 | Release/resume checkpoint capture or verification failed; state is `blocked`. |
| `out_of_scope` / `redirect_out_of_scope` | ack `ok:false` | Operator navigation refused by the same scope/flow gate as agent navigation. |
| `engine_unavailable` | 409/503 or WS error | Browser engine/session is not live or failed. |
| `frame_unavailable` | WS error | Frame capture failed or exceeded bounds. |
| `rate_limited` | WS ack/error | Control/frame rate exceeded. |

## Agent-Visible Contract

- An authorized operator may open a read-only live stream for an agent-active lease without creating a takeover row; it must not change lease/takeover state, block agent actions, or accept controls. Only a recorded controller in `operator_controlled` may send control commands.
- While any non-released takeover row exists, the existing agent browser tool gate must refuse browser actions for that lease with a typed error naming the takeover state and lease id. No agent browser action may reach the engine.
- Agent status responses include `takeover_state`, `takeover_operator` (if any), and `takeover_reason`/`blocked` reason. They never include control text, secrets, frames, or checkpoint contents.
- After a successful `released` transition, the agent's next browser action sees the restored session and current page context; after `blocked`/`interrupted`/`operator_paused`, it remains refused.

## UI Contract (Task Detail → Browser tab)

The Browser tab must show, for each lease:

- Task/lease id, engine, status, expiry, proxy policy, profile slot, checkpoint capability.
- Current handoff state (`agent_active`, `operator_paused`, `operator_controlled`, `releasing`, `interrupted`, `blocked`, `released`), controller, idle/max deadlines, checkpoint status/sequence/error, and connection status.
- Buttons/actions appropriate to the authoritative state: **Pause**, **Take over**, **Release**, **Release & resume**, **Resume**, **Recover** (for interrupted/blocked), with disabled state and reason when unavailable.
- Live page frame with pointer click mapping, text entry, key press, scroll, and navigation controls; control disabled unless the operator is the controller.
- Audit event timeline with actor/state/timestamp/outcome; no secret input shown.
- Reconnect/stale indicator; a disconnected or failed stream is never displayed as live/controllable.
