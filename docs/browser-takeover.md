# Browser Takeover

Lease-scoped operator live view/control for a task's supervised browser
session. The feature lets an authorized operator take over one browser lease
for a human-only step (sign-in, CAPTCHA, MFA, 3-D Secure/payment confirmation),
then hand the same authenticated session back to the agent.

## Availability

Takeover requires a live lease in `active` or `degraded` status whose engine
implements both storage-state checkpoints and `browser.LiveController`.
**Obscura CDP** is the supported engine. Playwright MCP is shown as ineligible
because the pinned default tool set has neither storage-state nor live-control
capability. Awaiting-approval, blocked, expired, released, and failed leases are
ineligible; takeover never approves or cancels a pending agent approval.

The implementation is schema **v80** (`browser_takeovers`,
`browser_takeover_events`) and does not change existing `browser_leases`
statuses. Existing installs upgrade automatically on restart.

## Handoff states

| State | Agent browser actions | Operator view | Operator control |
|---|---|---|---|
| agent-active (no active takeover row) | allowed by existing lease gates | live view (read-only) | none |
| `operator_paused` | refused | live view | view-only |
| `operator_controlled` | refused | live view | controller only |
| `releasing` | refused | no frames | none (checkpoint in progress) |
| `interrupted` | refused | no frames | explicit recovery only |
| `blocked` | refused | no frames | explicit recovery only |
| `released` | allowed only if the lease itself is still active | no frames | none |

A non-released row is authoritative: every agent `browser_session` action
checks it (fail-closed if state cannot be read), and an in-process per-lease
operation lock serializes agent actions with takeover/control. The database
enforces one non-released takeover per lease with a partial unique index and
row-locked transitions.

Release and resume always attempt the protected checkpoint first. A verified
checkpoint records its sequence and transitions to `operator_paused`
(release-only) or `released` (release-and-resume). Capture/verification
failure transitions to `blocked`; no failure path resumes the agent.

Operator disconnect, idle timeout (default 15m), maximum duration (default
60m), lease expiry, and engine failure end control through the same checkpoint
path. On service restart, active rows become `interrupted` and require an
explicit operator recovery action. Deployments may tune the limits with
`OBSIDRA_BROWSER_TAKEOVER_IDLE_TIMEOUT` and
`OBSIDRA_BROWSER_TAKEOVER_MAX_DURATION` (Go duration strings such as `15m`).

## API

All routes require the existing operator JWT (`Authorization: Bearer` or
HttpOnly session cookie). Every route resolves the lease by task id and refuses
a lease that belongs to another task.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/tasks/{taskID}/browser/leases` | List task leases, capabilities, eligibility, latest checkpoint, active takeover |
| GET | `/api/tasks/{taskID}/browser/leases/{leaseID}/takeover` | Current state |
| POST | `.../takeover` | Start `operator_controlled` |
| POST | `.../pause` | Enter `operator_paused` (view-only) |
| POST | `.../release` | Body `{"resume_agent": false\|true, "close_lease": false\|true}`; checkpoint then paused or released; `close_lease` closes the engine and releases the lease only after the checkpoint verifies |
| POST | `.../resume` | Checkpoint then release to agent from paused |
| POST | `.../recover` | Body `{"action":"release"\|"resume"\|"release_and_resume"}` for interrupted/blocked rows |
| GET | `.../takeover/events?limit=50` | Bounded chronological audit events (max 200) |
| GET | `.../takeover/stream` | WebSocket live view/control |

The WebSocket accepts the session cookie or a single-use `?ticket=` stream
ticket. Unlike legacy SSE routes it does **not** accept a long-lived `?token=`
JWT. Mutating POSTs never accept query credentials. Cross-origin browser
WebSocket handshakes are checked against the request Host.

The stream is available for an active/degraded, unexpired lease while the agent
is working (`agent_active`, `takeover: null` state event) as a **read-only**
view, and while the operator handoff is `operator_paused` (view-only) or
`operator_controlled` (controller input). Control commands sent during
`agent_active` are refused with `invalid_state`; they never reach the engine.
Transitions to `releasing`, `interrupted`, `blocked`, or `released` close the
stream. A stream that starts agent-active and later becomes controlled uses the
current takeover owner for disconnect-grace auto-release.

Behind a reverse proxy, forward `Upgrade`/`Connection` for this path; the
README nginx example includes a regex location for
`^/api/tasks/[^/]+/browser/leases/[^/]+/takeover/stream$` with
`proxy_http_version 1.1`, `proxy_set_header Upgrade $http_upgrade`, and a
`map $http_upgrade $connection_upgrade` block. The generic SSE
`proxy_set_header Connection ""` is not sufficient for the takeover
WebSocket.

### WebSocket messages

Server → client: `state`, `frame` (base64 PNG, bounded 1.5 MiB encoded, at most
2 fps), `ack`, `error`, `heartbeat` (20s). Client → server:
`{"type":"control","id":"…","action":"click|type|key|scroll|navigate",…}`.
Controls are accepted only from the recorded controller in
`operator_controlled`. Navigation is checked by the same task
navigation/scope/exclusion gate as agent navigation before reaching the
engine; refusal is returned as a negative ack (`out_of_scope`,
`navigation_refused`, `invalid_url`, or `gate_unavailable`).

## Checkpoints

Checkpoint envelopes are version 2 with optional `page_url`, `takeover_id`,
and `operator` provenance; version 1 files remain readable. New checkpoints
are written through the existing protected writer under the lease's
`ArtifactRoot/checkpoints` (0600 files, 0700 directories, existing retention
pruning). Restore validates the envelope and provenance, imports storage
state, then navigates to the recorded page URL only after the task's
navigation gate allows it. Live frames are transient and never written as
evidence.

## Secret handling

Raw operator `text` and secret values reach the engine only. They are never
written to audit metadata, server logs, acknowledgements, HTTP responses, or
UI history. Control audit metadata records only action kind, coordinates,
scroll deltas, key name, text length, and a query/fragment-stripped navigation
URL. The store additionally strips accidental secret-bearing keys from audit
metadata before persisting it. Checkpoints are protected evidence and are
never returned by takeover APIs.

## UI

Task detail has a **Browser** tab (`web/src/app/(main)/function/tasks/detail/_tabs/browser-tab.tsx`)
showing leases, eligibility, handoff state/controller/deadlines, checkpoint
status, action buttons, a live frame viewer with pointer mapping and
click/type/key/scroll/navigation controls, connection/stale indicators, and
the audit timeline. The UI reflects the authoritative server state after each
action and reconnect.

## Verification

See `specs/003-browser-takeover/verification.md` for the commands, test
evidence, and any checks not run in the implementation environment. The
record includes a real local Obscura CDP + Browser-tab click-through against a
local sign-in fixture; external CAPTCHA/MFA/payment providers remain
unverified because no real target/account was used.

Local Docker without a shared network publishes the engine on an ephemeral
loopback port; the server leaves the endpoint empty so the launcher's
discovered endpoint is adopted. Shared-network deployments still dial
`http://obsidra-engine-<leaseID>:<port>`.
