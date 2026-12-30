# Browser Takeover

Lease-scoped operator live view/control for a task's supervised browser
session. The feature lets an authorized operator take over one browser lease
for a human-only step (sign-in, CAPTCHA, MFA, 3-D Secure/payment confirmation),
then hand the same authenticated session back to the agent.

## Availability

Takeover requires a live lease in `active` or `degraded` status whose engine
implements both storage-state checkpoints and `browser.LiveController`.
**Obscura CDP** is the supported takeover engine. Playwright MCP leases created
by the seeded `browser` MCP tools are registered in the same lease registry and
support a read-only live view through the MCP adapter, but the pinned default
tool set has no storage-state checkpoint surface, so operator takeover remains
ineligible. Awaiting-approval, blocked, expired, released, and failed leases are
ineligible; takeover never approves or cancels a pending agent approval.

The implementation is schema **v80** (`browser_takeovers`,
`browser_takeover_events`) and does not change existing `browser_leases`
statuses. Existing installs upgrade automatically on restart.

## Cleanup

Browser engines must not outlive the work that used them. When a task reaches a
terminal status (`done`, `failed`, or `timeout`) or is paused, Obsidra
asynchronously stops every eligible browser session for that task and marks its
lease `released`. A task that resumes before that pass runs is re-checked under
the lease lock and left alone.

The browser reaper runs every two minutes and also closes leases with no browser
activity for `OBSIDRA_BROWSER_IDLE_TIMEOUT` (default `10m`; invalid or
non-positive values fall back to the default). Opening a lease, browser actions
other than read-only `status` polling, opening a live-view stream, and handing
control back from a takeover refresh the activity clock. Cleanup skips any lease
with a non-released takeover row (paused, controlled, releasing, interrupted, or
blocked); once the takeover releases, the next pass can clean the lease. Idle
cleanup also skips leases with an open live-view stream, while task
terminal/pause cleanup does not wait for a read-only viewer.

A successful cleanup records `status=released` with a human-readable
`last_detail` such as `closed because task ended`, `closed because task paused`,
or `closed after <duration> of browser inactivity`. If engine teardown fails,
the lease stays non-terminal and the next sweep retries. For a lease this
server process does not track, cleanup verifies that no matching engine
container is still present and fails closed; routine cleanup never removes
containers by name because lease ids are only unique per database. Profiles,
checkpoints, evidence, and approval rows are never deleted by this cleanup.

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

Read-only live view also works for Playwright MCP leases. The seeded
`mcp__browser__*` tools are wrapped so the first browser tool call acquires a
`playwright-mcp` lease for the run/intent, registers an adapter over the same
MCP client, and makes it visible in the Browser tab. Sensitive Playwright MCP
actions are bound to that lease through the approval flow; when the MCP client
closes, the lease is released. The adapter captures live frames through
`browser_take_screenshot` and page metadata through `browser_snapshot`, so the
polling fallback applies.

Behind a reverse proxy, forward `Upgrade`/`Connection` for this path; the
README nginx example includes a regex location for
`^/api/tasks/[^/]+/browser/leases/[^/]+/takeover/stream$` with
`proxy_http_version 1.1`, `proxy_set_header Upgrade $http_upgrade`, and a
`map $http_upgrade $connection_upgrade` block. The generic SSE
`proxy_set_header Connection ""` is not sufficient for the takeover
WebSocket.

### WebSocket messages

Server → client: `state`, `frame` (base64 JPEG/PNG, bounded 1.5 MiB encoded),
`ack`, `error`, `heartbeat` (20s). Obscura CDP streams frames event-driven via
`Page.startScreencast` with `Page.screencastFrameAck`; the server falls back to
`Page.captureScreenshot` polling when the engine rejects or ends the screencast.
Playwright MCP leases use screenshot polling. Client → server:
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
built as a streaming console in the same shape as the mobile **Device** tab:

- **Header bar:** one lease selector (active/degraded leases first, newest
  first), lease status chip, handoff state badge, primary handoff actions
  (`Take over`, `Pause`, `Release & resume`, `Release`, `Resume`, recovery),
  `Sync (n)`, `History (n)`, and `Hide Panel`.
- **Always-present stage:** the Live browser card renders even when no frame
  is available, with honest states for connecting/reconnecting, stream error,
  paused stream, expired/ended lease, and no active browser session. Stream
  pause/resume and reconnect controls sit in the stage header; the bottom
  status strip shows page title, URL, frame dimensions, and lease expiry.
- **Read-only agent view:** an active agent lease streams frames read-only
  without takeover; controls remain locked until `Take over`.
- **Side workbench:** collapsible panel with `Controls`, `Audit`, and
  `Session` tabs (typed text/key/scroll/navigate, audit timeline, lease and
  takeover/checkpoint metadata).
- **History drawer:** expired/released/ended leases are grouped behind
  `History (n)` instead of crowding the live selector; selecting one shows
  why it cannot stream and how a fresh session appears.
- **Selection behavior:** active leases auto-select on load; existing
  selection is preserved while it still exists.

The UI reflects the authoritative server state after each action and
reconnect; typed secrets are never placed in audit or UI history.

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
