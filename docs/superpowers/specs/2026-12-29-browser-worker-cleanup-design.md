# Browser session cleanup on task end and idle

## Intent

A worker can use `browser_session`, then finish, fail, get paused, or simply walk away
while its supervised browser engine and lease stay alive. Today that resource is only
closed explicitly by the agent, when the task is deleted/archived, or when the two-hour
lease TTL expires. We want abandoned browser sessions cleaned promptly, without pulling
a live browser out from under an operator takeover or another worker that is still using
the same task-scoped lease.

## Goals

- On task terminal states (`done`, `failed`, `timeout`) and on task pause, stop eligible
  browser sessions for that task and move their leases to `released` promptly.
- Auto-release non-terminal browser leases that have had no browser activity for ten
  minutes by default, configurable with `OBSIDRA_BROWSER_IDLE_TIMEOUT`.
- Never tear down a lease held by an active operator takeover; cleanup resumes after the
  takeover ends through the existing checkpoint/release lifecycle.
- Keep teardown fail-closed: if an engine cannot be stopped, leave the lease non-terminal
  and retry on the next sweep rather than freeing a profile that may still have a live
  process.
- Reuse existing lease statuses, audit detail, and the Browser tab's history view. No
  schema change and no deletion of checkpoints, profiles, or evidence.

## Non-goals

- Cloud-device egress through a jumphost, VPN, or proxy IP; that is a separate change.
- Immediate cleanup at the end of every worker intent while the task keeps running. Leases
  are task-scoped and can be shared by another worker or an operator takeover; an idle
  grace period is the safer boundary.
- Per-worker ownership or locking of browser leases.
- Cancelling or rewriting the existing browser approval queue. Idle cleanup may release an
  approval-held lease; a later approval attempt then fails on the terminal lease and the
  agent must open a fresh one.
- Changing the hard two-hour lease TTL, takeover idle/max durations, or delete/archive
  behavior.

## Current shape and constraints

- `browser_session` acquires a task-scoped lease with owner `browser_session`; the
  `(task_id, engine, profile_path)` pair is unique among non-terminal leases. `intent_id`
  is provenance, not an exclusive worker owner, so closing by intent could kill a browser
  another worker derived.
- `closeTaskEngines` is called by task delete and archive. Task terminal settlement only
  releases mobile-device leases today; task pause has no browser cleanup.
- The browser reaper runs every two minutes and expires leases past the two-hour TTL.
  Startup reconciliation expires non-terminal leases left by a previous backend process,
  so in-memory activity tracking does not need to survive restart.
- Operator takeover states are authoritative: agent actions are refused while a takeover
  row is non-released. Normal takeover release/resume checkpoints before closing; cleanup
  must not bypass that flow.
- Read-only live-view streams can be open while the agent works. An empty or recently used
  browser session is still in use while someone is watching it.

## Approaches considered

1. **Task-end cleanup only.** Close engines on terminal/pause; an abandoned session inside
   a long-running task still survives until the two-hour TTL. Simple, but misses the worker
   that leaves mid-task.
2. **Task-end + idle cleanup (chosen).** Close on terminal/pause and add an idle grace
   period that protects live viewers and operator takeovers. Handles both wins without
   risky per-worker teardown.
3. **Immediate per-worker cleanup.** Close whenever a worker intent ends. Fastest, but
   unsafe because browser leases are task-scoped and shared; could break another worker or
   an operator's live takeover.

Approach 2 is the one the operator selected.

## Design

### Triggers

- **Task terminal:** extend the existing `onTaskTerminal` callback so a terminal transition
  starts, asynchronously, both mobile-lease release (already present) and browser cleanup
  for that task. Deletion and archive keep their existing engine teardown path.
- **Task pause:** after the pause commits, start the same asynchronous browser cleanup.
  A pause made for mobile operator Take Control (`keepMobileLeases`) still cleans browser
  resources; the flag only preserves mobile leases.
- **Idle sweep:** the existing browser janitor loop (currently every two minutes) also
  performs cleanup. It closes leases whose task is terminal/paused and retries anything
  skipped by an earlier pass, then closes still-running-task leases whose idle grace has
  elapsed. Effective idle close time is the configured timeout plus at most one sweep
  interval.

### Eligibility and protection

- Cleanup considers every non-terminal lease (`active`, `degraded`, `awaiting_approval`,
  `blocked`) for the task.
- **Operator takeover wins:** skip any lease with a non-released takeover row. This
  includes paused/controlled control AND unresolved interrupted/blocked/releasing rows so
  cleanup never breaks recovery or checkpoint semantics. Those rows remain owned by the
  takeover watchdog/recovery path; once the row is released, a later cleanup pass can
  close the lease. The hard lease TTL remains the backstop for an unresolved takeover.
- For idle cleanup, skip leases with an open live-view stream. Task-end/pause cleanup does
  not wait for a read-only viewer: the Browser tab stream ends as the lease becomes
  terminal.
- A lease with no recorded activity clock is never idle-cleaned. Every lease acquires a
  clock at open; the startup reconciliation covers pre-restart rows.

### Activity clock

- Keep a small in-memory map keyed by lease ID alongside the server's browser takeover
  runtime (`last activity time`). No schema change.
- Opening a lease, every `browser_session` action that resolves a lease except read-only
  `status` polling, opening a live-view stream, and finishing a takeover release/resume
  refresh the clock. Merely polling `status` does not keep an abandoned engine alive.
- Idle cleanup re-checks the clock under the lease operation lock immediately before
  closing, so a worker action that overlaps the sweep keeps its session.
- Cleanup removes a closed lease's clock entry; it needs no persistence because startup
  reconciliation expires all pre-restart non-terminal leases.

### Close sequence and lease state

1. Read candidate leases with task status/paused and takeover state in one bounded scan.
2. For each candidate, take the existing per-lease operation lock (serializing with agent
   actions and takeover transitions), re-check eligibility and activity, then close the
   cached session handle and supervisor lease/engine. Where no stack tracks the lease,
   attempt the existing orphan-container cleanup path.
3. Only after teardown succeeds, mark the lease `released` with `awaiting_operation`
   cleared and a human-readable `last_detail` such as `closed because task ended`,
   `closed because task paused`, or `closed after 10m of browser inactivity`.
4. If teardown fails, log it and leave the lease non-terminal so the next sweep retries.
   Do not delete artifacts or profiles; checkpoints and evidence stay available in the
   existing history.

`released` is used rather than `expired` because this is an intentional cleanup, not a
TTL expiry; the existing Browser tab history already groups both as ended leases.

### Configuration

- Add `OBSIDRA_BROWSER_IDLE_TIMEOUT` as a positive Go duration, defaulting to `10m`.
  Invalid or non-positive values are ignored so the safe default remains in force.
- The value is read lazily like the existing takeover timing env settings; tests override
  package-level timing vars rather than sleeping for ten minutes.

## Implementation shape

- New `server/browser_cleanup.go`: config/timing resolution, in-memory activity clock,
  cleanup scan and close helper, plus tests or test seams for deterministic time.
- Extend the browser janitor loop in `server/browser_tools.go` and add activity touch
  points in the `browser_session` dispatcher/open path, live-stream entry, and takeover
  release/resume completion.
- Extend the terminal callback wiring in `server/server.go` and pause completion in
  `server/task_control.go`.
- Keep `closeTaskEngines` and delete/archive behavior intact.

## Verification

- Integration tests against the real browser fixture/database:
  - task terminal transition releases the lease and stops the engine process;
  - task pause does the same;
  - idle lease is cleaned after the configured threshold, while recent activity delays it;
  - an open live-view stream protects an otherwise idle lease;
  - a live operator takeover protects its lease at task end and idle; after takeover release
    the next sweep cleans the terminal-task lease;
  - a teardown failure leaves the lease non-terminal and a later sweep retries;
  - status polling alone does not renew the idle clock.
- Existing browser/takeover/lease test suites and the mobile terminal-cleanup tests remain
  green. Run with a disposable PostgreSQL database because browser lease tests are
  DB-backed.

## Decisions made here

- Chosen approach: task-end/pause cleanup plus idle grace period (operator selection).
- Idle default: 10 minutes, env-configurable, evaluated on a two-minute sweep.
- Protections: skip any non-released takeover; skip open live streams only for idle
  cleanup; refresh activity on stream open and takeover release/resume.
- Terminal lease state: `released` with an explanatory `last_detail`; failed teardown is
  retried without freeing the profile.
- Status polling does not renew the idle clock; real browser actions and live viewing do.
- No database migration and no cloud-egress work in this change.
